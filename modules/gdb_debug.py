"""
krowbar: GDB kernel debug module
======================================
Handles:
  - Automatic debug symbol resolution (dbgsym packages)
  - Build ID validation between vmlinux and running kernel
  - GDB init script generation with kernel helper scripts
  - QEMU GDB stub connection
  - kgdb serial connection
  - Module symbol loading
"""

import os
import sys
import signal
import socket
import tempfile
import textwrap
import time
from pathlib import Path
from modules import (
    C, info, ok, warn, err, header, subheader,
    run, run_quiet, which, require_tool,
    running_kernel_version, kernel_arch,
    resolve_dbgsym_package, find_vmlinux,
    validate_symbols, get_kernel_build_id,
    ensure_config_dirs, save_state, load_state,
    DEFAULT_STATE_DIR,
)


# ── Symbol Resolution ────────────────────────────────────────────────

def install_dbgsym(version: str = None) -> bool:
    """
    Install kernel debug symbols. Handles Ubuntu's ddeb repository setup.
    Returns True if symbols are available after this function.
    """
    ver = version or running_kernel_version()
    header(f"Symbol Resolution for kernel {ver}")

    # Check if already installed
    vmlinux = find_vmlinux(ver)
    if vmlinux:
        ok(f"Debug symbols already available: {vmlinux}")
        return True

    info("Debug symbols not found locally. Attempting to install...")

    # Step 1: Ensure ddeb (dbgsym) repository is configured
    subheader("Checking dbgsym repository")
    rc, out = run_quiet("apt-cache policy 2>/dev/null | grep -c dbgsym")
    if rc != 0 or out.strip() == "0":
        info("Adding Ubuntu dbgsym repository...")
        # Check if the key/source is already there
        rc2, _ = run_quiet("ls /etc/apt/sources.list.d/*dbgsym* 2>/dev/null")
        if rc2 != 0:
            print(f"""
  {C.BYEL}The dbgsym (ddeb) repository is not configured.{C.RST}
  To add it, run:

    {C.BOLD}echo "deb http://ddebs.ubuntu.com $(lsb_release -cs) main restricted universe multiverse" | \\
      sudo tee /etc/apt/sources.list.d/ddebs.list
    echo "deb http://ddebs.ubuntu.com $(lsb_release -cs)-updates main restricted universe multiverse" | \\
      sudo tee -a /etc/apt/sources.list.d/ddebs.list
    sudo apt install ubuntu-dbgsym-keyring
    sudo apt update{C.RST}
""")
            # Try automated approach
            info("Attempting automated repository setup...")
            cmds = [
                'codename=$(lsb_release -cs)',
                'echo "deb http://ddebs.ubuntu.com ${codename} main restricted universe multiverse\n'
                'deb http://ddebs.ubuntu.com ${codename}-updates main restricted universe multiverse" | '
                'sudo tee /etc/apt/sources.list.d/ddebs.list',
                'sudo apt-key adv --keyserver keyserver.ubuntu.com '
                '--recv-keys F2EDC64DC5AEE1F6B9C621F0C8CAB6595FDFF622 2>/dev/null || '
                'sudo apt install -y ubuntu-dbgsym-keyring 2>/dev/null',
                'sudo apt update -o Dir::Etc::sourcelist="sources.list.d/ddebs.list" '
                '-o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0" 2>/dev/null',
            ]
            for cmd in cmds:
                rc, _ = run_quiet(cmd)
                # Don't fail hard — user can fix manually
    else:
        ok("dbgsym repository is configured")

    # Step 2: Try installing the debug symbol package
    subheader("Installing debug symbols")
    candidates = resolve_dbgsym_package(ver)
    installed = False

    for pkg in candidates:
        info(f"Trying: {pkg}")
        rc, out = run_quiet(f"apt-cache show {pkg} 2>/dev/null")
        if rc == 0:
            info(f"Package found. Installing {pkg}...")
            rc2, out2 = run_quiet(f"sudo apt-get install -y {pkg} 2>&1")
            if rc2 == 0:
                ok(f"Installed {pkg}")
                installed = True
                break
            else:
                warn(f"Install failed: {out2[:200]}")
        else:
            info(f"Package {pkg} not found in repos, trying next...")

    if not installed:
        err(f"Could not install debug symbols for kernel {ver}")
        print(f"""
  {C.BYEL}Manual options:{C.RST}
    1. sudo apt install linux-image-unsigned-{ver}-dbgsym
    2. Pull from: http://ddebs.ubuntu.com/pool/main/l/linux/
    3. Build from source with CONFIG_DEBUG_INFO=y
""")
        return False

    # Verify
    vmlinux = find_vmlinux(ver)
    if vmlinux:
        ok(f"vmlinux available at: {vmlinux}")
        return True
    else:
        warn("Package installed but vmlinux not found at expected paths")
        return False


def find_kernel_gdb_scripts(version: str = None) -> list:
    """
    Find the kernel's GDB helper scripts (lx-dmesg, lx-ps, etc.)
    These ship in the linux source under scripts/gdb/ and sometimes
    get installed by dbgsym packages.

    Also checks that linux/constants.py is present — it is generated
    by the kernel build system from constants.py.in and is required
    by the scripts. Headers packages don't ship it.
    """
    ver = version or running_kernel_version()
    search = [
        f"/usr/lib/debug/usr/lib/modules/{ver}/vmlinux-gdb.py",
        f"/usr/share/gdb/auto-load/usr/lib/modules/{ver}/vmlinux-gdb.py",
        f"/usr/src/linux-headers-{ver}/scripts/gdb/vmlinux-gdb.py",
    ]
    found = []
    for p in search:
        if os.path.isfile(p):
            constants_py = os.path.join(os.path.dirname(p), "linux", "constants.py")
            if not os.path.isfile(constants_py):
                warn(f"Skipping kernel GDB scripts: linux/constants.py not found")
                warn(f"  It must be generated from a full kernel build.")
                warn(f"  Hint: build the kernel with CONFIG_GDB_SCRIPTS=y and copy")
                warn(f"  scripts/gdb/linux/constants.py from the build directory.")
                continue
            found.append(p)
    return found


def find_loaded_modules_symbols(version: str = None) -> list:
    """
    Get paths for loaded kernel module symbols.
    Useful for setting GDB's module search path.
    """
    ver = version or running_kernel_version()
    mod_dir = f"/usr/lib/debug/lib/modules/{ver}"
    if os.path.isdir(mod_dir):
        return [mod_dir]

    # Fallback: the non-debug module dir (partial symbols sometimes)
    mod_dir2 = f"/lib/modules/{ver}"
    if os.path.isdir(mod_dir2):
        return [mod_dir2]
    return []


# ── GDB Init Script Generation ──────────────────────────────────────

def generate_gdb_init(
    vmlinux: str,
    remote_target: str = ":1234",
    lx_scripts: bool = True,
    version: str = None,
    extra_commands: list = None,
    auto_connect: bool = False,
) -> str:
    """
    Generate a .gdbinit script for kernel debugging.
    If auto_connect is True, the script connects to remote_target on startup.
    Otherwise, a 'connect' convenience command is defined instead.
    """
    ver = version or running_kernel_version()
    lines = [
        f"# krowbar generated GDB init for kernel {ver}",
        f"# Target: {remote_target}",
        "",
        "# ── Settings ─────────────────────────────────────────",
        "set pagination off",
        "set confirm off",
        "set print pretty on",
        "set print elements 0",
        "set history save on",
        f"set history filename ~/.gdb_history_kdbg",
        "",
        "# ── Load vmlinux with debug symbols ──────────────────",
        f"file {vmlinux}",
        "",
    ]

    # Module search directories
    mod_dirs = find_loaded_modules_symbols(ver)
    if mod_dirs:
        lines.append("# ── Module symbol search paths ────────────────────")
        for d in mod_dirs:
            lines.append(f"set substitute-path /build {d}")
        lines.append(f"set debug-file-directory /usr/lib/debug")
        lines.append("")

    # Kernel GDB helper scripts
    if lx_scripts:
        scripts = find_kernel_gdb_scripts(ver)
        if scripts:
            lines.append("# ── Kernel GDB helper scripts ─────────────────────")
            lines.append("# Provides: lx-dmesg, lx-ps, lx-cmdline, lx-lsmod,")
            lines.append("#           lx-device-list-bus, lx-list-check, etc.")
            for s in scripts:
                # The kernel scripts use relative imports (import linux.constants etc.)
                # so their parent directory must be in GDB's Python path.
                script_dir = os.path.dirname(s)
                lines.append(f"python import sys; sys.path.insert(0, '{script_dir}')")
                lines.append(f"source {s}")
            lines.append("")
        else:
            lines.append("# Note: kernel GDB scripts not found for this version.")
            lines.append("# Install linux-source or check /usr/src/linux-headers-*/scripts/gdb/")
            lines.append("")

    # Connect to target
    lines.append("# ── Connect to target ─────────────────────────────────")
    if auto_connect:
        # Target is known to be up — connect immediately
        lines.extend([
            f"target remote {remote_target}",
            "",
        ])
    else:
        # Define a convenience command so GDB doesn't fail if target isn't up yet
        lines.extend([
            "define connect",
            f"  target remote {remote_target}",
            "end",
            "document connect",
            f"  Connect to debug target at {remote_target}",
            "end",
            f'printf "  Run \\"connect\\" to attach to {remote_target}\\n\\n"',
            "",
        ])

    lines.extend([
        "# ── Useful kernel debug commands ──────────────────────",
        "define kbt",
        "  thread apply all bt",
        "end",
        "document kbt",
        "  Print backtraces for all threads/CPUs",
        "end",
        "",
        "define kmod",
        "  if $argc == 1",
        "    printf \"Loading symbols for module: %s\\n\", $arg0",
        '    eval "add-symbol-file /usr/lib/debug/lib/modules/%s/kernel/%s.ko",'
        f' "{ver}", $arg0',
        "  else",
        "    printf \"Usage: kmod <module_path>\\n\"",
        "  end",
        "end",
        "document kmod",
        "  Load debug symbols for a kernel module",
        "end",
        "",
        "define kdmesg",
        "  # Try lx-dmesg first, fallback to manual",
        "  lx-dmesg",
        "end",
        "",
    ])

    # Extra commands
    if extra_commands:
        lines.append("# ── User extra commands ────────────────────────────")
        for cmd in extra_commands:
            lines.append(cmd)
        lines.append("")

    lines.extend([
        "# ── Ready ─────────────────────────────────────────────",
        'printf "\\n  krowbar: kernel debug session ready.\\n"',
        'printf "  Useful commands: lx-dmesg, lx-ps, lx-lsmod, kbt\\n"',
        'printf "  Type \\"c\\" to continue execution.\\n\\n"',
    ])

    return "\n".join(lines)


# ── Session Launcher ─────────────────────────────────────────────────

def _wait_for_gdb_stub(host: str, port: int, timeout: int = 120) -> bool:
    """Poll host:port until the GDB stub accepts connections or timeout."""
    info(f"Waiting for GDB stub on {host}:{port} (timeout: {timeout}s)...")
    deadline = time.time() + timeout
    dots = 0
    while time.time() < deadline:
        try:
            s = socket.create_connection((host, port), timeout=1)
            s.close()
            print()
            ok(f"GDB stub is up on :{port}")
            return True
        except (ConnectionRefusedError, OSError):
            time.sleep(0.5)
            dots += 1
            if dots % 4 == 0:
                print(".", end="", flush=True)
    print()
    err(f"Timed out waiting for GDB stub on :{port}")
    return False


def launch_gdb_session(
    vmlinux: str,
    remote_target: str = ":1234",
    lx_scripts: bool = True,
    version: str = None,
    verbose: int = 0,
    wait: bool = False,
):
    """Launch GDB with the generated init script."""
    require_tool("gdb", "apt install gdb")

    ver = version or running_kernel_version()

    # Optionally wait for the GDB stub to come up before connecting
    if wait:
        host = "localhost"
        port = int(remote_target.lstrip(":"))
        if not _wait_for_gdb_stub(host, port):
            sys.exit(1)

    # Validate symbols
    subheader("Validating debug symbols")
    match, msg = validate_symbols(vmlinux)
    if match:
        ok(msg)
    else:
        warn(msg)
        print(f"\n  {C.BYEL}Symbol mismatch may cause incorrect debugging.{C.RST}")
        resp = input(f"  Continue anyway? [y/N] ").strip().lower()
        if resp != "y":
            sys.exit(1)

    # Generate init script
    subheader("Generating GDB init script")
    init_content = generate_gdb_init(
        vmlinux=vmlinux,
        remote_target=remote_target,
        lx_scripts=lx_scripts,
        version=ver,
        auto_connect=wait,  # auto-connect when we've already confirmed stub is up
    )

    ensure_config_dirs()
    init_path = f"{DEFAULT_STATE_DIR}/gdbinit-kernel"
    with open(init_path, "w") as f:
        f.write(init_content)
    ok(f"GDB init written to {init_path}")

    if verbose > 0:
        print(f"\n{C.DIM}{'─'*40}")
        print(init_content)
        print(f"{'─'*40}{C.RST}\n")

    # Save session state
    save_state("gdb_session", {
        "kernel_version": ver,
        "vmlinux": vmlinux,
        "remote_target": remote_target,
        "init_path": init_path,
    })

    # Launch
    header("Launching GDB")
    info(f"vmlinux : {vmlinux}")
    info(f"target  : {remote_target}")
    info(f"init    : {init_path}")
    print()

    gdb_cmd = f"gdb -q -x {init_path}"
    os.execvp("gdb", ["gdb", "-q", "-x", init_path])


# ── User Mode: Symbol Resolution ─────────────────────────────────────

def find_process_binary(pid: int):
    """Return the executable path for a running process, or None."""
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def get_binary_build_id(binary: str):
    """Extract the GNU build ID from a binary using readelf."""
    rc, out = run_quiet(f"readelf -n {binary} 2>/dev/null")
    if rc != 0:
        return None
    for line in out.splitlines():
        if "Build ID:" in line:
            parts = line.strip().split()
            return parts[-1] if parts else None
    return None


def find_binary_debug_file(binary: str):
    """
    Locate a debug symbol file for a userspace binary.
    Checks (in order):
      1. /usr/lib/debug/<binary>     — distro dbgsym mirror path
      2. /usr/lib/debug/.build-id/xx/rest.debug  — build-id based
      3. <binary>.debug              — alongside the binary
    Returns path or None.
    """
    # 1. Mirror path
    mirror = f"/usr/lib/debug{binary}"
    if os.path.isfile(mirror):
        return mirror

    # 2. Build ID
    build_id = get_binary_build_id(binary)
    if build_id and len(build_id) > 2:
        bid_path = f"/usr/lib/debug/.build-id/{build_id[:2]}/{build_id[2:]}.debug"
        if os.path.isfile(bid_path):
            return bid_path

    # 3. Sibling .debug file
    sibling = f"{binary}.debug"
    if os.path.isfile(sibling):
        return sibling

    return None


def find_owning_package(binary: str):
    """Return the dpkg package that owns a binary, or None."""
    rc, out = run_quiet(f"dpkg -S {binary} 2>/dev/null")
    if rc == 0 and out and ":" in out:
        return out.split(":")[0].strip()
    return None


def install_userspace_dbgsym(binary: str) -> bool:
    """
    Try to install debug symbols for a userspace binary.
    Returns True if symbols become available.
    """
    pkg = find_owning_package(binary)
    if not pkg:
        warn(f"Cannot determine owning package for {binary}")
        info("Try: dpkg -S <binary> to find the package, then: apt install <pkg>-dbgsym")
        return False

    info(f"Binary owned by: {pkg}")
    dbgsym_pkg = f"{pkg}-dbgsym"
    info(f"Attempting to install {dbgsym_pkg}...")

    rc, out = run_quiet(f"apt-cache show {dbgsym_pkg} 2>/dev/null")
    if rc != 0:
        warn(f"{dbgsym_pkg} not found in apt cache")
        info("Ensure the dbgsym (ddebs.ubuntu.com) repository is configured:")
        info("  sudo apt install ubuntu-dbgsym-keyring")
        info("  echo 'deb http://ddebs.ubuntu.com ...' | sudo tee /etc/apt/sources.list.d/ddebs.list")
        return False

    rc2, out2 = run_quiet(f"sudo apt-get install -y {dbgsym_pkg} 2>&1")
    if rc2 == 0:
        ok(f"Installed {dbgsym_pkg}")
        return find_binary_debug_file(binary) is not None
    else:
        warn(f"Install failed: {out2[:200]}")
        return False


# ── User Mode: GDB Init Generation ───────────────────────────────────

def _usermode_gdb_header():
    return [
        "set pagination off",
        "set confirm off",
        "set print pretty on",
        "set print elements 256",
        "set print array on",
        "set print array-indexes on",
        "set history save on",
        "set history filename ~/.gdb_history_krowbar",
        "set follow-fork-mode child",
        "set detach-on-fork off",
        "",
    ]


def _usermode_gdb_convenience_commands():
    return [
        "# ── Convenience commands ────────────────────────────────",
        "define threads",
        "  info threads",
        "end",
        "document threads",
        "  List all threads with their current frames",
        "end",
        "",
        "define libs",
        "  info sharedlibrary",
        "end",
        "document libs",
        "  List loaded shared libraries and symbol status",
        "end",
        "",
        "define maps",
        "  info proc mappings",
        "end",
        "document maps",
        "  Show process memory map",
        "end",
        "",
        "define fds",
        "  info proc files",
        "end",
        "document fds",
        "  List open file descriptors",
        "end",
        "",
        "define abt",
        "  thread apply all bt full",
        "end",
        "document abt",
        "  Backtrace all threads (full — includes locals)",
        "end",
        "",
    ]


def generate_gdb_init_pid(pid: int, binary: str, debug_file: str = None) -> str:
    """Generate a .gdbinit for attaching to a running process."""
    lines = [
        f"# krowbar generated GDB init — attach to PID {pid}",
        f"# Binary: {binary}",
        "",
        "# ── Settings ─────────────────────────────────────────",
    ]
    lines += _usermode_gdb_header()

    lines += [
        "# ── Load binary ─────────────────────────────────────",
        f"file {binary}",
        "",
    ]

    if debug_file and debug_file != binary:
        lines += [
            "# ── Separate debug symbols ───────────────────────",
            f"symbol-file {debug_file}",
            "",
        ]

    lines += [
        "# ── Debug info search paths ──────────────────────────",
        "set debug-file-directory /usr/lib/debug",
        "set sysroot /",
        "",
        "# ── Attach ───────────────────────────────────────────",
        f"attach {pid}",
        "",
    ]

    lines += _usermode_gdb_convenience_commands()

    lines += [
        "# ── Ready ────────────────────────────────────────────",
        f'printf "\\n  krowbar: attached to PID {pid} ({binary})\\n"',
        'printf "  Commands: threads, libs, maps, fds, abt\\n"',
        'printf "  Type \\"c\\" to continue, \\"bt\\" for backtrace.\\n\\n"',
    ]

    return "\n".join(lines)


def generate_gdb_init_core(binary: str, core_file: str, debug_file: str = None) -> str:
    """Generate a .gdbinit for core dump analysis."""
    lines = [
        f"# krowbar generated GDB init — core dump analysis",
        f"# Binary: {binary}",
        f"# Core:   {core_file}",
        "",
        "# ── Settings ─────────────────────────────────────────",
    ]
    lines += _usermode_gdb_header()

    lines += [
        "# ── Load binary ─────────────────────────────────────",
        f"file {binary}",
        "",
    ]

    if debug_file and debug_file != binary:
        lines += [
            "# ── Separate debug symbols ───────────────────────",
            f"symbol-file {debug_file}",
            "",
        ]

    lines += [
        "# ── Debug info search paths ──────────────────────────",
        "set debug-file-directory /usr/lib/debug",
        "set sysroot /",
        "",
        "# ── Load core ────────────────────────────────────────",
        f"core-file {core_file}",
        "",
    ]

    lines += _usermode_gdb_convenience_commands()

    lines += [
        "# ── Show crash context immediately ───────────────────",
        "bt",
        "",
        "# ── Ready ────────────────────────────────────────────",
        f'printf "\\n  krowbar: core dump loaded ({core_file})\\n"',
        'printf "  Commands: threads, libs, maps, fds, abt\\n"',
        'printf "  \\"abt\\" for all-thread backtraces.\\n\\n"',
    ]

    return "\n".join(lines)


# ── User Mode: Session Launcher ───────────────────────────────────────

def cmd_gdb_usermode(args):
    """Handle --pid and --core user-mode GDB sessions."""
    require_tool("gdb", "apt install gdb")

    is_pid  = bool(getattr(args, "pid", None))
    is_core = bool(getattr(args, "core", None))

    # ── Determine binary ─────────────────────────────────────────────
    binary = getattr(args, "binary", None)

    if is_pid and not binary:
        binary = find_process_binary(args.pid)
        if not binary:
            err(f"Cannot read /proc/{args.pid}/exe — process not found or permission denied")
            sys.exit(1)
        info(f"Binary: {binary}")

    if not binary:
        err("--binary is required with --core")
        sys.exit(1)

    if not os.path.isfile(binary):
        err(f"Binary not found: {binary}")
        sys.exit(1)

    # ── Symbol resolution ────────────────────────────────────────────
    if is_pid:
        header(f"User Mode GDB — PID {args.pid}")
    else:
        header(f"Core Dump Analysis — {os.path.basename(args.core)}")

    subheader("Locating debug symbols")
    debug_file = find_binary_debug_file(binary)

    if debug_file:
        ok(f"Debug symbols: {debug_file}")
    else:
        warn(f"No debug symbols found for {binary}")
        build_id = get_binary_build_id(binary)
        if build_id:
            info(f"Build ID: {build_id}")

        resp = input("  Attempt to install dbgsym package? [Y/n] ").strip().lower()
        if resp in ("", "y"):
            if install_userspace_dbgsym(binary):
                debug_file = find_binary_debug_file(binary)
                if debug_file:
                    ok(f"Debug symbols: {debug_file}")

        if not debug_file:
            warn("Continuing without debug symbols — backtraces may be incomplete")
            info("GDB will use whatever DWARF info is in the binary itself")

    # ── Validate core file ───────────────────────────────────────────
    if is_core:
        core_file = args.core
        if not os.path.isfile(core_file):
            err(f"Core file not found: {core_file}")
            sys.exit(1)
        size = os.path.getsize(core_file)
        info(f"Core file: {core_file} ({size // 1024 // 1024} MB)")

    # ── Generate init script ─────────────────────────────────────────
    subheader("Generating GDB init script")
    ensure_config_dirs()

    if is_pid:
        init_content = generate_gdb_init_pid(args.pid, binary, debug_file)
        init_path = f"{DEFAULT_STATE_DIR}/gdbinit-pid{args.pid}"
        session_key = f"gdb_pid_{args.pid}"
        session_data = {"pid": args.pid, "binary": binary, "debug_file": debug_file}
    else:
        init_content = generate_gdb_init_core(binary, core_file, debug_file)
        init_path = f"{DEFAULT_STATE_DIR}/gdbinit-core"
        session_key = "gdb_core"
        session_data = {"binary": binary, "core": core_file, "debug_file": debug_file}

    with open(init_path, "w") as f:
        f.write(init_content)
    ok(f"GDB init written to {init_path}")

    if getattr(args, "verbose", 0) > 0:
        print(f"\n{C.DIM}{'─'*40}")
        print(init_content)
        print(f"{'─'*40}{C.RST}\n")

    save_state(session_key, session_data)

    # ── Launch ───────────────────────────────────────────────────────
    header("Launching GDB")
    info(f"binary : {binary}")
    if debug_file:
        info(f"symbols: {debug_file}")
    if is_pid:
        info(f"pid    : {args.pid}")
    else:
        info(f"core   : {core_file}")
    print()

    os.execvp("gdb", ["gdb", "-q", "-x", init_path])


# ── CLI Entry Point ──────────────────────────────────────────────────

def cmd_gdb(args):
    """Handle the 'krowbar gdb' subcommand."""
    # Dispatch to user mode if --pid or --core given
    if getattr(args, "pid", None) or getattr(args, "core", None):
        cmd_gdb_usermode(args)
        return

    ver = args.kernel or running_kernel_version()
    header(f"GDB Kernel Debug — {ver}")

    # Determine vmlinux path
    vmlinux = args.vmlinux or find_vmlinux(ver)

    if not vmlinux:
        warn(f"vmlinux not found for kernel {ver}")
        info("Attempting to install debug symbols...")
        if install_dbgsym(ver):
            vmlinux = find_vmlinux(ver)

    if not vmlinux:
        err("Cannot proceed without debug symbols (vmlinux).")
        print(f"\n  {C.BOLD}Options:{C.RST}")
        print(f"    krowbar gdb --vmlinux /path/to/vmlinux")
        print(f"    sudo apt install linux-image-unsigned-{ver}-dbgsym")
        print(f"    Build kernel with CONFIG_DEBUG_INFO=y\n")
        sys.exit(1)

    ok(f"vmlinux: {vmlinux}")

    # Determine connection target
    wait = getattr(args, "wait", False)
    if args.kgdb:
        remote_target = args.kgdb
        info(f"Using kgdb serial: {remote_target}")
    else:
        remote_target = f":{args.port}"
        if wait:
            info(f"Will wait for GDB stub on port {args.port}...")
        else:
            info(f"Using QEMU GDB stub on port {args.port}")
            warn("Ensure QEMU is running with: -s (or -gdb tcp::{port})")
            warn("Ensure kernel booted with: nokaslr")
            print()
            print(f"  {C.DIM}Quick QEMU launch:")
            print(f"    krowbar vm launch --kernel <bzImage> --gdb{C.RST}")
            print()

    # Build ID check
    build_id = get_kernel_build_id(vmlinux)
    if build_id:
        info(f"vmlinux Build ID: {build_id[:20]}...")

    launch_gdb_session(
        vmlinux=vmlinux,
        remote_target=remote_target,
        lx_scripts=args.lx_scripts,
        version=ver,
        verbose=args.verbose,
        wait=wait,
    )
