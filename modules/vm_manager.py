"""
krowbar: QEMU VM lifecycle manager
========================================
Manages debug VMs with proper kernel command lines for debugging:
  - GDB stub (-s / -gdb)
  - kgdb serial consoles
  - nokaslr, debug, and other debug-friendly boot params
  - Named VM tracking with PID management
"""

import os
import sys
import json
import signal
import socket
import time
from pathlib import Path
from modules import (
    C, info, ok, warn, err, header, subheader,
    run, run_quiet, which, require_tool,
    running_kernel_version, kernel_arch,
    ensure_config_dirs, save_state, load_state,
    DEFAULT_STATE_DIR, DEFAULT_CONFIG_DIR,
)


CLOUD_INIT_PORT = 8700  # matches the port hardcoded in qemu.cfg

# ── Default kernel cmdline for debug VMs ─────────────────────────────

DEBUG_CMDLINE_BASE = (
    "console=ttyS0 "
    "earlyprintk=serial "
    "nokaslr "
    "debug "
    "loglevel=7 "
    "root=/dev/vda1 rw "
    "systemd.mask=boot-efi.mount "
)

KGDB_CMDLINE_EXTRA = (
    "kgdboc=ttyS1,115200 "
    "kgdbwait "
)


# ── VM Profile ───────────────────────────────────────────────────────

class VMProfile:
    """Saved VM configuration."""

    def __init__(self, name: str, **kwargs):
        self.name = name
        self.kernel = kwargs.get("kernel")
        self.rootfs = kwargs.get("rootfs")
        self.initrd = kwargs.get("initrd")
        self.cpus = kwargs.get("cpus", 2)
        self.memory = kwargs.get("memory", "2G")
        self.append = kwargs.get("append", "")
        self.gdb = kwargs.get("gdb", False)
        self.gdb_port = kwargs.get("gdb_port", 1234)
        self.kgdb = kwargs.get("kgdb", False)
        self.extra_args = kwargs.get("extra_args", "")

    def to_dict(self):
        return vars(self)

    @classmethod
    def from_dict(cls, d):
        name = d.pop("name", "unnamed")
        return cls(name, **d)


# ── QEMU Command Builder ────────────────────────────────────────────

def _detect_image_format(path: str) -> str:
    """Detect QEMU image format via qemu-img, fallback to extension heuristic."""
    rc, out = run_quiet(f"qemu-img info --output=json {path} 2>/dev/null")
    if rc == 0:
        try:
            return json.loads(out).get("format", "raw")
        except Exception:
            pass
    return "qcow2" if path.endswith(".qcow2") else "raw"


def build_qemu_command(
    kernel: str = None,
    rootfs: str = None,
    initrd: str = None,
    cloud_init_port: int = None,
    cpus: int = 2,
    memory: str = "2G",
    gdb: bool = False,
    gdb_port: int = 1234,
    kgdb: bool = False,
    append_extra: str = "",
    extra_qemu_args: str = "",
    name: str = "kdbg-vm",
    arch: str = None,
) -> str:
    """Build a QEMU command line for a debug VM."""

    arch = arch or kernel_arch()
    qemu_binary = f"qemu-system-{arch}"

    parts = [
        qemu_binary,
        f"-name {name}",
        f"-smp {cpus}",
        f"-m {memory}",
        "-enable-kvm" if os.path.exists("/dev/kvm") else "",
        "-nographic",  # Serial console in terminal
    ]

    # Kernel direct boot
    if kernel:
        parts.append(f"-kernel {kernel}")

        # Build kernel command line
        cmdline = DEBUG_CMDLINE_BASE
        if kgdb:
            cmdline += KGDB_CMDLINE_EXTRA
        if append_extra:
            cmdline += append_extra + " "
        parts.append(f'-append "{cmdline.strip()}"')

    # Root filesystem
    if rootfs:
        fmt = _detect_image_format(rootfs)
        parts.append(f"-drive file={rootfs},format={fmt},if=none,id=hd0")
        parts.append("-device virtio-blk-pci,drive=hd0")
    else:
        # No rootfs — try to use initrd/initramfs
        if not initrd:
            warn("No rootfs or initrd specified. VM may not boot to a usable state.")

    # Initrd
    if initrd:
        parts.append(f"-initrd {initrd}")

    # Cloud-init via SMBIOS NoCloud — official approach from cloud-init QEMU docs.
    # Serves user-data/meta-data over HTTP from host; cloud-init fetches via
    # 10.0.2.2 (QEMU user-net gateway). No disk attachment needed.
    if cloud_init_port:
        parts.append(
            f"-smbios type=1,serial=ds='nocloud;s=http://10.0.2.2:{cloud_init_port}/'"
        )

    # Serial consoles
    parts.append("-serial mon:stdio")   # console=ttyS0 → terminal
    if kgdb:
        # Second serial for kgdb
        parts.append(f"-serial tcp::4321,server,nowait")
        info("kgdb serial on TCP port 4321 (connect GDB to :4321)")

    # GDB stub
    if gdb:
        parts.append(f"-gdb tcp::{gdb_port}")
        parts.append("-S")  # Freeze on startup, wait for GDB
        info(f"GDB stub on port {gdb_port} (VM frozen, waiting for GDB)")

    # Networking (user mode, with SSH forward)
    parts.append("-netdev user,id=net0,hostfwd=tcp::2222-:22")
    parts.append("-device virtio-net-pci,netdev=net0")

    # QMP monitor (for programmatic control)
    parts.append(f"-qmp unix:{DEFAULT_STATE_DIR}/vms/{name}-qmp.sock,server,nowait")

    # PID file
    parts.append(f"-pidfile {DEFAULT_STATE_DIR}/vms/{name}.pid")

    # Extra args
    if extra_qemu_args:
        parts.append(extra_qemu_args)

    return " \\\n  ".join(p for p in parts if p)


# ── VM State Tracking ────────────────────────────────────────────────

def get_running_vms() -> dict:
    """Get dict of running VMs from PID files."""
    vms = {}
    vm_dir = f"{DEFAULT_STATE_DIR}/vms"
    if not os.path.isdir(vm_dir):
        return vms

    for f in os.listdir(vm_dir):
        if f.endswith(".pid"):
            name = f[:-4]
            pid_path = os.path.join(vm_dir, f)
            try:
                with open(pid_path) as pf:
                    pid = int(pf.read().strip())
                # Check if still running
                os.kill(pid, 0)
                vms[name] = {"pid": pid, "pid_file": pid_path}
            except (ProcessLookupError, ValueError):
                # Stale PID file
                os.unlink(pid_path)
            except PermissionError:
                vms[name] = {"pid": pid, "pid_file": pid_path}

    return vms


def stop_vm(name: str) -> bool:
    """Stop a running VM by name."""
    vms = get_running_vms()
    if name not in vms:
        err(f"VM '{name}' is not running")
        return False

    pid = vms[name]["pid"]
    info(f"Stopping VM '{name}' (PID {pid})...")

    try:
        os.kill(pid, signal.SIGTERM)
        # Wait a moment, then SIGKILL if needed
        for _ in range(10):
            time.sleep(0.5)
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                ok(f"VM '{name}' stopped")
                return True
        # Force kill
        warn("VM did not stop gracefully, sending SIGKILL")
        os.kill(pid, signal.SIGKILL)
        ok(f"VM '{name}' killed")
        return True
    except ProcessLookupError:
        ok(f"VM '{name}' already stopped")
        return True
    except PermissionError:
        err(f"Permission denied stopping PID {pid}")
        return False
    finally:
        # Cleanup PID file
        pid_file = vms[name].get("pid_file")
        if pid_file and os.path.exists(pid_file):
            os.unlink(pid_file)


# ── CLI Handlers ─────────────────────────────────────────────────────

def cmd_vm(args):
    """Handle the 'krowbar vm' subcommand."""
    ensure_config_dirs()

    action = args.vm_action
    if not action:
        header("QEMU VM Manager")
        print(f"""
  {C.BOLD}Usage:{C.RST}
    krowbar vm debug [options]     Launch QEMU + GDB in a tmux split (recommended)
    krowbar vm launch [options]    Launch a debug VM
    krowbar vm edit                Edit QEMU config (~/.config/krowbar/qemu.cfg)
    krowbar vm fetch-rootfs        Download Ubuntu Noble cloud image
    krowbar vm list                List running VMs
    krowbar vm stop [name]         Stop a VM
    krowbar vm status              Show detailed status
    krowbar vm help                Detailed help and examples
""")
        return

    if action == "help":
        config_path = os.path.join(DEFAULT_CONFIG_DIR, "qemu.cfg")
        header("krowbar vm — Help & Examples")
        print(f"""
  {C.BOLD}Start a debug session (recommended){C.RST}
    sudo krowbar vm debug           # QEMU left pane, GDB right pane (tmux)
                                    # Auto-downloads Noble rootfs if missing
                                    # VM frozen at startup, waiting for GDB

  {C.BOLD}Launch VM only (no GDB split){C.RST}
    sudo krowbar vm launch          # Uses ~/.config/krowbar/qemu.cfg
    sudo krowbar vm launch --yes    # Skip confirmation prompt

  {C.BOLD}Fetch / update rootfs image{C.RST}
    sudo krowbar vm fetch-rootfs                 # Ubuntu Noble (default)
    sudo krowbar vm fetch-rootfs --release jammy # Ubuntu 22.04
    sudo krowbar vm fetch-rootfs --release focal # Ubuntu 20.04

  {C.BOLD}Manage running VMs{C.RST}
    krowbar vm list                 # Show running VMs and PIDs
    krowbar vm status               # CPU, memory, uptime per VM
    krowbar vm stop                 # Stop the only running VM
    krowbar vm stop kdbg-vm         # Stop by name

  {C.BOLD}Edit QEMU config{C.RST}
    krowbar vm edit                 # Opens qemu.cfg in $EDITOR (default: vim)
    # Config location: {config_path}

  {C.BOLD}Inside the debug session{C.RST}
    # Alt+Left / Alt+Right to switch panes
    # Ctrl+B D to detach (session stays running)
    # tmux attach -t krowbar-debug to reattach
    # In GDB pane: 'c' to boot the kernel, Ctrl+C to break in

  {C.BOLD}SSH into the VM{C.RST}
    ssh -p 2222 ubuntu@localhost    # Password: ubuntu
    # Or use your SSH key if one was found during launch

  {C.BOLD}Notes{C.RST}
    • VM boots with nokaslr, debug, loglevel=7 — GDB-friendly defaults
    • GDB stub on port 1234 by default (-gdb tcp::1234 -S in qemu.cfg)
    • Cloud-init serves user-data over HTTP on port 8700 (auto-started)
    • Edit qemu.cfg to change CPUs, memory, ports, or boot args
    • Run 'krowbar gdb help' for GDB session options
""")
        return

    if action == "edit":
        config_path = os.path.expanduser("~/.config/krowbar/qemu.cfg")
        if not os.path.isfile(config_path):
            err(f"Config not found: {config_path}")
            info("Run 'sudo bash install.sh' to install the default config")
            sys.exit(1)
        editor = os.environ.get("EDITOR", "vim")
        os.execvp(editor, [editor, config_path])
    elif action == "launch":
        cmd_vm_launch(args)
    elif action == "list":
        cmd_vm_list(args)
    elif action == "stop":
        cmd_vm_stop(args)
    elif action == "status":
        cmd_vm_status(args)
    elif action == "fetch-rootfs":
        cmd_vm_fetch_rootfs(args)
    elif action == "debug":
        cmd_vm_debug(args)


def cmd_vm_launch(args):
    """Launch a QEMU debug VM using ~/.config/krowbar/qemu.cfg."""
    arch = kernel_arch()
    require_tool(f"qemu-system-{arch}", f"apt install qemu-system-{arch}")

    config_path = os.path.expanduser("~/.config/krowbar/qemu.cfg")
    if not os.path.isfile(config_path):
        err(f"QEMU config not found: {config_path}")
        info("Run 'sudo bash install.sh' to install the default config")
        sys.exit(1)

    with open(config_path) as f:
        qemu_cmd = f.read().strip()

    header("Launching Debug VM")
    subheader("QEMU command")
    print(f"\n{C.DIM}{qemu_cmd}{C.RST}\n")

    # Start cloud-init HTTP server on fixed port (matches qemu.cfg SMBIOS line)
    subheader("Cloud-init")
    password = getattr(args, "password", "ubuntu")
    files_dir = generate_cloud_init_files(password=password)
    http_server = start_cloud_init_server(files_dir, CLOUD_INIT_PORT)
    ok(f"Cloud-init server on port {CLOUD_INIT_PORT}")
    info(f"SSH:  ssh -p 2222 ubuntu@localhost")
    info(f"Pass: {password}")

    ensure_config_dirs()
    save_state("vms/kdbg-vm-config", {"name": "kdbg-vm"})

    if not getattr(args, "yes", False):
        print()
        resp = input("  Launch VM? [Y/n] ").strip().lower()
        if resp == "n":
            http_server.terminate()
            info("Aborted")
            return

    info("Starting QEMU (Ctrl+A X to exit)...")
    try:
        os.system(qemu_cmd)
    finally:
        http_server.terminate()


def cmd_vm_list(args):
    """List running debug VMs."""
    header("Running Debug VMs")
    vms = get_running_vms()
    if not vms:
        info("No running VMs found")
        return

    for name, details in vms.items():
        ok(f"{name} — PID {details['pid']}")
        # Try to read config
        config = load_state(f"vms/{name}-config")
        if config:
            if config.get("kernel"):
                info(f"  kernel: {config['kernel']}")
            if config.get("gdb"):
                info(f"  GDB stub: enabled")
            if config.get("kgdb"):
                info(f"  kgdb: enabled")


def cmd_vm_stop(args):
    """Stop a running VM."""
    header("Stop Debug VM")
    vm_name = args.vm_id
    if not vm_name:
        vms = get_running_vms()
        if len(vms) == 0:
            info("No running VMs")
            return
        elif len(vms) == 1:
            vm_name = list(vms.keys())[0]
        else:
            info("Running VMs:")
            for name in vms:
                print(f"    {name}")
            vm_name = input("  Stop which VM? ").strip()

    stop_vm(vm_name)


def cmd_vm_status(args):
    """Show detailed VM status."""
    header("VM Status")
    vms = get_running_vms()
    if not vms:
        info("No running VMs")
        return

    for name, details in vms.items():
        subheader(f"VM: {name}")
        pid = details["pid"]
        ok(f"PID: {pid}")

        # Get process info
        rc, out = run_quiet(f"ps -p {pid} -o %cpu,%mem,etime,args --no-headers")
        if rc == 0:
            parts = out.split(None, 3)
            if len(parts) >= 4:
                info(f"CPU: {parts[0]}%  MEM: {parts[1]}%  Uptime: {parts[2]}")


# ── Cloud-init HTTP Server (official QEMU approach) ──────────────────

def _find_free_port(start: int = 8700, end: int = 8800) -> int:
    """Find a free TCP port on the host."""
    for port in range(start, end):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("", port))
                return port
        except OSError:
            continue
    return None


def generate_cloud_init_files(password: str = "ubuntu") -> str:
    """
    Write cloud-init user-data, meta-data, and vendor-data to a directory.
    Returns the directory path so it can be served over HTTP.
    """
    files_dir = os.path.join(DEFAULT_STATE_DIR, "cloud-init-files")
    os.makedirs(files_dir, exist_ok=True)

    # Collect SSH public keys
    ssh_user = os.environ.get("SUDO_USER") or os.environ.get("USER") or ""
    ssh_home = os.path.expanduser(f"~{ssh_user}") if ssh_user else os.path.expanduser("~")
    pubkeys = []
    for keyfile in ["id_ed25519.pub", "id_rsa.pub", "id_ecdsa.pub", "id_dsa.pub"]:
        path = os.path.join(ssh_home, ".ssh", keyfile)
        if os.path.isfile(path):
            with open(path) as f:
                key = f.read().strip()
            if key:
                pubkeys.append(key)

    ssh_keys_block = ""
    if pubkeys:
        ssh_keys_block = "\n    ssh_authorized_keys:\n" + "".join(f"      - {k}\n" for k in pubkeys)
    else:
        warn("No SSH public keys found — console autologin will be your only access")

    user_data = f"""\
#cloud-config
users:
  - name: ubuntu
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: false
    plain_text_passwd: {password}{ssh_keys_block}

chpasswd:
  expire: false
ssh_pwauth: true
hostname: krowbar-debug

bootcmd:
  - [ sh, -c, 'passwd -u ubuntu 2>/dev/null || true' ]
  - [ sh, -c, 'echo "ubuntu:{password}" | chpasswd' ]

write_files:
  - path: /etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf
    permissions: '0644'
    content: |
      [Service]
      ExecStart=
      ExecStart=-/sbin/agetty --autologin ubuntu --noclear %I $TERM

runcmd:
  - systemctl daemon-reload
  - systemctl restart serial-getty@ttyS0
"""

    meta_data = "instance-id: krowbar-debug-vm\nlocal-hostname: krowbar-debug\n"

    with open(os.path.join(files_dir, "user-data"), "w") as f:
        f.write(user_data)
    with open(os.path.join(files_dir, "meta-data"), "w") as f:
        f.write(meta_data)
    with open(os.path.join(files_dir, "vendor-data"), "w") as f:
        f.write("")  # required by cloud-init

    return files_dir


def start_cloud_init_server(files_dir: str, port: int):
    """Start a Python HTTP server serving cloud-init files. Returns the Popen object."""
    import subprocess
    proc = subprocess.Popen(
        ["python3", "-m", "http.server", str(port), "--directory", files_dir],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.3)  # give it a moment to bind
    return proc


# ── Cloud Image Fetcher ──────────────────────────────────────────────

CLOUD_IMAGE_URLS = {
    "noble":  "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
    "jammy":  "https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img",
    "focal":  "https://cloud-images.ubuntu.com/focal/current/focal-server-cloudimg-amd64.img",
}


def fetch_rootfs(release: str = "noble", output_dir: str = None, force: bool = False) -> str:
    """
    Ensure an Ubuntu cloud image is available locally.
    If force=False, returns the existing path without re-downloading.
    If force=True, always re-downloads (replaces existing file).
    Returns the local path on success, or None on failure.
    """
    if release not in CLOUD_IMAGE_URLS:
        err(f"Unknown release: '{release}'")
        info(f"Available: {', '.join(CLOUD_IMAGE_URLS.keys())}")
        return None

    output_dir = output_dir or DEFAULT_STATE_DIR
    os.makedirs(output_dir, exist_ok=True)

    url = CLOUD_IMAGE_URLS[release]
    filename = url.split("/")[-1]
    output_path = os.path.join(output_dir, filename)

    if os.path.isfile(output_path) and not force:
        return output_path

    info(f"Downloading Ubuntu {release} cloud image...")
    info(f"URL: {url}")
    info(f"Destination: {output_path}")
    print()

    if which("wget"):
        rc = os.system(f"wget -q --show-progress -O {output_path} {url}")
    elif which("curl"):
        rc = os.system(f"curl -L --progress-bar -o {output_path} {url}")
    else:
        err("Neither wget nor curl found. Install one to download images.")
        return None

    if rc != 0 or not os.path.isfile(output_path):
        err("Download failed")
        if os.path.isfile(output_path):
            os.unlink(output_path)
        return None

    print()
    ok(f"Downloaded: {output_path}")
    return output_path


def cmd_vm_fetch_rootfs(args):
    """Handle 'krowbar vm fetch-rootfs' — always re-downloads to get the latest image."""
    release = args.release
    output_dir = args.output

    if release not in CLOUD_IMAGE_URLS:
        err(f"Unknown release: '{release}'")
        info(f"Available: {', '.join(CLOUD_IMAGE_URLS.keys())}")
        sys.exit(1)

    header(f"Fetch rootfs — Ubuntu {release}")

    path = fetch_rootfs(release=release, output_dir=output_dir, force=True)
    if not path:
        sys.exit(1)
    info(f"Use with: krowbar vm debug --kernel /boot/vmlinuz-$(uname -r) --rootfs {path}")


# ── Split-Pane Debug Session ─────────────────────────────────────────

def _wait_for_port(host: str, port: int, timeout: int = 60) -> bool:
    """Poll host:port until it accepts connections or timeout expires."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection((host, port), timeout=1)
            s.close()
            return True
        except (ConnectionRefusedError, OSError):
            time.sleep(0.5)
    return False


def cmd_vm_debug(args):
    """Launch QEMU + GDB in a vertical tmux split (QEMU left, GDB right)."""
    arch = kernel_arch()
    require_tool("tmux", "apt install tmux")
    require_tool(f"qemu-system-{arch}", f"apt install qemu-system-{arch}")

    # Re-exec as root if needed — tmux panes each get their own PTY so
    # sudo credential caching doesn't carry over. Running the whole session
    # as root means pane commands don't need sudo at all.
    if os.geteuid() != 0:
        info("Re-running with sudo (required for QEMU + GDB)...")
        os.execvp("sudo", ["sudo"] + sys.argv)

    header("Debug Session — QEMU + GDB")
    ensure_config_dirs()

    # Auto-download Noble rootfs to the default path if missing
    default_rootfs = os.path.join(DEFAULT_STATE_DIR, "noble-server-cloudimg-amd64.img")
    if not os.path.isfile(default_rootfs):
        info("Default rootfs not found, downloading Ubuntu Noble cloud image...")
        info("(Run 'krowbar vm fetch-rootfs' to update it later)")
        if not fetch_rootfs(release="noble", force=False):
            err("Could not obtain rootfs. Run 'krowbar vm fetch-rootfs' manually.")
            sys.exit(1)

    port = getattr(args, "port", 1234)
    password = getattr(args, "password", "ubuntu")
    session = "krowbar-debug"
    krowbar_bin = os.path.abspath(sys.argv[0])

    vm_cmd = f"{krowbar_bin} vm launch --yes --password {password}"
    gdb_cmd = f"{krowbar_bin} gdb --port {port} --wait"

    in_tmux = bool(os.environ.get("TMUX"))

    if in_tmux:
        # Already in tmux — split current window vertically
        info("Splitting current tmux window (GDB → right pane)...")
        os.system(f"tmux split-window -h '{gdb_cmd}'")
        info("Starting VM in left pane...")
        os.system(vm_cmd)
    else:
        # Create a new tmux session
        info(f"Creating tmux session '{session}'...")
        os.system(f"tmux kill-session -t {session} 2>/dev/null; true")
        os.system(f"tmux new-session -d -s {session}")
        # Alt+Left / Alt+Right to switch panes (session-scoped, won't affect other sessions)
        os.system(f"tmux bind-key -T root M-Left  select-pane -t {session}:0.0")
        os.system(f"tmux bind-key -T root M-Right select-pane -t {session}:0.1")
        # Left pane: QEMU
        os.system(f"tmux send-keys -t {session}:0.0 '{vm_cmd}' Enter")
        # Right pane: GDB (--wait will poll until stub is up)
        os.system(f"tmux split-window -h -t {session}:0.0")
        os.system(f"tmux send-keys -t {session}:0.1 '{gdb_cmd}' Enter")
        # Select left pane so user watches the boot
        os.system(f"tmux select-pane -t {session}:0.0")
        info("Attaching (Alt+Left/Right to switch panes, Ctrl+B D to detach)...")
        os.execvp("tmux", ["tmux", "attach-session", "-t", session])
