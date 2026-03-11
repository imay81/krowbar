"""
krowbar: install-deps — dependency package installer
=====================================================
Installs apt packages, kernel dbgsym, FlameGraph tools, and
linux-tools for the running kernel. Supports scoped installs
(e.g. only gdb-related deps, only bpf deps) and dry-run mode.
"""

import os
import sys
import subprocess
from modules import (
    C, info, ok, warn, err, header, subheader,
    run, run_quiet, which,
    running_kernel_version, kernel_arch,
    find_vmlinux, resolve_dbgsym_package,
    TOOL_DEPS,
)


# ── Package groups by scope ──────────────────────────────────────────
# Maps scope names to lists of apt packages + special install actions.
# "apt" entries get batched into a single apt install.
# "action" entries are callables for non-apt installs.

def _build_install_plan(scope: str = "all") -> dict:
    """
    Build an installation plan based on scope.
    Returns: {
        "apt_packages": [list of apt package names],
        "kernel_tools": bool,  # needs linux-tools-$(uname -r)
        "dbgsym": bool,        # needs kernel debug symbols
        "flamegraph": bool,    # needs FlameGraph from git
        "ddeb_repo": bool,     # needs ddeb repository setup
    }
    """
    plan = {
        "apt_packages": [],
        "kernel_tools": False,
        "dbgsym": False,
        "flamegraph": False,
        "ddeb_repo": False,
    }

    scopes_requested = set()
    if scope == "all":
        scopes_requested = {"gdb", "vm", "trace", "bpf", "perf", "dbgsym"}
    else:
        # Allow comma-separated: "gdb,bpf"
        scopes_requested = {s.strip() for s in scope.split(",")}

    # ── Collect apt packages from TOOL_DEPS ──────────────────
    for name, dep in TOOL_DEPS.items():
        if dep.get("optional"):
            continue  # Handle optional deps separately
        # Check if this dep's modules overlap with requested scopes
        dep_modules = set(dep["required_for"])
        if dep_modules & scopes_requested:
            if not which(dep["binary"]):
                pkg = dep["package"]
                if pkg not in plan["apt_packages"]:
                    plan["apt_packages"].append(pkg)

    # ── Scope-specific extras ────────────────────────────────
    if "perf" in scopes_requested:
        # perf needs the kernel-version-specific tools package
        ver = running_kernel_version()
        versioned_pkg = f"linux-tools-{ver}"
        if not which("perf"):
            if versioned_pkg not in plan["apt_packages"]:
                plan["kernel_tools"] = True
                plan["apt_packages"].append(versioned_pkg)

        # FlameGraph is optional but very useful
        plan["flamegraph"] = not which("flamegraph.pl")

    if "bpf" in scopes_requested:
        # bpftrace + useful libbpf dev deps
        extras = []
        if not which("bpftool"):
            extras.append("bpftool")
        # libbpf dev headers for scaffold
        rc, _ = run_quiet("dpkg -s libbpf-dev 2>/dev/null")
        if rc != 0:
            extras.append("libbpf-dev")
        rc, _ = run_quiet("dpkg -s libelf-dev 2>/dev/null")
        if rc != 0:
            extras.append("libelf-dev")
        for pkg in extras:
            if pkg not in plan["apt_packages"]:
                plan["apt_packages"].append(pkg)

    if "gdb" in scopes_requested or "dbgsym" in scopes_requested:
        if not find_vmlinux():
            plan["dbgsym"] = True
            plan["ddeb_repo"] = True

    if "vm" in scopes_requested:
        # OVMF for UEFI VMs (optional but handy)
        rc, _ = run_quiet("dpkg -s ovmf 2>/dev/null")
        if rc != 0:
            plan["apt_packages"].append("ovmf")
        # cloud-image-utils provides cloud-localds for cloud-init seed generation
        rc, _ = run_quiet("dpkg -s cloud-image-utils 2>/dev/null")
        if rc != 0:
            plan["apt_packages"].append("cloud-image-utils")

    # Deduplicate
    plan["apt_packages"] = list(dict.fromkeys(plan["apt_packages"]))

    return plan


def _check_sudo() -> bool:
    """Verify we can run sudo."""
    if os.geteuid() == 0:
        return True
    rc, _ = run_quiet("sudo -n true 2>/dev/null")
    if rc == 0:
        return True
    # Try prompting
    info("Root privileges required for package installation.")
    rc = os.system("sudo true")
    return rc == 0


def _setup_ddeb_repo() -> bool:
    """Set up the Ubuntu dbgsym (ddeb) repository."""
    subheader("Configuring dbgsym repository")

    # Check if already configured
    rc, out = run_quiet("grep -r 'ddebs.ubuntu.com' /etc/apt/sources.list.d/ 2>/dev/null")
    if rc == 0 and out.strip():
        ok("ddeb repository already configured")
        return True

    info("Adding Ubuntu ddeb (dbgsym) repository...")

    commands = [
        # Get codename
        'codename=$(lsb_release -cs) && '
        'echo "deb http://ddebs.ubuntu.com ${codename} main restricted universe multiverse" | '
        'sudo tee /etc/apt/sources.list.d/ddebs.list > /dev/null && '
        'echo "deb http://ddebs.ubuntu.com ${codename}-updates main restricted universe multiverse" | '
        'sudo tee -a /etc/apt/sources.list.d/ddebs.list > /dev/null',

        # Import the signing key
        'sudo apt-key adv --keyserver keyserver.ubuntu.com '
        '--recv-keys F2EDC64DC5AEE1F6B9C621F0C8CAB6595FDFF622 2>/dev/null || '
        'sudo apt install -y ubuntu-dbgsym-keyring 2>/dev/null',

        # Update just the ddeb source
        'sudo apt update -o Dir::Etc::sourcelist="sources.list.d/ddebs.list" '
        '-o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0" 2>/dev/null',
    ]

    for cmd in commands:
        rc = os.system(cmd)
        if rc != 0:
            warn(f"Command returned {rc} (may be non-fatal)")

    # Verify
    rc, _ = run_quiet("grep -r 'ddebs.ubuntu.com' /etc/apt/sources.list.d/ 2>/dev/null")
    if rc == 0:
        ok("ddeb repository configured")
        return True
    else:
        err("Failed to configure ddeb repository")
        print(f"""
  {C.BYEL}Manual setup:{C.RST}
    echo "deb http://ddebs.ubuntu.com $(lsb_release -cs) main restricted universe multiverse" | \\
      sudo tee /etc/apt/sources.list.d/ddebs.list
    echo "deb http://ddebs.ubuntu.com $(lsb_release -cs)-updates main restricted universe multiverse" | \\
      sudo tee -a /etc/apt/sources.list.d/ddebs.list
    sudo apt install ubuntu-dbgsym-keyring
    sudo apt update
""")
        return False


def _install_dbgsym() -> bool:
    """Install kernel debug symbol package."""
    ver = running_kernel_version()
    subheader(f"Installing debug symbols for kernel {ver}")

    candidates = resolve_dbgsym_package(ver)
    for pkg in candidates:
        info(f"Trying: {pkg}")
        rc, _ = run_quiet(f"apt-cache show {pkg} 2>/dev/null")
        if rc == 0:
            info(f"Package found. Installing...")
            rc2 = os.system(f"sudo apt-get install -y {pkg}")
            if rc2 == 0:
                ok(f"Installed {pkg}")
                return True
            else:
                warn(f"Failed to install {pkg}")
        else:
            info(f"{pkg} not in repos, trying next...")

    err(f"Could not install debug symbols for kernel {ver}")
    return False


def _install_flamegraph() -> bool:
    """Install FlameGraph tools from GitHub."""
    subheader("Installing FlameGraph tools")

    install_dir = "/opt/FlameGraph"
    if os.path.isdir(install_dir):
        ok(f"FlameGraph already present at {install_dir}")
    else:
        info(f"Cloning FlameGraph to {install_dir}...")
        rc = os.system(
            f"sudo git clone --depth 1 "
            f"https://github.com/brendangregg/FlameGraph.git {install_dir} 2>&1"
        )
        if rc != 0:
            # Try user-local install
            local_dir = os.path.expanduser("~/FlameGraph")
            warn(f"Could not install to {install_dir}, trying {local_dir}...")
            rc = os.system(
                f"git clone --depth 1 "
                f"https://github.com/brendangregg/FlameGraph.git {local_dir} 2>&1"
            )
            if rc != 0:
                err("Failed to clone FlameGraph repository")
                info("Manual install: git clone https://github.com/brendangregg/FlameGraph.git")
                return False
            install_dir = local_dir

    # Symlink into PATH
    for script in ["flamegraph.pl", "stackcollapse-perf.pl"]:
        src = os.path.join(install_dir, script)
        if os.path.isfile(src):
            # Try /usr/local/bin first, fallback to ~/.local/bin
            for dest_dir in ["/usr/local/bin", os.path.expanduser("~/.local/bin")]:
                dest = os.path.join(dest_dir, script)
                try:
                    os.makedirs(dest_dir, exist_ok=True)
                    if os.path.exists(dest):
                        os.unlink(dest)
                    os.symlink(src, dest)
                    ok(f"Linked {script} → {dest}")
                    break
                except PermissionError:
                    continue

    return True


# ── Display Plan ─────────────────────────────────────────────────────

def display_plan(plan: dict):
    """Show what will be installed."""
    anything = False

    if plan["apt_packages"]:
        anything = True
        subheader("apt packages")
        for pkg in plan["apt_packages"]:
            installed = _is_pkg_installed(pkg)
            if installed:
                ok(f"  {pkg} (already installed)")
            else:
                info(f"  {pkg}")

    if plan["ddeb_repo"]:
        anything = True
        subheader("Repository setup")
        info("  Ubuntu ddeb (dbgsym) repository")

    if plan["dbgsym"]:
        anything = True
        ver = running_kernel_version()
        subheader("Debug symbols")
        info(f"  linux-image-*-{ver}-dbgsym")

    if plan["flamegraph"]:
        anything = True
        subheader("External tools")
        info("  FlameGraph (github.com/brendangregg/FlameGraph)")

    if not anything:
        ok("All dependencies already satisfied — nothing to install!")

    return anything


def _is_pkg_installed(pkg: str) -> bool:
    """Check if an apt package is installed."""
    rc, _ = run_quiet(f"dpkg -s {pkg} 2>/dev/null | grep -q 'Status: install ok installed'")
    return rc == 0


# ── Main Installer ───────────────────────────────────────────────────

def do_install(plan: dict, dry_run: bool = False) -> bool:
    """Execute the installation plan. Returns True if all succeeded."""
    success = True

    if dry_run:
        info("Dry run — no changes will be made")
        display_plan(plan)
        return True

    # 1. apt packages
    # Filter to only packages not already installed
    to_install = [p for p in plan["apt_packages"] if not _is_pkg_installed(p)]
    if to_install:
        subheader(f"Installing {len(to_install)} apt package(s)")
        info(f"Packages: {', '.join(to_install)}")

        # Update apt cache first
        info("Updating package cache...")
        os.system("sudo apt-get update -qq 2>/dev/null")

        cmd = f"sudo apt-get install -y {' '.join(to_install)}"
        info(f"Running: {cmd}")
        rc = os.system(cmd)
        if rc == 0:
            ok(f"Installed: {', '.join(to_install)}")
        else:
            err(f"apt install failed (exit {rc})")
            warn("Some packages may have installed successfully. Run 'krowbar doctor' to check.")
            success = False

    # 2. ddeb repo + dbgsym
    if plan["ddeb_repo"]:
        if not _setup_ddeb_repo():
            success = False

    if plan["dbgsym"]:
        if plan["ddeb_repo"]:
            # Refresh cache after adding ddeb repo
            os.system("sudo apt-get update -qq 2>/dev/null")
        if not _install_dbgsym():
            success = False

    # 3. FlameGraph
    if plan["flamegraph"]:
        if not _install_flamegraph():
            success = False

    return success


# ── CLI Entry Point ──────────────────────────────────────────────────

VALID_SCOPES = ["all", "gdb", "vm", "trace", "bpf", "perf", "dbgsym"]

def cmd_install_deps(args):
    """Handle the 'krowbar install-deps' subcommand."""
    scope = args.scope
    dry_run = args.dry_run
    auto_yes = args.yes

    # Validate scope
    scopes = {s.strip() for s in scope.split(",")}
    for s in scopes:
        if s not in VALID_SCOPES:
            err(f"Unknown scope: '{s}'")
            print(f"\n  {C.BOLD}Valid scopes:{C.RST} {', '.join(VALID_SCOPES)}")
            print(f"  Combine with commas: krowbar install-deps gdb,bpf\n")
            sys.exit(1)

    header(f"krowbar install-deps — scope: {scope}")

    # Build the plan
    plan = _build_install_plan(scope)

    # Show what we'll do
    has_work = display_plan(plan)
    if not has_work:
        return

    if dry_run:
        print(f"\n  {C.DIM}(dry run — nothing installed){C.RST}")
        return

    # Confirm
    if not auto_yes:
        print()
        resp = input(f"  Proceed with installation? [Y/n] ").strip().lower()
        if resp == "n":
            info("Aborted")
            return

    # Check sudo
    if not _check_sudo():
        err("Cannot obtain root privileges. Run with sudo or as root.")
        sys.exit(1)

    # Execute
    print()
    success = do_install(plan)

    # Summary
    print()
    if success:
        ok(f"{C.BGRN}All dependencies installed successfully{C.RST}")
        info("Run 'krowbar doctor' to verify your environment")
    else:
        warn("Some installations failed — check output above")
        info("Run 'krowbar doctor' to see what's still missing")
