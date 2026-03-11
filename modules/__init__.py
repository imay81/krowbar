"""
krowbar shared utilities
"""

import os
import re
import sys
import shutil
import subprocess
import platform
import json
import hashlib
from pathlib import Path
from typing import Optional, Dict, List, Tuple

# ── ANSI Colors ──────────────────────────────────────────────────────

class C:
    """Color constants for terminal output."""
    RST   = "\033[0m"
    BOLD  = "\033[1m"
    DIM   = "\033[2m"
    RED   = "\033[31m"
    GREEN = "\033[32m"
    YELLOW= "\033[33m"
    BLUE  = "\033[34m"
    CYAN  = "\033[36m"
    WHITE = "\033[37m"
    BRED  = "\033[1;31m"
    BGRN  = "\033[1;32m"
    BYEL  = "\033[1;33m"
    BBLU  = "\033[1;34m"
    BCYN  = "\033[1;36m"

    @staticmethod
    def disable():
        for attr in dir(C):
            if attr.isupper() and not attr.startswith("_"):
                setattr(C, attr, "")


# Disable colors if not a tty
if not sys.stdout.isatty():
    C.disable()


def info(msg: str):
    print(f"  {C.BBLU}▸{C.RST} {msg}")

def ok(msg: str):
    print(f"  {C.BGRN}✓{C.RST} {msg}")

def warn(msg: str):
    print(f"  {C.BYEL}⚠{C.RST} {msg}")

def err(msg: str):
    print(f"  {C.BRED}✗{C.RST} {msg}")

def header(msg: str):
    print(f"\n{C.BCYN}{'─'*60}{C.RST}")
    print(f"  {C.BOLD}{msg}{C.RST}")
    print(f"{C.BCYN}{'─'*60}{C.RST}")

def subheader(msg: str):
    print(f"\n  {C.BOLD}{C.BLUE}{msg}{C.RST}")
    print(f"  {C.DIM}{'─'*40}{C.RST}")


# ── Shell Helpers ────────────────────────────────────────────────────

def run(cmd: str, check: bool = True, capture: bool = True,
        sudo: bool = False) -> subprocess.CompletedProcess:
    """Run a shell command and return the result."""
    if sudo and os.geteuid() != 0:
        cmd = f"sudo {cmd}"
    return subprocess.run(
        cmd, shell=True, check=check,
        capture_output=capture, text=True,
    )

def run_quiet(cmd: str) -> Tuple[int, str]:
    """Run a command, return (returncode, stdout). Never raises."""
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return r.returncode, r.stdout.strip()

def which(binary: str) -> Optional[str]:
    """Find a binary in PATH."""
    return shutil.which(binary)

def require_tool(name: str, package_hint: str = ""):
    """Fatal error if tool is not found."""
    if not which(name):
        hint = f" (install: {package_hint})" if package_hint else ""
        err(f"Required tool '{name}' not found{hint}")
        sys.exit(1)

def require_root(operation: str = "this operation"):
    """Check for root or sudo."""
    if os.geteuid() != 0:
        err(f"{operation} requires root privileges. Re-run with sudo or as root.")
        sys.exit(1)


# ── Kernel Helpers ───────────────────────────────────────────────────

def running_kernel_version() -> str:
    """Return the running kernel version string."""
    return platform.release()

def kernel_arch() -> str:
    """Return kernel architecture (x86_64, aarch64, etc.)."""
    return platform.machine()

def resolve_dbgsym_package(version: Optional[str] = None) -> str:
    """
    Determine the correct debug symbol package name for a kernel version.
    On Ubuntu, this is typically: linux-image-unsigned-<ver>-dbgsym
    or linux-image-<ver>-dbgsym
    """
    ver = version or running_kernel_version()
    # Ubuntu pattern: try unsigned first (most common for HWE/generic)
    candidates = [
        f"linux-image-unsigned-{ver}-dbgsym",
        f"linux-image-{ver}-dbgsym",
    ]
    return candidates  # let caller try each

def find_vmlinux(version: Optional[str] = None) -> Optional[str]:
    """
    Search for vmlinux with debug symbols. Check common locations:
      1. /usr/lib/debug/boot/vmlinux-<version>
      2. /usr/lib/debug/lib/modules/<version>/vmlinux
      3. /boot/vmlinux-<version>
      4. Current directory
    """
    ver = version or running_kernel_version()
    search_paths = [
        f"/usr/lib/debug/boot/vmlinux-{ver}",
        f"/usr/lib/debug/lib/modules/{ver}/vmlinux",
        f"/boot/vmlinux-{ver}",
        f"./vmlinux-{ver}",
        f"./vmlinux",
    ]
    for p in search_paths:
        if os.path.isfile(p):
            return p
    return None

def get_kernel_build_id(vmlinux_path: str) -> Optional[str]:
    """Extract the Build ID from a vmlinux ELF file using readelf."""
    rc, out = run_quiet(f"readelf -n {vmlinux_path} 2>/dev/null")
    if rc != 0:
        return None
    for line in out.splitlines():
        if "Build ID:" in line:
            return line.split("Build ID:")[-1].strip()
    return None

def get_running_kernel_build_id() -> Optional[str]:
    """Get the Build ID of the running kernel from /sys/kernel/notes.
    Parses the raw ELF notes binary directly (readelf won't work here
    since the file is a raw notes section, not a full ELF).
    """
    notes_path = "/sys/kernel/notes"
    if not os.path.exists(notes_path):
        return None
    try:
        import struct
        with open(notes_path, "rb") as f:
            data = f.read()
        # ELF note format (little-endian):
        #   namesz (4) | descsz (4) | type (4) | name (namesz, padded to 4) | desc (descsz)
        # NT_GNU_BUILD_ID = type 3, name "GNU\0"
        offset = 0
        while offset + 12 <= len(data):
            namesz, descsz, ntype = struct.unpack_from("<III", data, offset)
            offset += 12
            name_padded = (namesz + 3) & ~3
            desc_padded = (descsz + 3) & ~3
            name = data[offset:offset + namesz]
            offset += name_padded
            desc = data[offset:offset + descsz]
            offset += desc_padded
            if ntype == 3 and name.rstrip(b"\x00") == b"GNU":
                return desc.hex()
    except Exception:
        pass
    return None

def validate_symbols(vmlinux_path: str) -> Tuple[bool, str]:
    """
    Validate that a vmlinux file's Build ID matches the running kernel.
    Returns (match: bool, message: str).
    """
    vmlinux_id = get_kernel_build_id(vmlinux_path)
    running_id = get_running_kernel_build_id()

    if vmlinux_id is None:
        return False, "Could not extract Build ID from vmlinux"
    if running_id is None:
        return False, "Could not read running kernel Build ID from /sys/kernel/notes"

    if vmlinux_id == running_id:
        return True, f"Build IDs match: {vmlinux_id[:16]}..."
    else:
        return False, (
            f"Build ID MISMATCH!\n"
            f"    vmlinux : {vmlinux_id}\n"
            f"    running : {running_id}"
        )


# ── Tracefs / Debugfs Helpers ────────────────────────────────────────

def find_tracefs() -> Optional[str]:
    """Find the tracefs mount point."""
    candidates = [
        "/sys/kernel/tracing",
        "/sys/kernel/debug/tracing",
    ]
    for p in candidates:
        if os.path.isdir(p):
            return p

    # Try mounting it
    rc, _ = run_quiet("mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null")
    if rc == 0 and os.path.isdir("/sys/kernel/tracing"):
        return "/sys/kernel/tracing"
    return None

def find_debugfs() -> Optional[str]:
    """Find the debugfs mount point."""
    if os.path.isdir("/sys/kernel/debug"):
        return "/sys/kernel/debug"
    return None

def available_tracers() -> List[str]:
    """List available ftrace tracers."""
    tfs = find_tracefs()
    if not tfs:
        return []
    try:
        with open(f"{tfs}/available_tracers") as f:
            return f.read().strip().split()
    except (PermissionError, FileNotFoundError):
        return []


# ── Config Management ────────────────────────────────────────────────

def _real_home() -> str:
    """Return the invoking user's home, even when running under sudo."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        import pwd
        try:
            return pwd.getpwnam(sudo_user).pw_dir
        except KeyError:
            pass
    return os.path.expanduser("~")

DEFAULT_CONFIG_DIR = os.path.join(_real_home(), ".config", "krowbar")
DEFAULT_STATE_DIR = os.path.join(_real_home(), ".local", "state", "krowbar")

def ensure_config_dirs():
    """Create config and state directories if needed."""
    os.makedirs(DEFAULT_CONFIG_DIR, exist_ok=True)
    os.makedirs(DEFAULT_STATE_DIR, exist_ok=True)
    os.makedirs(f"{DEFAULT_STATE_DIR}/vms", exist_ok=True)
    os.makedirs(f"{DEFAULT_STATE_DIR}/traces", exist_ok=True)

def load_config(path: str) -> dict:
    """Load YAML or JSON config. Returns empty dict on failure."""
    if not os.path.isfile(path):
        return {}
    try:
        # Try JSON first (no extra dep)
        with open(path) as f:
            return json.load(f)
    except (json.JSONDecodeError, ValueError):
        pass
    try:
        import yaml
        with open(path) as f:
            return yaml.safe_load(f) or {}
    except ImportError:
        warn("PyYAML not installed; config files must be JSON")
        return {}
    except Exception:
        return {}

def save_state(key: str, data: dict):
    """Persist state to JSON file."""
    ensure_config_dirs()
    path = f"{DEFAULT_STATE_DIR}/{key}.json"
    with open(path, "w") as f:
        json.dump(data, f, indent=2)

def load_state(key: str) -> dict:
    """Load persisted state."""
    path = f"{DEFAULT_STATE_DIR}/{key}.json"
    if not os.path.isfile(path):
        return {}
    with open(path) as f:
        return json.load(f)


# ── Dependency Checks ────────────────────────────────────────────────

TOOL_DEPS = {
    "gdb": {
        "binary": "gdb",
        "package": "gdb",
        "required_for": ["gdb"],
    },
    "qemu-system": {
        "binary": f"qemu-system-{platform.machine()}",
        "package": f"qemu-system-{platform.machine()}",
        "required_for": ["vm", "gdb"],
    },
    "bpftrace": {
        "binary": "bpftrace",
        "package": "bpftrace",
        "required_for": ["bpf"],
    },
    "perf": {
        "binary": "perf",
        "package": "linux-tools-generic",
        "required_for": ["perf"],
    },
    "readelf": {
        "binary": "readelf",
        "package": "binutils",
        "required_for": ["gdb"],
    },
    "flamegraph": {
        "binary": "flamegraph.pl",
        "package": "git clone https://github.com/brendangregg/FlameGraph",
        "required_for": ["perf"],
        "optional": True,
    },
    "cloud-localds": {
        "binary": "cloud-localds",
        "package": "cloud-image-utils",
        "required_for": ["vm"],
    },
}

def check_dependencies(module: Optional[str] = None) -> List[Dict]:
    """
    Check tool dependencies. If module is specified, only check deps
    for that module. Returns list of missing tools.
    """
    missing = []
    for name, dep in TOOL_DEPS.items():
        if module and module not in dep["required_for"]:
            continue
        if not which(dep["binary"]):
            dep["name"] = name
            if not dep.get("optional"):
                missing.append(dep)
    return missing
