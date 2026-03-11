"""
krowbar: status — show current debug state
"""

import os
from modules import (
    C, info, ok, warn, header, subheader,
    running_kernel_version,
    find_vmlinux, find_tracefs,
    load_state, DEFAULT_STATE_DIR,
)
from modules.vm_manager import get_running_vms


def cmd_status(args):
    """Show current debug environment status."""
    header("krowbar Status")

    # ── Kernel ───────────────────────────────────────────────
    subheader("Kernel")
    ver = running_kernel_version()
    info(f"Running: {ver}")
    vmlinux = find_vmlinux(ver)
    if vmlinux:
        ok(f"Debug symbols: {vmlinux}")
    else:
        warn(f"Debug symbols: not found")

    # ── Running VMs ──────────────────────────────────────────
    subheader("Debug VMs")
    vms = get_running_vms()
    if vms:
        for name, details in vms.items():
            ok(f"{name} — PID {details['pid']}")
    else:
        info("No running debug VMs")

    # ── Active GDB session ───────────────────────────────────
    subheader("GDB Session")
    gdb_state = load_state("gdb_session")
    if gdb_state:
        info(f"Last session kernel: {gdb_state.get('kernel_version', '?')}")
        info(f"vmlinux: {gdb_state.get('vmlinux', '?')}")
        info(f"Target: {gdb_state.get('remote_target', '?')}")
        init = gdb_state.get('init_path')
        if init and os.path.isfile(init):
            ok(f"GDB init: {init}")
            info(f"Reconnect: gdb -q -x {init}")
    else:
        info("No previous GDB session")

    # ── Ftrace state ─────────────────────────────────────────
    subheader("Ftrace")
    tfs = find_tracefs()
    if tfs:
        try:
            with open(f"{tfs}/current_tracer") as f:
                tracer = f.read().strip()
            with open(f"{tfs}/tracing_on") as f:
                active = f.read().strip() == "1"
            if tracer != "nop":
                status = f"{C.BGRN}ACTIVE{C.RST}" if active else f"{C.BYEL}PAUSED{C.RST}"
                info(f"Tracer: {tracer} [{status}]")
            else:
                info("No active tracer")
        except (PermissionError, FileNotFoundError):
            warn("Cannot read ftrace state (need root)")
    else:
        warn("tracefs not available")
