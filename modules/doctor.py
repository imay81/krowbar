"""
krowbar: doctor — dependency verification
"""

import os
import sys
from modules import (
    C, info, ok, warn, err, header, subheader,
    run_quiet, which,
    running_kernel_version, kernel_arch,
    find_vmlinux, find_tracefs, find_debugfs,
    available_tracers, TOOL_DEPS,
)


def cmd_doctor(args):
    """Comprehensive dependency and environment check."""
    header("krowbar doctor")

    all_ok = True

    # ── System Info ──────────────────────────────────────────
    subheader("System")
    info(f"Kernel  : {running_kernel_version()}")
    info(f"Arch    : {kernel_arch()}")
    rc, distro = run_quiet("lsb_release -ds 2>/dev/null || cat /etc/os-release 2>/dev/null | head -1")
    if rc == 0:
        info(f"Distro  : {distro}")

    # ── Required Tools ───────────────────────────────────────
    subheader("Tool Dependencies")
    for name, dep in TOOL_DEPS.items():
        path = which(dep["binary"])
        optional = dep.get("optional", False)
        modules = ", ".join(dep["required_for"])
        if path:
            ok(f"{name:25s} → {path}")
        elif optional:
            warn(f"{name:25s} — not found (optional, for: {modules})")
            info(f"  {'':25s}   install: {dep['package']}")
        else:
            err(f"{name:25s} — MISSING (required for: {modules})")
            info(f"  {'':25s}   install: {dep['package']}")
            all_ok = False

    # ── Kernel Debug Symbols ─────────────────────────────────
    subheader("Debug Symbols")
    vmlinux = find_vmlinux()
    if vmlinux:
        ok(f"vmlinux: {vmlinux}")
        # Check if it actually has debug info
        rc, out = run_quiet(f"file {vmlinux}")
        if "debug_info" in out or "not stripped" in out:
            ok(f"Debug info present")
        else:
            warn(f"vmlinux may not contain debug symbols")
    else:
        ver = running_kernel_version()
        warn(f"vmlinux not found for kernel {ver}")
        info(f"Install with: sudo apt install linux-image-unsigned-{ver}-dbgsym")
        info(f"(May need ddeb repository — run 'krowbar gdb' for guided setup)")

    # ── Kernel Config ────────────────────────────────────────
    subheader("Kernel Configuration")
    config_paths = [
        f"/boot/config-{running_kernel_version()}",
        "/proc/config.gz",
    ]
    config_found = False
    for cp in config_paths:
        if os.path.exists(cp):
            config_found = True
            ok(f"Kernel config: {cp}")

            # Check important debug options
            if cp.endswith(".gz"):
                rc, content = run_quiet(f"zcat {cp}")
            else:
                rc, content = run_quiet(f"cat {cp}")

            if rc == 0:
                checks = {
                    "CONFIG_DEBUG_INFO": "Debug symbols in kernel",
                    "CONFIG_KGDB": "kgdb support",
                    "CONFIG_KGDB_SERIAL_CONSOLE": "kgdb serial console",
                    "CONFIG_FTRACE": "ftrace support",
                    "CONFIG_FUNCTION_TRACER": "Function tracer",
                    "CONFIG_FUNCTION_GRAPH_TRACER": "Function graph tracer",
                    "CONFIG_BPF_SYSCALL": "BPF syscall",
                    "CONFIG_BPF_JIT": "BPF JIT compiler",
                    "CONFIG_KPROBES": "Kprobes",
                    "CONFIG_UPROBES": "Uprobes",
                    "CONFIG_PERF_EVENTS": "Perf events",
                    "CONFIG_DEBUG_INFO_BTF": "BTF debug info (for BPF CO-RE)",
                }
                for key, desc in checks.items():
                    if f"{key}=y" in content:
                        ok(f"  {key:40s} {desc}")
                    elif f"{key}=m" in content:
                        info(f"  {key:40s} {desc} (module)")
                    else:
                        warn(f"  {key:40s} {desc} — NOT SET")
            break

    if not config_found:
        warn("Kernel config not found")

    # ── Tracefs / Debugfs ────────────────────────────────────
    subheader("Trace Infrastructure")
    tfs = find_tracefs()
    if tfs:
        ok(f"tracefs: {tfs}")
        tracers = available_tracers()
        if tracers:
            info(f"Available tracers: {', '.join(tracers)}")
    else:
        warn("tracefs not mounted")
        info("Mount with: mount -t tracefs tracefs /sys/kernel/tracing")

    dfs = find_debugfs()
    if dfs:
        ok(f"debugfs: {dfs}")
    else:
        warn("debugfs not mounted")

    # ── BTF (for BPF CO-RE) ──────────────────────────────────
    if os.path.exists("/sys/kernel/btf/vmlinux"):
        ok("BTF available at /sys/kernel/btf/vmlinux")
    else:
        warn("BTF not available (needed for BPF CO-RE / bpftrace)")

    # ── KVM ──────────────────────────────────────────────────
    subheader("Virtualization")
    if os.path.exists("/dev/kvm"):
        ok("KVM available (/dev/kvm)")
        rc, _ = run_quiet("test -r /dev/kvm -a -w /dev/kvm")
        if rc == 0:
            ok("KVM accessible by current user")
        else:
            warn("KVM not accessible — add user to 'kvm' group")
    else:
        warn("KVM not available (QEMU will be slow without it)")

    # ── Summary ──────────────────────────────────────────────
    print()
    if all_ok:
        ok(f"{C.BGRN}All critical dependencies satisfied{C.RST}")
    else:
        err(f"{C.BRED}Some critical dependencies are missing{C.RST}")
        if hasattr(args, 'fix') and args.fix:
            print()
            info("Attempting to install missing dependencies...")
            from modules.install_deps import _build_install_plan, display_plan, do_install, _check_sudo
            plan = _build_install_plan("all")
            has_work = display_plan(plan)
            if has_work:
                if not _check_sudo():
                    err("Cannot obtain root privileges")
                else:
                    print()
                    resp = input(f"  Install these packages? [Y/n] ").strip().lower()
                    if resp != "n":
                        do_install(plan)
                        print()
                        info("Re-run 'krowbar doctor' to verify")
        else:
            info("Run 'krowbar doctor --fix' to install missing dependencies")
            info("Or:  'krowbar install-deps' for more control")

    return all_ok
