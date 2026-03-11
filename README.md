# krowbar — Linux Kernel Debug Harness

A unified debug environment manager for kernel engineers. Cuts through the setup
friction of GDB symbol resolution, ftrace filter configuration, BPF program
scaffolding, perf workflow invocation, and QEMU debug VM lifecycle management.

## Quick Start

```bash
# Install (symlink to ~/.local/bin)
chmod +x install.sh && ./install.sh

# Verify your environment
krowbar doctor

# Install all missing dependencies (apt packages, dbgsym, FlameGraph)
krowbar install-deps

# Interactive TUI mode
krowbar --interactive

# Or use CLI directly
krowbar gdb                    # GDB kernel debug (auto-resolves symbols)
krowbar trace sched            # Trace scheduler subsystem
krowbar bpf biolatency         # Run biolatency bpftrace program
krowbar perf flamegraph -d 30  # 30-second flamegraph
krowbar vm launch --kernel /boot/vmlinuz-$(uname -r) --rootfs disk.img --gdb
```

## Modules

### `krowbar gdb` — GDB Kernel Debugging

The #1 pain point: getting symbols right.

```bash
# Auto-resolve symbols for running kernel, connect to QEMU on :1234
krowbar gdb

# Specify kernel version (e.g., debugging a different kernel in QEMU)
krowbar gdb --kernel 6.5.0-44-generic

# Point to a custom vmlinux
krowbar gdb --vmlinux /path/to/vmlinux --port 9999

# Use kgdb over serial instead of QEMU stub
krowbar gdb --kgdb /dev/ttyS0
```

What it does automatically:
- Finds vmlinux with debug symbols (checks `/usr/lib/debug/boot/`, etc.)
- If not found, installs the correct `linux-image-*-dbgsym` package
- Sets up the Ubuntu ddeb repository if needed
- Validates Build IDs between vmlinux and running kernel (`/sys/kernel/notes`)
- Generates a complete `.gdbinit` with module search paths
- Loads kernel GDB helper scripts (`lx-dmesg`, `lx-ps`, `lx-lsmod`, etc.)
- Launches GDB connected to the target

### `krowbar trace` — ftrace Subsystem Tracing

```bash
krowbar trace --list           # Show available presets
krowbar trace sched            # Scheduler tracing
krowbar trace net-rx --graph   # Network RX with function_graph tracer
krowbar trace block -d 10 -o block-trace.txt
krowbar trace -f my_custom_function -f another_function
```

Presets: `sched`, `net-rx`, `net-tx`, `block`, `mm`, `irq`, `fs`

Each preset includes curated function filters AND trace events for that
subsystem, so you don't have to remember which functions to trace.

### `krowbar bpf` — BPF Tracing Programs

```bash
krowbar bpf --list             # Available bpftrace templates
krowbar bpf biolatency         # Block I/O latency histogram
krowbar bpf tcplife            # TCP session lifetimes
krowbar bpf execsnoop          # Trace new process execution
krowbar bpf runqlat            # Scheduler run queue latency
krowbar bpf --custom my.bt     # Run your own bpftrace script

# Generate a libbpf-based program skeleton
krowbar bpf --scaffold my-tracer
cd my-tracer && make
```

Templates: `biolatency`, `tcplife`, `execsnoop`, `runqlat`, `cachestat`,
`syscount`, `offcputime`

### `krowbar perf` — perf Profiling Workflows

```bash
krowbar perf --list            # Available workflows
krowbar perf cpu-hotspot       # Where are CPU cycles going?
krowbar perf cache-miss        # L1/L2/LLC cache miss analysis
krowbar perf ctx-switch        # Context switch patterns
krowbar perf flamegraph -d 30  # 30-second flamegraph
krowbar perf cpu-hotspot --pid 1234 --flamegraph
krowbar perf lock-contention -d 20
```

Workflows: `cpu-hotspot`, `cache-miss`, `ctx-switch`, `irq-lat`,
`flamegraph`, `mem-access`, `lock-contention`

### `krowbar vm` — QEMU VM Manager

```bash
# Launch a debug VM with GDB stub enabled
krowbar vm launch --kernel /boot/vmlinuz-$(uname -r) \
                  --rootfs rootfs.img --gdb

# Launch with kgdb
krowbar vm launch --kernel ./bzImage --initrd ./initramfs.img --kgdb

# VM lifecycle
krowbar vm list
krowbar vm stop
krowbar vm status
```

Debug VMs are launched with sensible defaults:
- `nokaslr` (required for reliable GDB breakpoints)
- `console=ttyS0 earlyprintk=serial` (serial console in terminal)
- `loglevel=7 debug` (verbose kernel output)
- KVM acceleration when available
- SSH forwarded on port 2222
- GDB stub frozen on start (`-S`) so you can set breakpoints before boot

### `krowbar doctor` — Environment Check

Verifies: tool availability, kernel debug symbols, kernel config options
(`CONFIG_FTRACE`, `CONFIG_BPF_SYSCALL`, `CONFIG_KGDB`, etc.), tracefs/debugfs
mounts, BTF availability, KVM access.

### `krowbar status` — Current State

Shows running VMs, active ftrace sessions, last GDB configuration, and
debug symbol availability.

## TUI Mode

`krowbar --interactive` (or just `krowbar` with no arguments) launches a
curses-based menu. Navigate with arrow keys or vim keys (j/k), press Enter
or the hotkey letter to select. Esc goes back, q quits.

The TUI is intentionally lightweight — it's a selector that dispatches to
the CLI modules, not a full windowed application.

## Configuration

Config: `~/.config/krowbar/config.yaml` (or JSON)
State: `~/.local/state/krowbar/`

## Dependencies

The fastest way to get everything installed:

```bash
# Install all dependencies at once
krowbar install-deps

# Or scope it to what you need
krowbar install-deps gdb          # Just GDB + QEMU + dbgsym
krowbar install-deps bpf,perf     # Just BPF + perf tools
krowbar install-deps dbgsym       # Just kernel debug symbols

# Preview without installing
krowbar install-deps --dry-run

# Skip confirmation prompts (for scripting)
krowbar install-deps -y
```

`doctor --fix` also offers to install anything missing:

```bash
krowbar doctor --fix
```

**What gets installed:**

Required: `gdb`, `qemu-system-x86`, `binutils`
Tracing: `bpftrace`, `bpftool`, `libbpf-dev`, `libelf-dev`, `linux-tools-generic`, `linux-tools-$(uname -r)`
VM extras: `ovmf`
Debug symbols: `linux-image-*-dbgsym` (sets up the Ubuntu ddeb repo if needed)
Optional: [FlameGraph](https://github.com/brendangregg/FlameGraph) (cloned from GitHub)

Manual install if you prefer:
```bash
sudo apt install gdb qemu-system-x86 binutils bpftrace bpftool \
    libbpf-dev libelf-dev linux-tools-generic linux-tools-$(uname -r)
```

## Project Layout

```
krowbar/
├── krowbar              # Main CLI entry point
├── install.sh           # Installer (symlinks to PATH)
├── README.md
└── modules/
    ├── __init__.py      # Shared utilities (colors, kernel helpers, config)
    ├── gdb_debug.py     # GDB symbol resolution + session launcher
    ├── vm_manager.py    # QEMU VM lifecycle
    ├── ftrace.py        # ftrace subsystem presets
    ├── bpf_trace.py     # bpftrace templates + libbpf scaffolding
    ├── perf_profile.py  # perf workflow runner
    ├── install_deps.py  # Dependency package installer
    ├── doctor.py        # Dependency checker
    ├── status.py        # State reporter
    └── tui.py           # Curses TUI selector
```
