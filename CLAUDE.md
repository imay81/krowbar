# CLAUDE.md — krowbar project context

## What is this?

krowbar is a Linux kernel debug harness — a Python CLI tool that automates the
tedious setup of kernel debugging environments. It manages GDB symbol resolution,
ftrace filter configuration, BPF program scaffolding, perf workflow invocation,
and QEMU debug VM lifecycle. The name is a play on "crowbar" (prying open the
kernel) with a `k` prefix for kernel.

The target user is a Linux systems engineer working across firmware, kernel, and
userspace on Ubuntu-based systems.

## Project layout

```
krowbar                  Entry point. Argparse CLI with subcommands.
                         Dispatches to modules/ via lazy imports.
install.sh               Symlinks `krowbar` into PATH.
modules/
  __init__.py            Shared utilities: ANSI colors (class C), output helpers
                         (info/ok/warn/err/header/subheader), shell helpers
                         (run/run_quiet/which), kernel helpers (version detection,
                         vmlinux search, Build ID validation, tracefs/debugfs
                         discovery), config/state management, TOOL_DEPS dict,
                         dependency checking.
  gdb_debug.py           GDB kernel debug: symbol resolution, dbgsym package
                         installation, .gdbinit generation, session launcher.
  vm_manager.py          QEMU VM lifecycle: command builder, PID tracking,
                         launch/list/stop/status.
  ftrace.py              ftrace: TRACE_PRESETS dict (sched, net-rx, net-tx,
                         block, mm, irq, fs), FtraceSession class wrapping
                         tracefs sysfs writes.
  bpf_trace.py           BPF: BPFTRACE_TEMPLATES dict, libbpf skeleton
                         generator (scaffold command).
  perf_profile.py        perf: PERF_WORKFLOWS dict, flamegraph generation,
                         workflow executor.
  install_deps.py        Dependency installer: builds scoped install plans,
                         handles ddeb repo setup, dbgsym packages, FlameGraph
                         clone, apt batch install.
  doctor.py              Environment checker: tools, symbols, kernel config
                         options, tracefs/debugfs/BTF/KVM. Supports --fix.
  status.py              State reporter: running VMs, last GDB session,
                         active ftrace.
  tui.py                 Curses TUI: lightweight menu selector with hotkeys,
                         submenus for trace/bpf/perf presets. Dispatches back
                         to CLI.
```

## Architecture decisions

- **Pure Python 3, no external deps.** Only stdlib (argparse, curses, subprocess,
  json, os, platform, etc). No pip requirements. This is intentional — the tool
  must work on a fresh Ubuntu box with just python3 installed.
- **Lazy module imports.** The entry point only imports the module for the
  selected subcommand. This keeps startup fast and avoids import errors if
  optional functionality isn't needed.
- **Every module has a `cmd_<name>(args)` entry point** that receives the
  argparse namespace. This is the contract between the CLI dispatcher and
  modules.
- **Shared utilities live in `modules/__init__.py`.** All modules import from
  there. If you add a new utility function, it goes here.
- **Output uses `info()`, `ok()`, `warn()`, `err()`, `header()`, `subheader()`**
  from `__init__.py`. Never raw `print()` for user-facing output. These handle
  color and consistent formatting.
- **Shell commands use `run()` or `run_quiet()`.** Never bare `os.system()`
  except when we intentionally want the output to go directly to the terminal
  (e.g. apt install, QEMU launch).
- **State is stored as JSON** in `~/.local/state/krowbar/`. Config in
  `~/.config/krowbar/`. Use `save_state()`/`load_state()` helpers.
- **The TUI is a thin selector, not a full app.** It dispatches back to the CLI
  by exec-ing `krowbar <subcommand>`. Don't try to make it do complex
  interactions — that's what the CLI is for.

## Key data structures

- **`TOOL_DEPS`** (`__init__.py`): Dict mapping tool names to
  `{binary, package, required_for, optional?}`. Used by doctor and install-deps.
  When adding a new external dependency, add it here.
- **`TRACE_PRESETS`** (`ftrace.py`): Dict mapping subsystem names to
  `{desc, functions[], events[], options[]}`. Add new ftrace presets here.
- **`BPFTRACE_TEMPLATES`** (`bpf_trace.py`): Dict mapping template names to
  `{desc, script}`. The script is a raw bpftrace program string.
- **`PERF_WORKFLOWS`** (`perf_profile.py`): Dict mapping workflow names to
  `{desc, record_cmd, report_cmd, events, notes}`. `{target}` and `{duration}`
  are format placeholders filled at runtime.

## Adding a new module

1. Create `modules/new_module.py` with a `cmd_newmodule(args)` function.
2. Add the subparser in `krowbar` (the entry point) under the argparse section.
3. Add the dispatch case in the `if/elif` chain at the bottom of `main()`.
4. Add any new external tool deps to `TOOL_DEPS` in `__init__.py`.
5. Add a menu entry in `MAIN_MENU` (or a submenu) in `tui.py`.
6. Update the docstring at the top of `krowbar`.

## Adding a new ftrace preset / bpf template / perf workflow

Just add an entry to the relevant dict (`TRACE_PRESETS`, `BPFTRACE_TEMPLATES`,
`PERF_WORKFLOWS`). The `--list` commands and TUI submenus pick them up
automatically. For TUI submenus, also add the entry to the corresponding
`*_SUBMENU` list in `tui.py`.

## Testing

There are no automated tests yet. To verify changes:

```bash
# Syntax check all modules
python3 -c "
import py_compile, os
for root, dirs, files in os.walk('modules'):
    for f in files:
        if f.endswith('.py'):
            py_compile.compile(os.path.join(root, f), doraise=True)
print('OK')
"

# Smoke test CLI parsing (doesn't need root or real kernel)
python3 krowbar --help
python3 krowbar gdb --help
python3 krowbar trace --list
python3 krowbar bpf --list
python3 krowbar perf --list
python3 krowbar install-deps --dry-run

# Full environment test (needs real Linux system)
sudo python3 krowbar doctor
```

## Common gotchas

- **ftrace, bpf, perf all need root.** The modules call `require_root()` early.
- **GDB symbol validation reads `/sys/kernel/notes`** which may not exist in
  containers or minimal VMs. The code handles this gracefully.
- **`resolve_dbgsym_package()` returns a list** of candidate package names to
  try (unsigned first, then signed). The caller iterates and tries each.
- **The QEMU command builder checks `/dev/kvm`** and only adds `-enable-kvm`
  if it exists. Don't hardcode KVM assumptions.
- **Colors auto-disable when stdout isn't a tty** (`C.disable()` in
  `__init__.py`). Pipe-friendly by default.
- **The TUI uses `os.execvp()` to re-launch krowbar** with the selected
  subcommand. This means the curses screen is fully cleaned up before the
  subcommand runs. Don't try to do post-TUI work in the same process.

## Style

- Section separators use `# ── Section Name ──────` comments.
- Functions that hit the filesystem or shell document what they return on
  failure (usually `None`, `False`, or empty list).
- User-facing text never uses technical jargon without context. Error messages
  always suggest a fix or next step.
