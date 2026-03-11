"""
krowbar: perf profiling workflows
========================================
Canned perf invocations for common performance analysis patterns.
"""

import os
import sys
import time
from modules import (
    C, info, ok, warn, err, header, subheader,
    run, run_quiet, which, require_tool, require_root,
    ensure_config_dirs, DEFAULT_STATE_DIR, DEFAULT_CONFIG_DIR,
)


# ── Workflow Loading ─────────────────────────────────────────────────
# Workflows live in perf/ directories as shell scripts.
# The first # comment line (after the shebang) is the description.

_PROJECT_PERF_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "perf"
)
_INSTALLED_PERF_DIR = os.path.join(DEFAULT_CONFIG_DIR, "perf")


def _parse_workflow_desc(path: str) -> str:
    """Extract description from first # comment line (skipping shebang)."""
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line.startswith("#!"):
                    continue
                if line.startswith("#"):
                    return line.lstrip("#").strip()
    except OSError:
        pass
    return ""


def _load_workflows() -> tuple:
    """
    Return (workflows_dict, installed_names).
    Scans both installed config dir and project perf/ dir.
    Installed dir takes priority for same-named files.
    """
    workflows = {}
    installed_names = set()

    for perf_dir, is_installed in [
        (_PROJECT_PERF_DIR, False),
        (_INSTALLED_PERF_DIR, True),
    ]:
        if not os.path.isdir(perf_dir):
            continue
        for filename in sorted(os.listdir(perf_dir)):
            if filename.startswith(".") or filename.startswith("_"):
                continue
            filepath = os.path.join(perf_dir, filename)
            if not os.path.isfile(filepath):
                continue
            workflows[filename] = {
                "desc": _parse_workflow_desc(filepath),
                "path": filepath,
            }
            if is_installed:
                installed_names.add(filename)

    return workflows, installed_names


# ── FlameGraph Discovery ─────────────────────────────────────────────

def _find_flamegraph_dir() -> str:
    """Find the FlameGraph tools directory."""
    for script in ["stackcollapse-perf.pl"]:
        path = which(script)
        if path:
            return os.path.dirname(path)
    for d in ["/opt/FlameGraph", os.path.expanduser("~/FlameGraph"),
              "/usr/local/share/FlameGraph"]:
        if os.path.isfile(os.path.join(d, "stackcollapse-perf.pl")):
            return d
    return ""


# ── Workflow Executor ────────────────────────────────────────────────

def run_workflow(name: str, duration: int = 10, pid: int = None,
                 cpu: str = None, output: str = None):
    """Execute a perf workflow script with env vars set."""
    workflows, _ = _load_workflows()
    if name not in workflows:
        err(f"Unknown workflow: {name}")
        return

    wf = workflows[name]
    subheader(wf["desc"])

    # Build environment
    env = os.environ.copy()
    if pid:
        env["TARGET"] = f"-p {pid}"
    elif cpu:
        env["TARGET"] = f"-C {cpu}"
    else:
        env["TARGET"] = "-a"
    env["DURATION"] = str(duration)
    env["FLAMEGRAPH_DIR"] = _find_flamegraph_dir()
    env["PAGER"] = "cat"
    env["NO_COLOR"] = "1"

    script = wf["path"]
    os.chmod(script, 0o755)
    info(f"Script: {script}")
    info(f"TARGET={env['TARGET']}  DURATION={env['DURATION']}")
    if output:
        info(f"Output: {output}")
    print()

    import subprocess
    if output:
        with open(output, "wb") as f:
            proc = subprocess.Popen(
                ["bash", script], env=env,
                stdout=subprocess.PIPE, stderr=None,
            )
            for chunk in iter(lambda: proc.stdout.read(4096), b""):
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
                f.write(chunk)
            proc.wait()
    else:
        subprocess.call(["bash", script], env=env)


# ── CLI Entry Point ──────────────────────────────────────────────────

def cmd_perf(args):
    """Handle the 'krowbar perf' subcommand."""
    if args.workflow == "help":
        header("krowbar perf — Help & Examples")
        print(f"""
  {C.BOLD}Run a workflow{C.RST}
    sudo krowbar perf cpu-hotspot              # system-wide, 10s
    sudo krowbar perf cpu-hotspot -d 30        # profile for 30 seconds
    sudo krowbar perf cpu-hotspot --pid 1234   # target a specific PID
    sudo krowbar perf cpu-hotspot --cpu 0,1             # target specific CPUs
    sudo krowbar perf cpu-hotspot -d 30 -o out.txt      # save output to file
    sudo krowbar perf flamegraph -d 30                  # generate flamegraph SVG
    sudo krowbar perf cache-miss
    sudo krowbar perf ctx-switch
    sudo krowbar perf irq-lat
    sudo krowbar perf mem-access
    sudo krowbar perf lock-contention

  {C.BOLD}List workflows{C.RST}
    krowbar perf --list

  {C.BOLD}Add your own workflows{C.RST}
    Drop a shell script in: {_INSTALLED_PERF_DIR}/

    Available env vars:
      $TARGET    — perf target flag (-a, -p PID, or -C cpu)
      $DURATION  — seconds to record (from -d flag)
      $FLAMEGRAPH_DIR — path to FlameGraph tools if installed

  {C.BOLD}FlameGraph setup{C.RST}
    git clone https://github.com/brendangregg/FlameGraph /opt/FlameGraph
    export PATH=$PATH:/opt/FlameGraph

  {C.BOLD}Notes{C.RST}
    • Requires root (sudo krowbar perf ...)
    • Workflows are plain shell scripts — run them directly if needed
    • perf.data written to current directory
""")
        return

    if args.list:
        header("Available Perf Workflows")
        workflows, installed_names = _load_workflows()
        for name, wf in workflows.items():
            src = wf["path"]
            print(f"  {C.BGRN}{name:18s}{C.RST} {wf['desc']}")
            print(f"  {C.DIM}{'':18s} {src}{C.RST}")
        print(f"\n  {C.DIM}Edit or add workflows in: {_INSTALLED_PERF_DIR}/{C.RST}")
        return

    if not args.workflow:
        header("perf Profiling")
        workflows, _ = _load_workflows()
        print(f"""
  {C.BOLD}Usage:{C.RST}
    krowbar perf <workflow>           Run a profiling workflow
    krowbar perf --list               List available workflows
    krowbar perf help                 Detailed help and examples
""")
        return

    require_tool("perf", "apt install linux-tools-generic linux-tools-$(uname -r)")
    require_root("perf recording")

    header(f"perf — {args.workflow}")
    run_workflow(
        name=args.workflow,
        duration=args.duration,
        pid=args.pid,
        cpu=args.cpu,
        output=getattr(args, "output", None),
    )
