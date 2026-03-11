"""
krowbar: ftrace subsystem tracing module
===============================================
Preset filter configurations for common kernel subsystems.
Supports both function and function_graph tracers.
"""

import os
import sys
import time
import fnmatch
from modules import (
    C, info, ok, warn, err, header, subheader,
    run, run_quiet, require_root,
    find_tracefs, available_tracers,
    ensure_config_dirs, DEFAULT_STATE_DIR, DEFAULT_CONFIG_DIR,
)


# ── Tracer File Loading ──────────────────────────────────────────────
# Presets live in tracers/ directories as plain text files.
# Each line is a function pattern or event: prefix for tracepoint events.
# Lines starting with # are comments; the first comment is the description.

_PROJECT_TRACERS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tracers"
)
_INSTALLED_TRACERS_DIR = os.path.join(DEFAULT_CONFIG_DIR, "tracers")


def _parse_tracer_file(path: str) -> dict:
    """Parse a tracer file into a preset dict."""
    desc = ""
    patterns = []
    events = []
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                if line.startswith("#"):
                    if not desc:
                        desc = line.lstrip("#").strip()
                elif line.startswith("event:"):
                    events.append(line[len("event:"):])
                else:
                    patterns.append(line)
    except OSError:
        return None
    return {"desc": desc, "patterns": patterns, "events": events, "options": []}


def _load_presets() -> tuple:
    """
    Return (presets_dict, installed_names).
    Scans both the installed config dir and the project tracers/ dir.
    Installed dir takes priority for same-named files.
    """
    presets = {}
    installed_names = set()

    # Project dir first (lower priority), then installed dir overrides
    for tracers_dir, is_installed in [
        (_PROJECT_TRACERS_DIR, False),
        (_INSTALLED_TRACERS_DIR, True),
    ]:
        if not os.path.isdir(tracers_dir):
            continue
        for filename in sorted(os.listdir(tracers_dir)):
            if filename.startswith(".") or filename.startswith("_"):
                continue
            filepath = os.path.join(tracers_dir, filename)
            if not os.path.isfile(filepath):
                continue
            preset = _parse_tracer_file(filepath)
            if preset:
                presets[filename] = preset
                if is_installed:
                    installed_names.add(filename)

    return presets, installed_names


# ── Tracefs Operations ───────────────────────────────────────────────

class FtraceSession:
    """Manage an ftrace tracing session."""

    def __init__(self):
        self.tracefs = find_tracefs()
        if not self.tracefs:
            err("tracefs not found. Is it mounted?")
            err("Try: mount -t tracefs tracefs /sys/kernel/tracing")
            sys.exit(1)
        self._original_tracer = self._read("current_tracer")
        self._original_buffer_size = self._read("buffer_size_kb")

    def _write(self, path: str, value: str):
        full = f"{self.tracefs}/{path}"
        try:
            with open(full, "w") as f:
                f.write(value)
        except PermissionError:
            err(f"Permission denied writing to {full}")
            sys.exit(1)
        except OSError as e:
            warn(f"Failed to write '{value}' to {path}: {e}")

    def _read(self, path: str) -> str:
        full = f"{self.tracefs}/{path}"
        try:
            with open(full) as f:
                return f.read().strip()
        except (PermissionError, OSError):
            return ""

    def reset(self):
        """Reset ftrace to clean state."""
        self._write("tracing_on", "0")
        self._write("current_tracer", "nop")
        self._write("set_ftrace_filter", "")
        self._write("set_event", "")
        self._write("trace", "")  # Clear buffer

    def setup_preset(self, preset_name: str, use_graph: bool = False,
                     extra_functions: list = None, presets: dict = None):
        """Configure ftrace for a subsystem preset."""
        if presets is None:
            presets, _ = _load_presets()
        if preset_name not in presets:
            err(f"Unknown preset: {preset_name}")
            return False

        preset = presets[preset_name]
        subheader(f"Configuring: {preset['desc']}")

        # Reset first
        self.reset()

        # Increase buffer size to reduce dropped events under high throughput
        self._write("buffer_size_kb", "8192")
        info("Buffer: 8192 KB/CPU")

        # Set tracer
        tracer = "function_graph" if use_graph else "function"
        tracers = available_tracers()
        if tracer not in tracers:
            warn(f"Tracer '{tracer}' not available, falling back to 'function'")
            tracer = "function"
        self._write("current_tracer", tracer)
        ok(f"Tracer: {tracer}")

        # Resolve patterns against available functions at runtime
        patterns = list(preset.get("patterns", []))
        if extra_functions:
            patterns.extend(extra_functions)

        available_funcs = set(self._read("available_filter_functions").splitlines())
        matched = []
        for pattern in patterns:
            if "*" in pattern or "?" in pattern:
                hits = sorted(f for f in available_funcs if fnmatch.fnmatch(f, pattern))
            else:
                hits = [pattern] if pattern in available_funcs else []
            for func in hits:
                if func not in matched:
                    matched.append(func)

        # Write all functions in one shot — opening set_ftrace_filter with O_TRUNC
        # clears the filter, so per-function writes would leave only the last entry.
        if matched:
            full = f"{self.tracefs}/set_ftrace_filter"
            try:
                with open(full, "w") as f:
                    f.write("\n".join(matched))
            except OSError as e:
                warn(f"Failed to set function filter: {e}")

        for func in matched:
            info(f"  filter: {func}")
        info(f"  ({len(matched)} function(s) matched on kernel {__import__('platform').release()}"
             f" from {len(patterns)} pattern(s))")

        # Set trace events
        events = preset.get("events", [])
        for event in events:
            self._write("set_event", event)
            info(f"  event: {event}")

        # Set options (funcgraph-* options are only valid with function_graph tracer)
        for opt in preset.get("options", []):
            if opt.startswith("funcgraph-") and tracer != "function_graph":
                continue
            self._write("trace_options", opt)

        ok(f"Preset '{preset_name}' configured")
        return True

    def start(self):
        """Start tracing."""
        self._write("tracing_on", "1")
        ok("Tracing started")

    def stop(self):
        """Stop tracing."""
        self._write("tracing_on", "0")
        ok("Tracing stopped")

    def read_trace(self) -> str:
        """Read the trace buffer."""
        return self._read("trace")

    def read_trace_pipe(self, duration: int = 0, output_file: str = None):
        """
        Read trace_pipe (streaming). Blocks until duration expires or Ctrl+C.
        """
        pipe_path = f"{self.tracefs}/trace_pipe"
        info(f"Reading trace_pipe... {'(Ctrl+C to stop)' if duration == 0 else f'({duration}s)'}")

        out_f = None
        if output_file:
            out_f = open(output_file, "w")
            info(f"Saving to: {output_file}")

        start_time = time.time()
        try:
            with open(pipe_path) as pipe:
                while True:
                    line = pipe.readline()
                    if line:
                        sys.stdout.write(line)
                        if out_f:
                            out_f.write(line)
                    if duration > 0 and (time.time() - start_time) >= duration:
                        break
        except KeyboardInterrupt:
            print()
            info("Interrupted")
        finally:
            if out_f:
                out_f.close()

    def cleanup(self):
        """Restore original state."""
        self.stop()
        self._write("current_tracer", self._original_tracer or "nop")
        self._write("set_ftrace_filter", "")
        self._write("set_event", "")
        if self._original_buffer_size:
            self._write("buffer_size_kb", self._original_buffer_size)


# ── CLI Entry Point ──────────────────────────────────────────────────

def cmd_trace(args):
    """Handle the 'krowbar trace' subcommand."""
    if args.subsystem == "help":
        header("krowbar trace — Help & Examples")
        print(f"""
  {C.BOLD}List presets{C.RST}
    krowbar trace --list
    krowbar trace block --list          # show matched functions + events for a preset

  {C.BOLD}Trace a subsystem preset{C.RST}
    krowbar trace block                 # stream live (Ctrl+C to stop)
    krowbar trace sched --duration 10   # capture for 10 seconds, print buffer
    krowbar trace net-rx --output /tmp/net.txt   # stream and save to file

  {C.BOLD}Function graph tracer{C.RST}
    krowbar trace block --graph         # show call graph with depths and timing
    krowbar trace sched --graph --duration 5

  {C.BOLD}Add extra functions on top of a preset{C.RST}
    krowbar trace block -f bio_split -f bio_trim

  {C.BOLD}Trace specific functions (no preset){C.RST}
    krowbar trace -f submit_bio
    krowbar trace -f 'ext4_*' -f vfs_write --duration 10

  {C.BOLD}Available presets{C.RST}
    sched    net-rx    net-tx    block    mm    irq    fs
    + any files in {_INSTALLED_TRACERS_DIR}

  {C.BOLD}Custom tracers{C.RST}
    Drop a file in: {_INSTALLED_TRACERS_DIR}/

    Format (one entry per line):
      # Description on the first comment line
      func_name
      prefix_*
      event:subsystem:event_name

  {C.BOLD}Notes{C.RST}
    • Requires root (sudo krowbar trace ...)
    • --output uses trace_pipe (streaming, no dropped events)
    • --duration without --output reads the ring buffer at end of window
    • Patterns are matched against the running kernel's available functions
    • Use --list on a preset to preview what will be traced before running
""")
        return

    if args.list and not args.subsystem:
        header("Available Trace Presets")
        presets, user_names = _load_presets()
        for name, preset in presets.items():
            src = _INSTALLED_TRACERS_DIR if name in user_names else _PROJECT_TRACERS_DIR
            print(f"  {C.BGRN}{name:12s}{C.RST} {preset['desc']}")
            print(f"  {C.DIM}{'':12s} {len(preset.get('patterns',[]))} patterns, "
                  f"{len(preset.get('events',[]))} events  ← {src}/{name}{C.RST}")
        print(f"\n  {C.DIM}Edit or add tracers in: {_INSTALLED_TRACERS_DIR}/{C.RST}")
        return

    if args.list and args.subsystem:
        presets, user_names = _load_presets()
        name = args.subsystem
        if name not in presets:
            err(f"Unknown preset: {name}")
            return
        preset = presets[name]
        tag = f" {C.BCYN}(user){C.RST}" if name in user_names else ""
        header(f"Preset: {name}{tag}")
        print(f"  {preset['desc']}\n")

        # Try to resolve functions against the live kernel
        tfs = find_tracefs()
        if tfs:
            try:
                with open(f"{tfs}/available_filter_functions") as f:
                    available = set(f.read().splitlines())
                subheader("Matched Functions")
                total = 0
                for pattern in preset.get("patterns", []):
                    if "*" in pattern or "?" in pattern:
                        hits = sorted(fn for fn in available if fnmatch.fnmatch(fn, pattern))
                    else:
                        hits = [pattern] if pattern in available else []
                    for fn in hits:
                        print(f"    {fn}  {C.DIM}← {pattern}{C.RST}")
                        total += 1
                    if not hits:
                        print(f"    {C.DIM}(no match: {pattern}){C.RST}")
                info(f"{total} function(s) matched on kernel {__import__('platform').release()}")
            except OSError:
                subheader("Patterns")
                for p in preset.get("patterns", []):
                    print(f"    {p}")
        else:
            subheader("Patterns")
            for p in preset.get("patterns", []):
                print(f"    {p}")

        subheader("Events")
        for e in preset.get("events", []):
            print(f"    {e}")

        if preset.get("options"):
            subheader("Options")
            for o in preset["options"]:
                print(f"    {o}")

        src = _INSTALLED_TRACERS_DIR if name in user_names else _PROJECT_TRACERS_DIR
        print(f"\n  {C.DIM}File: {src}/{name}{C.RST}")
        return

    if not args.subsystem and not args.function:
        header("ftrace Tracing")
        print(f"""
  {C.BOLD}Usage:{C.RST}
    krowbar trace <subsystem>        Trace a subsystem preset
    krowbar trace --list             List available presets
    krowbar trace -f <func>          Trace specific function(s)
    krowbar trace sched --graph      Use function_graph tracer
    krowbar trace net-rx -d 5 -o out.txt
""")
        return

    require_root("ftrace configuration")
    session = FtraceSession()

    try:
        if args.subsystem:
            header(f"ftrace — {args.subsystem}")
            presets, _ = _load_presets()
            success = session.setup_preset(
                args.subsystem,
                use_graph=args.graph,
                extra_functions=args.function,
                presets=presets,
            )
            if not success:
                sys.exit(1)
        else:
            # Custom function tracing
            header("ftrace — Custom")
            session.reset()
            session._write("buffer_size_kb", "8192")
            tracer = "function_graph" if args.graph else "function"
            session._write("current_tracer", tracer)
            full = f"{session.tracefs}/set_ftrace_filter"
            with open(full, "w") as f:
                f.write("\n".join(args.function))
            for func in args.function:
                info(f"  filter: {func}")

        session.start()

        if args.output:
            session.read_trace_pipe(duration=args.duration, output_file=args.output)
        elif args.duration > 0:
            session.read_trace_pipe(duration=args.duration, output_file=None)
        else:
            session.read_trace_pipe()
    finally:
        session.cleanup()
        ok("Trace session cleaned up")
