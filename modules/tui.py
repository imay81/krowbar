"""
krowbar: interactive TUI
==============================
Lightweight curses-based menu for selecting debug workflows.
This is intentionally simple — a selector, not a full windowed UI.
"""

import curses
import sys
import os
from modules import C, running_kernel_version, find_vmlinux


# ── Menu Data ────────────────────────────────────────────────────────

MAIN_MENU = [
    {
        "label": "GDB Kernel Debug",
        "key": "g",
        "desc": "QEMU/kgdb kernel debugging with automatic symbol resolution",
        "command": "gdb",
    },
    {
        "label": "ftrace Tracing",
        "key": "t",
        "desc": "Subsystem function tracing with preset filters",
        "command": "trace",
        "submenu": "trace",
    },
    {
        "label": "BPF Programs",
        "key": "b",
        "desc": "bpftrace templates and libbpf scaffolding",
        "command": "bpf",
        "submenu": "bpf",
    },
    {
        "label": "perf Profiling",
        "key": "p",
        "desc": "Performance profiling workflows and flamegraphs",
        "command": "perf",
        "submenu": "perf",
    },
    {
        "label": "System Top",
        "key": "o",
        "desc": "Real-time system diagnostics: CPU, memory, processes, I/O, dmesg, PCI, modules",
        "command": "top",
    },
    {
        "label": "VM Manager",
        "key": "v",
        "desc": "Launch / stop / manage QEMU debug VMs",
        "command": "vm",
    },
    {
        "label": "Status",
        "key": "s",
        "desc": "Show current debug environment state",
        "command": "status",
    },
    {
        "label": "Doctor",
        "key": "d",
        "desc": "Verify tool dependencies and kernel config",
        "command": "doctor",
    },
    {
        "label": "Install Deps",
        "key": "i",
        "desc": "Install missing dependency packages",
        "command": "install-deps",
    },
]

# Hotkey pool: numbers then letters, skipping 'q' (quit) and 's' (scaffold)
_HOTKEYS = list("123456789") + [c for c in "abcdefghijklmnoprtuvwxyz" if c not in "qs"]


def _build_submenus() -> dict:
    """Build submenu lists dynamically from file-based loaders."""
    submenus = {"trace": [], "bpf": [], "perf": []}

    try:
        from modules.ftrace import _load_presets
        presets, _ = _load_presets()
        for i, (name, preset) in enumerate(presets.items()):
            key = _HOTKEYS[i] if i < len(_HOTKEYS) else ""
            entry = {"label": name, "key": key, "args": ["trace", name],
                     "desc": preset.get("desc", "")}
            submenus["trace"].append(entry)
    except Exception:
        pass

    try:
        from modules.bpf_trace import _load_templates
        templates, _ = _load_templates()
        for i, (name, tmpl) in enumerate(templates.items()):
            key = _HOTKEYS[i] if i < len(_HOTKEYS) else ""
            entry = {"label": name, "key": key, "args": ["bpf", name],
                     "desc": tmpl.get("desc", "")}
            submenus["bpf"].append(entry)
        submenus["bpf"].append(
            {"label": "Scaffold libbpf", "key": "s", "args": ["bpf", "--scaffold"],
             "desc": "Generate a libbpf skeleton project"}
        )
    except Exception:
        pass

    try:
        from modules.perf_profile import _load_workflows
        workflows, _ = _load_workflows()
        for i, (name, wf) in enumerate(workflows.items()):
            key = _HOTKEYS[i] if i < len(_HOTKEYS) else ""
            entry = {"label": name, "key": key, "args": ["perf", name],
                     "desc": wf.get("desc", "")}
            submenus["perf"].append(entry)
    except Exception:
        pass

    return submenus


# ── TUI Renderer ─────────────────────────────────────────────────────

def draw_header(stdscr, y: int) -> int:
    """Draw the harness header. Returns next y position."""
    h, w = stdscr.getmaxyx()
    title = "krowbar — Linux Kernel Debug Harness"
    ver = running_kernel_version()

    stdscr.attron(curses.A_BOLD)
    stdscr.addstr(y, 2, "┌" + "─" * (w - 4) + "┐")
    y += 1
    padding = (w - 4 - len(title)) // 2
    stdscr.addstr(y, 2, "│" + " " * padding + title + " " * (w - 4 - padding - len(title)) + "│")
    y += 1
    kernel_line = f"Kernel: {ver}"
    vmlinux = find_vmlinux(ver)
    sym_status = "✓ symbols" if vmlinux else "✗ no symbols"
    status = f"{kernel_line}  [{sym_status}]"
    padding2 = (w - 4 - len(status)) // 2
    stdscr.addstr(y, 2, "│" + " " * padding2 + status + " " * (w - 4 - padding2 - len(status)) + "│")
    y += 1
    stdscr.addstr(y, 2, "└" + "─" * (w - 4) + "┘")
    stdscr.attroff(curses.A_BOLD)
    return y + 2


def draw_menu(stdscr, items: list, selected: int, y_start: int,
              title: str = None) -> int:
    """Draw a menu. Returns next y position."""
    h, w = stdscr.getmaxyx()
    y = y_start

    if title:
        stdscr.attron(curses.A_BOLD)
        stdscr.addstr(y, 4, title)
        stdscr.attroff(curses.A_BOLD)
        y += 1
        stdscr.addstr(y, 4, "─" * min(40, w - 8))
        y += 1

    for i, item in enumerate(items):
        if y >= h - 2:
            break

        prefix = "▸ " if i == selected else "  "
        label = f"[{item['key']}] {item['label']}"

        if i == selected:
            stdscr.attron(curses.A_REVERSE)
            stdscr.addstr(y, 4, f"{prefix}{label:<{w-10}}")
            stdscr.attroff(curses.A_REVERSE)
            # Show description on the next line
            desc = item.get("desc", "")
            if desc and y + 1 < h - 2:
                y += 1
                stdscr.addstr(y, 8, desc[:w-12])
        else:
            stdscr.addstr(y, 4, f"{prefix}{label}")
        y += 1

    return y + 1


def draw_footer(stdscr):
    """Draw the footer bar."""
    h, w = stdscr.getmaxyx()
    footer = " ↑/↓:navigate  Enter:select  q:quit  Esc:back "
    stdscr.attron(curses.A_REVERSE)
    stdscr.addstr(h - 1, 0, footer.center(w)[:w-1])
    stdscr.attroff(curses.A_REVERSE)


# ── Main TUI Loop ───────────────────────────────────────────────────

def tui_main(stdscr, submenus):
    """Main TUI event loop."""
    curses.curs_set(0)
    curses.use_default_colors()

    # Try to set up colors
    if curses.has_colors():
        curses.init_pair(1, curses.COLOR_CYAN, -1)
        curses.init_pair(2, curses.COLOR_GREEN, -1)
        curses.init_pair(3, curses.COLOR_YELLOW, -1)

    current_menu = MAIN_MENU
    menu_stack = []  # For back navigation
    menu_title = None
    selected = 0
    result = None

    while True:
        stdscr.clear()
        y = draw_header(stdscr, 0)
        y = draw_menu(stdscr, current_menu, selected, y, title=menu_title)
        draw_footer(stdscr)
        stdscr.refresh()

        key = stdscr.getch()

        if key == ord("q") or key == 27:  # q or Esc
            if menu_stack:
                # Go back
                current_menu, menu_title, selected = menu_stack.pop()
                continue
            else:
                break  # Exit

        elif key == curses.KEY_UP or key == ord("k"):
            selected = (selected - 1) % len(current_menu)

        elif key == curses.KEY_DOWN or key == ord("j"):
            selected = (selected + 1) % len(current_menu)

        elif key == curses.KEY_ENTER or key == 10 or key == 13:
            item = current_menu[selected]
            if "submenu" in item and item["submenu"] in submenus:
                menu_stack.append((current_menu, menu_title, selected))
                current_menu = submenus[item["submenu"]]
                menu_title = item["label"]
                selected = 0
            elif "args" in item:
                result = item["args"]
                break
            elif "command" in item:
                result = [item["command"]]
                break

        else:
            # Check for hotkey
            ch = chr(key) if 0 <= key < 256 else ""
            for i, item in enumerate(current_menu):
                if item.get("key") == ch:
                    if "submenu" in item and item["submenu"] in submenus:
                        menu_stack.append((current_menu, menu_title, selected))
                        current_menu = submenus[item["submenu"]]
                        menu_title = item["label"]
                        selected = 0
                    elif "args" in item:
                        result = item["args"]
                        return result
                    elif "command" in item:
                        result = [item["command"]]
                        return result
                    break

    return result


def run_tui(args):
    """Launch the TUI and dispatch the selected command."""
    submenus = _build_submenus()
    result = curses.wrapper(tui_main, submenus)

    if result is None:
        return

    # Re-invoke harness with the selected command
    harness_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "krowbar")
    cmd_args = [sys.executable, harness_path] + result
    os.execvp(sys.executable, cmd_args)
