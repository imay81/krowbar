"""
krowbar: system diagnostics monitor
=====================================
ncurses real-time view: CPU, memory, processes, I/O, network, dmesg, IRQs.
"""

import curses
import os
import sys
import time
import subprocess
from modules import (
    C, info, ok, warn, err,
    running_kernel_version, require_root,
)


# ── /proc Parsers ────────────────────────────────────────────────────

def _read_file(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def _parse_cpu_stats():
    """Return dict of cpu_name -> (user, nice, sys, idle, iowait, irq, softirq, steal)."""
    data = {}
    for line in _read_file("/proc/stat").splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        vals = tuple(int(x) for x in parts[1:9])
        data[parts[0]] = vals
    return data


def _parse_meminfo():
    """Return dict of key -> kB value."""
    mem = {}
    for line in _read_file("/proc/meminfo").splitlines():
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        try:
            mem[key.strip()] = int(val.strip().split()[0])
        except (ValueError, IndexError):
            mem[key.strip()] = 0
    return mem


def _parse_diskstats():
    """Return dict of device -> (read_sectors, write_sectors)."""
    disks = {}
    for line in _read_file("/proc/diskstats").splitlines():
        parts = line.split()
        if len(parts) < 14:
            continue
        name = parts[2]
        # Skip partitions (sda1, nvme0n1p1, etc.), keep whole devices
        if name[-1].isdigit() and "nvme" not in name:
            continue
        if name.startswith("loop") or name.startswith("ram"):
            continue
        disks[name] = (int(parts[5]), int(parts[9]))  # read_sectors, write_sectors (512B)
    return disks


def _parse_net_dev():
    """Return dict of iface -> (rx_bytes, tx_bytes)."""
    net = {}
    for line in _read_file("/proc/net/dev").splitlines():
        if ":" not in line:
            continue
        iface, _, data = line.partition(":")
        iface = iface.strip()
        if iface == "lo":
            continue
        parts = data.split()
        if len(parts) >= 9:
            net[iface] = (int(parts[0]), int(parts[8]))
    return net


def _parse_vmstat():
    """Return dict of key -> value."""
    vm = {}
    for line in _read_file("/proc/vmstat").splitlines():
        parts = line.split()
        if len(parts) == 2:
            try:
                vm[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return vm


def _parse_processes():
    """Return list of process dicts."""
    procs = []
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return []

    for pid in pids:
        try:
            stat = _read_file(f"/proc/{pid}/stat")
            if not stat:
                continue
            rparen = stat.rfind(")")
            if rparen < 0:
                continue
            comm = stat[stat.find("(") + 1:rparen]
            rest = stat[rparen + 2:].split()
            if len(rest) < 13:
                continue
            state = rest[0]
            utime = int(rest[11])
            stime = int(rest[12])
            rss_kb = 0
            uid = 0
            for line in _read_file(f"/proc/{pid}/status").splitlines():
                if line.startswith("VmRSS:"):
                    try:
                        rss_kb = int(line.split()[1])
                    except (ValueError, IndexError):
                        pass
                elif line.startswith("Uid:"):
                    try:
                        uid = int(line.split()[1])
                    except (ValueError, IndexError):
                        pass
            procs.append({
                "pid": int(pid),
                "comm": comm[:24],
                "state": state,
                "utime": utime,
                "stime": stime,
                "cpu_ticks": utime + stime,
                "rss_kb": rss_kb,
                "uid": uid,
                "cpu_pct": 0.0,
                "mem_pct": 0.0,
            })
        except (OSError, ValueError, IndexError):
            continue
    return procs


def _parse_interrupts():
    """Return list of (irq_id, total_count, name), sorted by count desc."""
    lines = _read_file("/proc/interrupts").splitlines()
    if not lines:
        return []
    cpu_count = len(lines[0].split())
    irqs = []
    for line in lines[1:]:
        parts = line.split()
        if not parts:
            continue
        irq_id = parts[0].rstrip(":")
        counts = []
        i = 1
        while i < len(parts) and i <= cpu_count:
            try:
                counts.append(int(parts[i]))
            except ValueError:
                break
            i += 1
        name = " ".join(parts[i:])[:48]
        irqs.append((irq_id, sum(counts), name))
    irqs.sort(key=lambda x: x[1], reverse=True)
    return irqs[:40]


def _parse_modules():
    """Return list of dicts from /proc/modules."""
    mods = []
    for line in _read_file("/proc/modules").splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        name      = parts[0]
        size      = int(parts[1])
        use_count = parts[2]
        depends   = parts[3].strip(",") if parts[3] != "-" else ""
        state     = parts[4]   # Live, Loading, Unloading
        mods.append({
            "name":      name,
            "size":      size,
            "use_count": use_count,
            "depends":   depends,
            "state":     state,
        })
    mods.sort(key=lambda m: m["name"].lower())
    return mods


def _read_dkms_status():
    """Return lines from `dkms status`, or an error message."""
    try:
        r = subprocess.run(
            ["dkms", "status"],
            capture_output=True, text=True, timeout=5,
        )
        lines = r.stdout.strip().splitlines()
        if r.returncode != 0 and not lines:
            return [f"dkms error: {r.stderr.strip()[:80]}"]
        return lines if lines else ["(no DKMS modules installed)"]
    except FileNotFoundError:
        return ["dkms not installed — run: sudo apt install dkms"]
    except Exception as e:
        return [f"dkms error: {e}"]


def _read_dmesg(n=60):
    """Return last n kernel log lines."""
    try:
        r = subprocess.run(
            ["dmesg", "-T"],
            capture_output=True, text=True, timeout=3,
        )
        lines = r.stdout.strip().splitlines()
        return lines[-n:] if lines else []
    except Exception:
        return []


def _hostname():
    try:
        with open("/proc/sys/kernel/hostname") as f:
            return f.read().strip()
    except OSError:
        return "unknown"


def _read_uptime():
    parts = _read_file("/proc/uptime").split()
    return float(parts[0]) if parts else 0.0


def _read_loadavg():
    parts = _read_file("/proc/loadavg").split()
    if len(parts) >= 3:
        return parts[0], parts[1], parts[2]
    return "?", "?", "?"


def _format_uptime(seconds):
    s = int(seconds)
    days, s = divmod(s, 86400)
    hours, s = divmod(s, 3600)
    mins = s // 60
    if days:
        return f"{days}d {hours}h {mins}m"
    if hours:
        return f"{hours}h {mins}m"
    return f"{mins}m"


def _fmt(b):
    """Format bytes to human-readable string."""
    for unit in ("B", "K", "M", "G", "T", "P"):
        if abs(b) < 1024:
            return f"{b:.1f}{unit}"
        b /= 1024
    return f"{b:.1f}P"


def _bar(pct, width, fill="█", empty="░"):
    filled = max(0, min(width, int(pct / 100 * width)))
    return fill * filled + empty * (width - filled)


def _read_proc_detail(pid):
    """Build detail lines for a process from /proc/<pid>/."""
    lines = []

    def read(path):
        try:
            with open(path) as f:
                return f.read()
        except OSError:
            return ""

    def section(title):
        lines.append("")
        lines.append(f"=={title}==")

    def kv(key, val):
        lines.append(f"  {key:<22} {val}")

    comm = read(f"/proc/{pid}/comm").strip()
    lines.append(f"  Process: {comm}   PID: {pid}")

    section("Command Line")
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read().replace(b"\x00", b" ").decode(errors="replace").strip()
        lines.append(f"  {raw}" if raw else "  [kernel thread]")
    except OSError:
        lines.append("  (unavailable)")

    section("Status")
    for line in read(f"/proc/{pid}/status").splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            kv(k.strip() + ":", v.strip())

    section("I/O")
    io = read(f"/proc/{pid}/io")
    if io:
        for line in io.splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                kv(k.strip() + ":", v.strip())
    else:
        lines.append("  (unavailable)")

    section("File Descriptors")
    try:
        fds = os.listdir(f"/proc/{pid}/fd")
        kv("open fds:", str(len(fds)))
    except OSError:
        lines.append("  (unavailable)")

    section("Kernel")
    wchan = read(f"/proc/{pid}/wchan").strip()
    kv("wchan:", wchan or "(running)")
    kv("oom_score:", read(f"/proc/{pid}/oom_score").strip())
    kv("oom_score_adj:", read(f"/proc/{pid}/oom_score_adj").strip())

    cgroup = read(f"/proc/{pid}/cgroup").strip()
    if cgroup:
        section("Cgroup")
        for line in cgroup.splitlines():
            lines.append(f"  {line}")

    section("Kernel Stack")
    stack = read(f"/proc/{pid}/stack").strip()
    if stack:
        for line in stack.splitlines():
            lines.append(f"  {line}")
    else:
        lines.append("  (unavailable or process not blocked in kernel)")

    numa = read(f"/proc/{pid}/numa_maps")
    if numa:
        section("NUMA Maps")
        for line in numa.splitlines()[:30]:
            lines.append(f"  {line}")

    return lines


# ── PCI Parsers ──────────────────────────────────────────────────────

_PCI_CLASS_MAP = {
    0x00: "Unclassified",  0x01: "Storage",       0x02: "Network",
    0x03: "Display",       0x04: "Multimedia",     0x05: "Memory",
    0x06: "Bridge",        0x07: "Communication",  0x08: "System",
    0x09: "Input",         0x0a: "Docking",        0x0b: "Processor",
    0x0c: "Serial Bus",    0x0d: "Wireless",       0x0e: "Intelligent",
    0x0f: "Satellite",     0x10: "Encryption",     0x11: "Sig.Processing",
    0x12: "Accelerator",   0x13: "Instrumentation",0x40: "Co-processor",
    0xff: "Unassigned",
}

_PCI_SUBCLASS_MAP = {
    (0x01,0x00):"SCSI",    (0x01,0x01):"IDE",      (0x01,0x04):"RAID",
    (0x01,0x05):"ATA",     (0x01,0x06):"SATA",     (0x01,0x07):"SAS",
    (0x01,0x08):"NVMe",    (0x02,0x00):"Ethernet", (0x02,0x80):"Other Net",
    (0x03,0x00):"VGA",     (0x03,0x02):"3D",       (0x04,0x01):"Audio",
    (0x04,0x03):"HDA",     (0x06,0x00):"Host",     (0x06,0x01):"ISA",
    (0x06,0x04):"PCI-PCI", (0x06,0x09):"PCI-PCI",  (0x0b,0x40):"Co-proc",
    (0x0c,0x00):"FireWire",(0x0c,0x03):"USB",      (0x0c,0x05):"SMBus",
    (0x0c,0x07):"IPMI",    (0x0c,0x09):"CAN",      (0x0d,0x11):"Bluetooth",
    (0x0d,0x20):"802.11",  (0x12,0x00):"Accel",
}


def _decode_pci_class(cls_hex):
    try:
        v = int(cls_hex, 16)
        base = (v >> 16) & 0xff
        sub  = (v >> 8)  & 0xff
        name = _PCI_SUBCLASS_MAP.get((base, sub)) or _PCI_CLASS_MAP.get(base, "Unknown")
        return name
    except (ValueError, TypeError):
        return "Unknown"


def _pci_sysfs_read(slot, attr):
    try:
        return open(f"/sys/bus/pci/devices/{slot}/{attr}").read().strip()
    except OSError:
        return ""


def _parse_pci_devices():
    """Return list of dicts, one per PCI device, from sysfs."""
    devices = []
    try:
        slots = sorted(os.listdir("/sys/bus/pci/devices"))
    except OSError:
        return devices
    for slot in slots:
        d = {"slot": slot}
        for attr in ("vendor", "device", "subsystem_vendor", "subsystem_device",
                     "class", "irq", "numa_node", "enable", "revision",
                     "current_link_speed", "current_link_width",
                     "max_link_speed", "max_link_width", "d3cold_allowed", "modalias"):
            d[attr] = _pci_sysfs_read(slot, attr)
        try:
            d["driver"] = os.path.basename(
                os.readlink(f"/sys/bus/pci/devices/{slot}/driver"))
        except OSError:
            d["driver"] = ""
        try:
            d["iommu_group"] = os.path.basename(
                os.readlink(f"/sys/bus/pci/devices/{slot}/iommu_group"))
        except OSError:
            d["iommu_group"] = ""
        try:
            d["power_state"] = open(
                f"/sys/bus/pci/devices/{slot}/power/runtime_status").read().strip()
        except OSError:
            d["power_state"] = ""
        d["class_name"] = _decode_pci_class(d["class"])
        # Resolve sysfs real path to discover parent bridge
        try:
            d["_real_path"] = os.path.realpath(f"/sys/bus/pci/devices/{slot}")
        except OSError:
            d["_real_path"] = ""
        devices.append(d)
    return devices


def _build_pci_tree(devices):
    """
    Build a flattened tree of (prefix_str, device_dict) from the sysfs path hierarchy.
    Each device's real sysfs path encodes its parent bridge, e.g.:
      /sys/devices/pci0000:00/0000:00:1c.0/0000:01:00.0
    means 0000:01:00.0 is a child of bridge 0000:00:1c.0.
    Returns a list of (tree_prefix, device) in depth-first order.
    """
    import re
    slot_re = re.compile(r'^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-9a-f]$')
    by_slot = {d["slot"]: d for d in devices}
    children = {d["slot"]: [] for d in devices}
    roots = []

    for dev in devices:
        slot = dev["slot"]
        parts = dev["_real_path"].split("/")
        # Walk path backwards to find the nearest ancestor that is a known PCI slot
        parent = None
        for part in reversed(parts[:-1]):
            if slot_re.match(part) and part in by_slot and part != slot:
                parent = part
                break
        if parent:
            children[parent].append(slot)
        else:
            roots.append(slot)

    result = []

    def _walk(slots, prefix, is_root=False):
        for i, slot in enumerate(slots):
            last = (i == len(slots) - 1)
            if is_root:
                connector  = ""
                child_pfx  = ""
            else:
                connector  = "└── " if last else "├── "
                child_pfx  = prefix + ("    " if last else "│   ")
            result.append((prefix + connector, by_slot[slot]))
            _walk(children[slot], child_pfx)

    _walk(roots, "", is_root=True)
    return result


def _read_pci_detail(slot):
    """Build annotated detail lines for a PCI device from sysfs."""
    lines = []

    def r(attr):
        return _pci_sysfs_read(slot, attr)

    def section(title):
        lines.append("")
        lines.append(f"=={title}==")

    def kv(key, val):
        if val:
            lines.append(f"  {key:<24} {val}")

    path = f"/sys/bus/pci/devices/{slot}"

    lines.append(f"  Device: {slot}")

    section("Identification")
    vendor = r("vendor"); device = r("device")
    kv("Vendor:Device:", f"{vendor}:{device}")
    sv = r("subsystem_vendor"); sd = r("subsystem_device")
    if sv and sd:
        kv("Subsystem:", f"{sv}:{sd}")
    kv("Revision:", r("revision"))
    cls = r("class")
    kv("Class:", f"{cls}  ({_decode_pci_class(cls)})")
    kv("Modalias:", r("modalias"))

    section("Driver")
    try:
        drv = os.path.basename(os.readlink(f"{path}/driver"))
    except OSError:
        drv = "(unbound)"
    kv("Driver:", drv)
    try:
        mod = os.path.basename(os.readlink(f"{path}/driver/module"))
        kv("Kernel module:", mod)
    except OSError:
        pass

    link_speed = r("current_link_speed")
    if link_speed:
        section("PCIe Link")
        kv("Current speed:", link_speed)
        kv("Current width:", r("current_link_width"))
        kv("Max speed:", r("max_link_speed"))
        kv("Max width:", r("max_link_width"))

    irq = r("irq")
    if irq:
        section("Interrupt")
        kv("IRQ:", irq)
        # MSI-X table size if available
        try:
            msix = open(f"{path}/msix_cap").read().strip()
            kv("MSI-X cap:", msix)
        except OSError:
            pass

    section("Topology")
    kv("NUMA node:", r("numa_node"))
    try:
        group = os.path.basename(os.readlink(f"{path}/iommu_group"))
        kv("IOMMU group:", group)
        try:
            members = sorted(os.listdir(f"/sys/kernel/iommu_groups/{group}/devices"))
            for m in members:
                kv("  member:", m)
        except OSError:
            pass
    except OSError:
        kv("IOMMU group:", "(none / not enabled)")

    section("Power")
    kv("Enable:", r("enable"))
    kv("D3cold allowed:", r("d3cold_allowed"))
    try:
        kv("Runtime status:", open(f"{path}/power/runtime_status").read().strip())
    except OSError:
        pass
    try:
        kv("Power control:", open(f"{path}/power/control").read().strip())
    except OSError:
        pass
    try:
        kv("Runtime active:", open(f"{path}/power/runtime_active_time").read().strip() + " ms")
    except OSError:
        pass

    # BARs from the resource file
    try:
        bar_lines = open(f"{path}/resource").read().strip().splitlines()
        bars = []
        for i, bl in enumerate(bar_lines):
            parts = bl.split()
            if len(parts) < 3:
                continue
            start = int(parts[0], 16)
            end   = int(parts[1], 16)
            flags = int(parts[2], 16)
            if start == 0 and end == 0:
                continue
            size = end - start + 1
            kind = "I/O  " if (flags & 0x1) else "MEM  "
            pfetch = "prefetchable" if (flags & 0x2000) else ""
            bars.append((i, start, end, size, kind, pfetch))
        if bars:
            section("BARs")
            for i, start, end, size, kind, pfetch in bars:
                size_s = _fmt(size) if size >= 1024 else f"{size}B"
                kv(f"BAR{i} {kind}{pfetch}:", f"{start:#018x} – {end:#018x}  ({size_s})")
    except OSError:
        pass

    # Capabilities from config space size
    try:
        cfg_size = os.path.getsize(f"{path}/config")
        section("Config Space")
        kv("Config size:", f"{cfg_size} bytes ({'extended' if cfg_size > 256 else 'standard'})")
    except OSError:
        pass

    # Vendor-specific sysfs attributes (net/, drm/, etc.)
    for subdir, attrs in [
        ("net",  ["speed", "duplex", "carrier", "operstate", "mtu", "address"]),
        ("drm",  ["enabled", "status"]),
    ]:
        sub_path = f"{path}/{subdir}"
        if not os.path.isdir(sub_path):
            continue
        try:
            entries = os.listdir(sub_path)
        except OSError:
            continue
        for entry in sorted(entries):
            section(f"{subdir}/{entry}")
            for attr in attrs:
                try:
                    val = open(f"{sub_path}/{entry}/{attr}").read().strip()
                    kv(attr + ":", val)
                except OSError:
                    pass

    return lines


def _read_mod_detail(name):
    """Build detail lines for a kernel module."""
    lines = []

    def section(title):
        lines.append("")
        lines.append(f"=={title}==")

    def kv(key, val):
        lines.append(f"  {key:<22} {val}")

    lines.append(f"  Module: {name}")

    section("modinfo")
    try:
        r = subprocess.run(["modinfo", name],
                           capture_output=True, text=True, timeout=5)
        for line in r.stdout.splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                kv(k.strip() + ":", v.strip())
    except Exception as exc:
        lines.append(f"  (modinfo failed: {exc})")

    section("Parameters")
    param_dir = f"/sys/module/{name}/parameters"
    if os.path.isdir(param_dir):
        try:
            params = sorted(os.listdir(param_dir))
            if params:
                for param in params:
                    try:
                        with open(f"{param_dir}/{param}") as f:
                            kv(param + ":", f.read().strip())
                    except OSError:
                        kv(param + ":", "(unreadable)")
            else:
                lines.append("  (none)")
        except OSError:
            lines.append("  (unavailable)")
    else:
        lines.append("  (none)")

    section("sysfs")
    for attr in ("refcnt", "coresize", "initsize"):
        try:
            with open(f"/sys/module/{name}/{attr}") as f:
                kv(attr + ":", f.read().strip())
        except OSError:
            pass
    holders_dir = f"/sys/module/{name}/holders"
    if os.path.isdir(holders_dir):
        try:
            holders = os.listdir(holders_dir)
            if holders:
                kv("used by:", ", ".join(holders))
        except OSError:
            pass

    return lines


# ── sysfs Browser ────────────────────────────────────────────────────

_SYSFS_PRESETS = [
    ("/sys/bus/",        "PCI, USB, platform, i2c buses and their devices"),
    ("/sys/class/",      "Device classes: net, block, input, drm, ..."),
    ("/sys/devices/",    "Full device tree by physical topology"),
    ("/sys/kernel/",     "Kernel tunables: mm, slab, debug, tracing"),
    ("/sys/module/",     "Loaded module parameters and state"),
    ("/sys/fs/",         "Filesystem settings: cgroup, ext4, xfs, ..."),
    ("/sys/power/",      "Power management: suspend/hibernate states"),
    ("/sys/bus/pci/",    "PCI bus devices and drivers"),
    ("/sys/bus/usb/",    "USB bus devices and drivers"),
    ("/sys/firmware/",   "Firmware interfaces: ACPI, EFI, DMI"),
]


def _parse_sysfs_dir(path):
    """Return sorted list of dicts for entries in a sysfs directory."""
    try:
        names = sorted(os.listdir(path))
    except PermissionError:
        return [{"name": "(permission denied)", "kind": "error", "target": ""}]
    except OSError as e:
        return [{"name": f"({e})", "kind": "error", "target": ""}]

    entries = []
    for name in names:
        full = os.path.join(path, name)
        target = ""
        try:
            if os.path.islink(full):
                kind = "link"
                try:
                    target = os.readlink(full)
                except OSError:
                    target = "?"
            elif os.path.isdir(full):
                kind = "dir"
            else:
                kind = "file"
        except OSError:
            kind = "file"
        entries.append({"name": name, "kind": kind, "target": target})
    return entries


def _read_sysfs_file(path):
    """Read a sysfs file and return lines. Handles binary and permission errors."""
    try:
        with open(path, "rb") as f:
            raw = f.read(8192)
    except PermissionError:
        return ["(permission denied — write-only or requires root)"]
    except OSError as e:
        return [f"({e})"]

    # Detect binary: null bytes or >30% high bytes
    non_text = sum(1 for b in raw if b == 0 or b > 127)
    if non_text > len(raw) * 0.3:
        return [f"(binary, {len(raw)} bytes)"]

    lines = raw.decode("utf-8", errors="replace").splitlines()
    return lines if lines else ["(empty)"]


def _sysfs_entry_label(entry):
    """Format a sysfs entry for display."""
    name = entry["name"]
    kind = entry["kind"]
    if kind == "dir":
        return f"{name}/"
    if kind == "link":
        return f"{name} -> {entry['target']}"
    return name


# ── Data Collector ───────────────────────────────────────────────────

class SystemStats:
    def __init__(self):
        self._prev_cpu = None
        self._prev_disk = None
        self._prev_net = None
        self._prev_vmstat = None
        self._prev_procs = None
        self._prev_time = None
        self._mem_total_kb = 1
        self._hz = os.sysconf("SC_CLK_TCK") or 100

    def collect(self):
        now = time.monotonic()
        dt = (now - self._prev_time) if self._prev_time else 1.0
        self._prev_time = now

        # CPU usage
        cpu_raw = _parse_cpu_stats()
        cpu_pcts = {}
        if self._prev_cpu:
            for name, vals in cpu_raw.items():
                prev = self._prev_cpu.get(name)
                if prev:
                    delta = tuple(v - p for v, p in zip(vals, prev))
                    total = sum(delta)
                    idle = delta[3] + delta[4]  # idle + iowait
                    cpu_pcts[name] = (1.0 - idle / total) * 100 if total > 0 else 0.0
                else:
                    cpu_pcts[name] = 0.0
        else:
            cpu_pcts = {name: 0.0 for name in cpu_raw}
        self._prev_cpu = cpu_raw

        # Memory
        mem = _parse_meminfo()
        self._mem_total_kb = mem.get("MemTotal", 1) or 1

        # Disk rates (bytes/s) — zero on first sample so devices always appear
        disk_raw = _parse_diskstats()
        disk_rates = {}
        for dev, (r, w) in disk_raw.items():
            if self._prev_disk:
                pr, pw = self._prev_disk.get(dev, (r, w))
                disk_rates[dev] = ((r - pr) * 512 / dt, (w - pw) * 512 / dt)
            else:
                disk_rates[dev] = (0.0, 0.0)
        self._prev_disk = disk_raw

        # Network rates (bytes/s) — zero on first sample so interfaces always appear
        net_raw = _parse_net_dev()
        net_rates = {}
        for iface, (rx, tx) in net_raw.items():
            if self._prev_net:
                prx, ptx = self._prev_net.get(iface, (rx, tx))
                net_rates[iface] = ((rx - prx) / dt, (tx - ptx) / dt)
            else:
                net_rates[iface] = (0.0, 0.0)
        self._prev_net = net_raw

        # vmstat rates
        vm_raw = _parse_vmstat()
        vm_rates = {}
        if self._prev_vmstat:
            for k in ("pgfault", "pgmajfault", "pswpin", "pswpout"):
                prev = self._prev_vmstat.get(k, 0)
                curr = vm_raw.get(k, 0)
                vm_rates[k] = max(0.0, (curr - prev) / dt)
        self._prev_vmstat = vm_raw

        # Processes
        procs = _parse_processes()
        if self._prev_procs is not None:
            prev_map = {p["pid"]: p for p in self._prev_procs}
            for p in procs:
                prev = prev_map.get(p["pid"])
                if prev:
                    tick_delta = p["cpu_ticks"] - prev["cpu_ticks"]
                    p["cpu_pct"] = min(100.0, (tick_delta / self._hz / dt) * 100)
                p["mem_pct"] = (p["rss_kb"] / self._mem_total_kb) * 100
        self._prev_procs = procs

        return {
            "cpu": cpu_pcts,
            "mem": mem,
            "disk": disk_rates,
            "net": net_rates,
            "vm": vm_rates,
            "procs": procs,
            "uptime": _read_uptime(),
            "loadavg": _read_loadavg(),
            "hostname": _hostname(),
            "kernel": running_kernel_version(),
        }


# ── TUI Renderer ─────────────────────────────────────────────────────

LOWER_PANELS = ["dmesg", "io", "net", "irq", "dkms", "pci", "sysfs"]
LOWER_LABELS  = {"dmesg": "dmesg", "io": "I/O", "net": "Net", "irq": "IRQ",
                 "dkms": "DKMS", "pci": "PCI", "sysfs": "sysfs"}
SORT_KEYS     = ["cpu", "mem", "pid", "name"]


class TopUI:
    def __init__(self, stdscr, interval):
        self.stdscr    = stdscr
        self.interval  = interval
        self.stats     = SystemStats()
        self.data      = {}
        self.proc_scroll  = 0
        self.proc_sort    = "cpu"
        self.lower_panel  = "dmesg"
        self._dmesg_lines = []
        self._dmesg_ts    = 0.0
        self._irq_cache   = []
        self._irq_ts      = 0.0
        self._mod_cache   = []
        self._mod_ts      = 0.0
        self._dkms_cache  = []
        self._dkms_ts     = 0.0
        self._sysfs_path           = "/sys"
        self._sysfs_entries        = []   # cached dir listing for current path
        self._sysfs_cursor         = 0
        self._sysfs_scroll         = 0
        self._sysfs_content        = []   # right pane lines (file or dir preview)
        self._sysfs_content_scroll = 0
        self._sysfs_preset_cursor  = 0   # cursor in lower-panel preset list
        self._pci_cache      = []
        self._pci_tree_flat  = []     # [(prefix_str, device_dict), ...] — tree order
        self._pci_ts         = 0.0
        self._pci_cursor     = 0      # cursor index (into flat list or tree flat)
        self._pci_scroll     = 0      # scroll offset for pci lists
        self._pci_tree_mode  = False  # toggle: flat list vs tree view
        self._pci_detail_cache = {}   # slot -> detail lines
        self._mode         = "normal"  # "normal"|"proc_detail"|"mod_detail"|"pci_detail"|"sysfs_view"
        self._focus        = "left"    # "left" | "right" | "lower"
        self._lower_scroll = {}        # panel_name -> scroll offset
        self._lower_height = 10        # updated each render, used for page up/down
        self._proc_height  = 10        # updated each render, used for page up/down
        self._proc_cursor  = 0         # absolute index in sorted proc list
        self._pinned_pid   = None      # PID of highlighted process; stable across refreshes
        self._mod_cursor   = 0         # absolute index in mod list
        self._mod_list_scroll = 0      # scroll offset for module list right pane
        self._detail_scroll = 0        # vertical scroll for whichever detail pane is active
        self._h_scroll = 0             # horizontal scroll for detail panes (long lines)
        self._mod_detail_cache = {}    # module name -> detail lines (modinfo is slow)

    # ── Main loop ───────────────────────────────────────────────────

    def run(self):
        curses.curs_set(0)
        curses.use_default_colors()
        if curses.has_colors():
            curses.init_pair(1, curses.COLOR_CYAN,    -1)  # header
            curses.init_pair(2, curses.COLOR_GREEN,   -1)  # low / ok
            curses.init_pair(3, curses.COLOR_YELLOW,  -1)  # medium
            curses.init_pair(4, curses.COLOR_RED,     -1)  # high / error
            curses.init_pair(5, curses.COLOR_WHITE,   -1)  # normal
            curses.init_pair(6, curses.COLOR_MAGENTA, -1)  # accent

        self.stdscr.timeout(self.interval * 1000)
        last_refresh = 0.0

        while True:
            now = time.monotonic()

            if now - last_refresh >= self.interval:
                self.data = self.stats.collect()
                self._pin_cursor()
                # Refresh dmesg / IRQ less aggressively
                if now - self._dmesg_ts >= self.interval * 3:
                    self._dmesg_lines = _read_dmesg(80)
                    self._dmesg_ts = now
                if now - self._irq_ts >= self.interval * 3:
                    self._irq_cache = _parse_interrupts()
                    self._irq_ts = now
                if now - self._mod_ts >= self.interval * 2:
                    self._mod_cache = _parse_modules()
                    self._mod_ts = now
                if now - self._dkms_ts >= self.interval * 10:
                    self._dkms_cache = _read_dkms_status()
                    self._dkms_ts = now
                if now - self._pci_ts >= self.interval * 6:
                    self._pci_cache = _parse_pci_devices()
                    self._pci_tree_flat = _build_pci_tree(self._pci_cache)
                    self._pci_detail_cache.clear()
                    self._pci_ts = now
                self._render()
                last_refresh = now

            key = self.stdscr.getch()

            if key == -1:
                continue  # timeout — loop back to refresh check

            # ── Quit / back ──────────────────────────────────────────
            if key in (ord("q"), 27) and self._mode == "normal" and self._focus != "lower":
                break
            elif key in (ord("b"), 27) and self._mode != "normal":
                self._mode = "normal"
                self._detail_scroll = 0
                self._h_scroll = 0
                self._focus = "left"
                self._render()

            elif key == ord("h"):
                self._draw_help_overlay()

            # ── Tab: cycle focus left → right → lower → left ─────────
            elif key == ord("\t"):
                if self._focus == "left":
                    self._focus = "right"
                elif self._focus == "right":
                    self._focus = "lower"
                else:
                    self._focus = "left"
                self._detail_scroll = 0
                self._h_scroll = 0
                self._render()

            # ── Enter: drill into proc, module, or PCI device ────────
            elif key in (curses.KEY_ENTER, 10, 13):
                if self._mode == "normal" and self._focus == "left":
                    self._mode = "proc_detail"
                    self._detail_scroll = 0
                    self._h_scroll = 0
                    self._render()
                elif self._mode == "normal" and self._focus == "right":
                    self._mode = "mod_detail"
                    self._detail_scroll = 0
                    self._h_scroll = 0
                    self._focus = "right"  # stay on mod list
                    self._render()
                elif self._focus == "lower" and self.lower_panel == "pci":
                    self._mode = "pci_detail"
                    self._detail_scroll = 0
                    self._h_scroll = 0
                    self._focus = "left"
                    self._render()
                elif self._focus == "lower" and self.lower_panel == "sysfs":
                    path, _ = _SYSFS_PRESETS[self._sysfs_preset_cursor]
                    self._sysfs_cd(path)
                    self._mode = "sysfs_view"
                    self._detail_scroll = 0
                    self._focus = "left"
                    self._render()
                elif self._mode == "sysfs_view" and self._focus == "left":
                    # Enter on a dir: cd into it. Enter on a file: focus right pane
                    entries = self._sysfs_entries
                    if entries:
                        idx   = max(0, min(len(entries) - 1, self._sysfs_cursor))
                        entry = entries[idx]
                        full  = os.path.join(self._sysfs_path, entry["name"])
                        if entry["kind"] == "dir":
                            self._sysfs_cd(full)
                        elif entry["kind"] == "link":
                            target = os.path.join(self._sysfs_path, entry["target"])
                            if os.path.isdir(target):
                                self._sysfs_cd(target)
                            else:
                                self._focus = "right"
                                self._detail_scroll = 0
                        else:
                            self._focus = "right"
                            self._detail_scroll = 0
                    self._render()

            # ── Left/right arrows ────────────────────────────────────
            elif key == curses.KEY_RIGHT:
                if self._mode == "sysfs_view" and self._focus == "left":
                    # → same as Enter in sysfs (descend into dir)
                    entries = self._sysfs_entries
                    if entries:
                        idx   = max(0, min(len(entries) - 1, self._sysfs_cursor))
                        entry = entries[idx]
                        full  = os.path.join(self._sysfs_path, entry["name"])
                        if entry["kind"] == "dir":
                            self._sysfs_cd(full)
                        elif entry["kind"] == "link":
                            target = os.path.join(self._sysfs_path, entry["target"])
                            if os.path.isdir(target):
                                self._sysfs_cd(target)
                elif self._focus == "lower":
                    idx = LOWER_PANELS.index(self.lower_panel)
                    self.lower_panel = LOWER_PANELS[(idx + 1) % len(LOWER_PANELS)]
                elif (self._focus == "right" and self._mode in ("proc_detail", "pci_detail")) or \
                     (self._focus == "left"  and self._mode == "mod_detail"):
                    self._h_scroll += 4
                self._render()

            elif key == curses.KEY_LEFT:
                if self._mode == "sysfs_view" and self._focus == "left":
                    # ← go up one directory level
                    parent = os.path.dirname(self._sysfs_path.rstrip("/"))
                    if parent and parent != self._sysfs_path and parent.startswith("/sys"):
                        self._sysfs_cd(parent)
                    elif self._sysfs_path != "/sys":
                        self._sysfs_cd("/sys")
                elif self._focus == "lower":
                    idx = LOWER_PANELS.index(self.lower_panel)
                    self.lower_panel = LOWER_PANELS[(idx - 1) % len(LOWER_PANELS)]
                elif (self._focus == "right" and self._mode in ("proc_detail", "pci_detail")) or \
                     (self._focus == "left"  and self._mode == "mod_detail"):
                    self._h_scroll = max(0, self._h_scroll - 4)
                self._render()

            # ── Scroll / cursor movement ─────────────────────────────
            elif key in (curses.KEY_DOWN, ord("j")):
                self._do_scroll(1)

            elif key in (curses.KEY_UP, ord("k")):
                self._do_scroll(-1)

            elif key == curses.KEY_NPAGE:
                self._do_scroll(max(1, self._proc_height - 1))

            elif key == curses.KEY_PPAGE:
                self._do_scroll(-max(1, self._proc_height - 1))

            # ── Sort keys (only when proc list is active) ─────────────
            elif key == ord("c"):
                self.proc_sort = "cpu";  self.proc_scroll = 0;  self._proc_cursor = 0;  self._render()
            elif key == ord("m"):
                self.proc_sort = "mem";  self.proc_scroll = 0;  self._proc_cursor = 0;  self._render()
            elif key == ord("p"):
                self.proc_sort = "pid";  self.proc_scroll = 0;  self._proc_cursor = 0;  self._render()
            elif key == ord("n"):
                self.proc_sort = "name"; self.proc_scroll = 0;  self._proc_cursor = 0;  self._render()

            # ── Panel select ─────────────────────────────────────────
            elif key == ord("d"):
                self.lower_panel = "dmesg"; self._focus = "lower"; self._render()
            elif key == ord("i"):
                self.lower_panel = "io";    self._focus = "lower"; self._render()
            elif key == ord("e"):
                self.lower_panel = "net";   self._focus = "lower"; self._render()
            elif key == ord("r"):
                self.lower_panel = "irq";   self._focus = "lower"; self._render()
            elif key == ord("x"):
                self.lower_panel = "dkms";  self._focus = "lower"; self._render()
            elif key == ord("w"):
                self.lower_panel = "pci";   self._focus = "lower"; self._render()
            elif key == ord("s"):
                self.lower_panel = "sysfs"; self._focus = "lower"; self._render()
            elif key == ord("r") and self._focus == "lower" and self.lower_panel == "sysfs":
                # Resume: jump straight into sysfs_view at last path
                self._sysfs_cd(self._sysfs_path)
                self._mode = "sysfs_view"
                self._detail_scroll = 0
                self._focus = "left"
                self._render()
            elif key == ord("t") and self.lower_panel == "pci" or \
                 key == ord("t") and self._mode == "pci_detail":
                self._pci_tree_mode = not self._pci_tree_mode
                self._pci_cursor = 0
                self._pci_scroll = 0
                self._render()

    # ── Help overlay ────────────────────────────────────────────────

    _HELP = [
        ("Navigation",    None),
        ("↑ / k",         "Scroll focused pane up"),
        ("↓ / j",         "Scroll focused pane down"),
        ("Tab",           "Cycle focus: left → right → lower → left"),
        ("← / →",         "Scroll detail pane horizontally (or cycle lower panel)"),
        ("PgDn / PgUp",   "Page down / up in focused section"),
        ("q / Esc",       "Quit (or back to normal from drill-down)"),
        ("h",             "Show this help"),
        ("",              None),
        ("Split panes",   None),
        ("Enter",         "Drill down: left→proc detail in right; right→mod detail in left"),
        ("b / Esc",       "Return to normal split view from drill-down"),
        ("",              None),
        ("Sort processes", None),
        ("c",             "Sort by CPU usage"),
        ("m",             "Sort by memory usage"),
        ("p",             "Sort by PID"),
        ("n",             "Sort by process name"),
        ("",              None),
        ("Lower panel",   None),
        ("d",             "dmesg — kernel log (errors/warnings highlighted)"),
        ("i",             "I/O — disk read/write rates per device"),
        ("e",             "Net — network rx/tx rates per interface"),
        ("r",             "IRQ — interrupt counts sorted by frequency"),
        ("x",             "DKMS — DKMS module build/install status"),
        ("w",             "PCI — device list; Enter to drill into detail"),
        ("t",             "PCI — toggle tree / flat list view"),
        ("s",             "sysfs — browse /sys tree; Enter/→ descend, ← parent dir"),
    ]

    def _draw_help_overlay(self):
        h, w = self.stdscr.getmaxyx()

        box_w = min(66, w - 4)
        box_h = len(self._HELP) + 4
        by = max(0, (h - box_h) // 2)
        bx = max(0, (w - box_w) // 2)

        # Shadow / blank the box area first
        for row in range(by, min(by + box_h, h - 1)):
            self._addstr(row, bx, " " * box_w)

        # Border
        self._addstr(by, bx,
                     "┌" + "─" * (box_w - 2) + "┐",
                     curses.color_pair(1) | curses.A_BOLD)
        title = "  krowbar top — hotkeys  "
        self._addstr(by, bx + (box_w - len(title)) // 2, title,
                     curses.color_pair(1) | curses.A_BOLD)
        self._addstr(by + box_h - 1, bx,
                     "└" + "─" * (box_w - 2) + "┘",
                     curses.color_pair(1) | curses.A_BOLD)
        for row in range(by + 1, by + box_h - 1):
            self._addstr(row, bx, "│", curses.color_pair(1) | curses.A_BOLD)
            self._addstr(row, bx + box_w - 1, "│", curses.color_pair(1) | curses.A_BOLD)

        # Content
        cy = by + 1
        for key, desc in self._HELP:
            if cy >= by + box_h - 2:
                break
            if desc is None:
                # Section header
                if key:
                    self._addstr(cy, bx + 2, f" {key} ",
                                 curses.A_BOLD | curses.A_REVERSE)
            else:
                self._addstr(cy, bx + 2, f"{key:<12}", curses.color_pair(3) | curses.A_BOLD)
                self._addstr(cy, bx + 15, desc[:box_w - 17])
            cy += 1

        # Dismiss hint
        hint = " press any key to close "
        self._addstr(by + box_h - 1,
                     bx + (box_w - len(hint)) // 2,
                     hint,
                     curses.color_pair(1) | curses.A_BOLD)

        self.stdscr.refresh()
        # Block until a key is pressed, then redraw the main view
        self.stdscr.timeout(-1)
        self.stdscr.getch()
        self.stdscr.timeout(self.interval * 1000)
        self._render()

    # ── Layout ──────────────────────────────────────────────────────

    def _render(self):
        if not self.data:
            return
        h, w = self.stdscr.getmaxyx()
        self.stdscr.erase()

        y = self._draw_header(0, w)
        y = self._draw_stats_header(y, w)

        # Divider
        self._hline(y, w); y += 1

        # Vertical split: left=process list (~40%), right=detail pane (~60%)
        remaining = h - y - 2
        proc_h  = max(4, remaining * 2 // 3)
        lower_h = max(3, remaining - proc_h)
        self._proc_height  = proc_h
        self._lower_height = lower_h

        left_w  = max(44, w // 2)
        right_w = w - left_w - 1   # -1 for separator column

        split_y = y
        sep_attr = curses.color_pair(5) | curses.A_DIM

        if self._mode == "proc_detail":
            self._draw_procs(split_y, left_w, proc_h)
            for row in range(split_y, split_y + proc_h):
                self._addstr(row, left_w, "│", sep_attr)
            self._draw_proc_detail_pane(split_y, left_w + 1, right_w, proc_h)
        elif self._mode == "mod_detail":
            self._draw_mod_detail_pane(split_y, 0, left_w, proc_h)
            for row in range(split_y, split_y + proc_h):
                self._addstr(row, left_w, "│", sep_attr)
            self._draw_mod_list(split_y, left_w + 1, right_w, proc_h)
        elif self._mode == "pci_detail":
            self._draw_pci_list(split_y, 0, left_w, proc_h)
            for row in range(split_y, split_y + proc_h):
                self._addstr(row, left_w, "│", sep_attr)
            self._draw_pci_detail_pane(split_y, left_w + 1, right_w, proc_h)
        elif self._mode == "sysfs_view":
            self._draw_sysfs_list(split_y, 0, left_w, proc_h)
            for row in range(split_y, split_y + proc_h):
                self._addstr(row, left_w, "│", sep_attr)
            self._draw_sysfs_content_pane(split_y, left_w + 1, right_w, proc_h)
        else:  # normal
            self._draw_procs(split_y, left_w, proc_h)
            for row in range(split_y, split_y + proc_h):
                self._addstr(row, left_w, "│", sep_attr)
            self._draw_mod_list(split_y, left_w + 1, right_w, proc_h)

        y += proc_h
        self._draw_panel_tabs(y, w); y += 1
        self._draw_lower(y, w, lower_h)
        self._draw_footer(h, w)

        self.stdscr.refresh()

    def _hline(self, y, w):
        try:
            self.stdscr.addstr(y, 0, "─" * (w - 1))
        except curses.error:
            pass

    def _addstr(self, y, x, s, attr=0):
        try:
            self.stdscr.addstr(y, x, s, attr)
        except curses.error:
            pass

    # ── Header bar ──────────────────────────────────────────────────

    def _draw_header(self, y, w):
        d = self.data
        load = d.get("loadavg", ("?", "?", "?"))
        uptime  = _format_uptime(d.get("uptime", 0))
        hostname = d.get("hostname", "?")
        kernel  = d.get("kernel", "?")
        cpu_dict = d.get("cpu", {})
        n_cores = len([k for k in cpu_dict if k != "cpu"])

        title = f" krowbar top  {hostname}  kernel:{kernel}  cpus:{n_cores} "
        self._addstr(y, 0, title[:w - 1].ljust(w - 1),
                     curses.color_pair(1) | curses.A_BOLD | curses.A_REVERSE)
        return y + 1

    # ── CPU / MEM / NET / DISK split header ─────────────────────────

    def _cpu_attr(self, pct):
        if pct >= 80:
            return curses.color_pair(4)
        if pct >= 50:
            return curses.color_pair(3)
        return curses.color_pair(2)

    def _build_cpu_lines(self, left_w):
        """Return list of (text, attr) for the CPU section, clipped to left_w."""
        cpu = self.data.get("cpu", {})
        agg = cpu.get("cpu", 0.0)
        cores = sorted(
            [(k, v) for k, v in cpu.items() if k != "cpu"],
            key=lambda x: int(x[0][3:]) if x[0][3:].isdigit() else 0,
        )
        n = len(cores)
        if n == 0:
            return []

        load   = self.data.get("loadavg", ("?", "?", "?"))
        uptime = _format_uptime(self.data.get("uptime", 0))

        lines = []
        agg_txt = (f" CPU  {agg:5.1f}%"
                   f"  load:{load[0]} {load[1]} {load[2]}"
                   f"  up:{uptime}  {n} cores")
        lines.append((agg_txt[:left_w], self._cpu_attr(agg)))

        if n <= 32:
            cell_w  = 9
            per_row = max(1, (left_w - 1) // cell_w)
            for i in range(0, n, per_row):
                parts = []
                for name, pct in cores[i:i + per_row]:
                    parts.append((f"  {int(name[3:]):>3}:{pct:3.0f}%", self._cpu_attr(pct)))
                lines.append(parts)   # list of (chunk, attr) → drawn per-cell
        else:
            label_w = 6
            cell_w  = 4
            per_row = max(1, (left_w - label_w) // cell_w)
            for row_start in range(0, n, per_row):
                row_cores = cores[row_start:row_start + per_row]
                label = f"  {row_start:>3}: "
                parts = [(label, curses.color_pair(5) | curses.A_DIM)]
                for name, pct in row_cores:
                    parts.append((f"{pct:3.0f} ", self._cpu_attr(pct)))
                lines.append(parts)

        return lines

    def _build_mem_lines(self, left_w):
        """Return list of (text, attr) for the MEM section, clipped to left_w."""
        mem = self.data.get("mem", {})
        total    = mem.get("MemTotal",     0)
        avail    = mem.get("MemAvailable", 0)
        used     = total - avail
        buffers  = mem.get("Buffers",     0)
        cached   = mem.get("Cached",      0) + mem.get("SReclaimable", 0)
        sw_total = mem.get("SwapTotal",   0)
        sw_free  = mem.get("SwapFree",    0)
        sw_used  = sw_total - sw_free
        slab     = mem.get("Slab",        0)
        vmalloc  = mem.get("VmallocUsed", 0)
        vm       = self.data.get("vm", {})
        kb = lambda k: k * 1024
        mem_pct = (used / total * 100) if total else 0.0

        lines = []
        mem_txt = (f" MEM  {_fmt(kb(used))}/{_fmt(kb(total))}  {mem_pct:.1f}%"
                   f"  avail:{_fmt(kb(avail))}  buf:{_fmt(kb(buffers))}"
                   f"  cache:{_fmt(kb(cached))}  slab:{_fmt(kb(slab))}")
        lines.append((mem_txt[:left_w], self._cpu_attr(mem_pct)))

        if sw_total > 0:
            sw_pct = (sw_used / sw_total * 100) if sw_total else 0.0
            sw_txt = (f" SWP  {_fmt(kb(sw_used))}/{_fmt(kb(sw_total))}  {sw_pct:.1f}%"
                      f"  vmalloc:{_fmt(kb(vmalloc))}")
            if vm:
                sw_txt += (f"  pgflt:{vm.get('pgfault', 0):.0f}/s"
                           f"  majflt:{vm.get('pgmajfault', 0):.0f}/s"
                           f"  swapin:{vm.get('pswpin', 0):.0f}/s"
                           f"  swapout:{vm.get('pswpout', 0):.0f}/s")
            lines.append((sw_txt[:left_w], self._cpu_attr(sw_pct)))
        elif vm:
            pgf  = vm.get("pgfault",    0.0)
            pgmf = vm.get("pgmajfault", 0.0)
            vm_txt = (f" vm  pgflt:{pgf:.0f}/s  majflt:{pgmf:.0f}/s"
                      f"  vmalloc:{_fmt(kb(vmalloc))}")
            lines.append((vm_txt[:left_w], curses.color_pair(5) | curses.A_DIM))

        return lines

    def _build_net_lines(self, right_w):
        """Return list of (text, attr) for the network panel, clipped to right_w."""
        net = self.data.get("net", {})
        if not net:
            return [(" net  (no interfaces)", curses.color_pair(5) | curses.A_DIM)]
        lines = []
        ifaces = sorted(net.keys())
        label_done = False
        for iface in ifaces:
            rx, tx = net[iface]
            prefix = " net " if not label_done else "     "
            label_done = True
            txt = f"{prefix} {iface:<12} rx:{_fmt(rx):>7}/s  tx:{_fmt(tx):>7}/s"
            # Color by aggregate throughput
            total_bps = rx + tx
            if total_bps > 500 * 1024 * 1024:
                attr = curses.color_pair(4)
            elif total_bps > 50 * 1024 * 1024:
                attr = curses.color_pair(3)
            else:
                attr = curses.color_pair(2)
            lines.append((txt[:right_w - 1], attr))
        return lines

    def _build_disk_lines(self, right_w):
        """Return list of (text, attr) for disk I/O panel, clipped to right_w."""
        disk = self.data.get("disk", {})
        if not disk:
            return [(" dsk  (no devices)", curses.color_pair(5) | curses.A_DIM)]
        lines = []
        devs = sorted(disk.keys())
        label_done = False
        for dev in devs:
            rd, wr = disk[dev]
            prefix = " dsk " if not label_done else "     "
            label_done = True
            txt = f"{prefix} {dev:<12} rd:{_fmt(rd):>7}/s  wr:{_fmt(wr):>7}/s"
            total_bps = rd + wr
            if total_bps > 200 * 1024 * 1024:
                attr = curses.color_pair(4)
            elif total_bps > 20 * 1024 * 1024:
                attr = curses.color_pair(3)
            else:
                attr = curses.color_pair(2)
            lines.append((txt[:right_w - 1], attr))
        return lines

    def _draw_stats_header(self, y, w):
        """Draw CPU+NET (top block) and MEM+DISK (bottom block) side by side."""
        # Split: left ~58%, separator, right ~42%
        left_w  = max(40, w * 58 // 100)
        right_w = w - left_w - 1
        sep_attr = curses.color_pair(5) | curses.A_DIM

        cpu_lines  = self._build_cpu_lines(left_w)
        net_lines  = self._build_net_lines(right_w)
        mem_lines  = self._build_mem_lines(left_w)
        disk_lines = self._build_disk_lines(right_w)

        def draw_block(left_lines, right_lines, start_y):
            rows = max(len(left_lines), len(right_lines))
            for i in range(rows):
                row = start_y + i
                # Left cell
                if i < len(left_lines):
                    entry = left_lines[i]
                    if isinstance(entry, list):
                        # Per-core multi-color row
                        x = 0
                        for chunk, attr in entry:
                            if x >= left_w:
                                break
                            self._addstr(row, x, chunk[:left_w - x], attr)
                            x += len(chunk)
                        # Pad remainder so separator is clean
                        if x < left_w:
                            self._addstr(row, x, " " * (left_w - x))
                    else:
                        txt, attr = entry
                        self._addstr(row, 0, txt.ljust(left_w)[:left_w], attr)
                else:
                    self._addstr(row, 0, " " * left_w)
                # Separator
                self._addstr(row, left_w, "│", sep_attr)
                # Right cell
                if i < len(right_lines):
                    txt, attr = right_lines[i]
                    self._addstr(row, left_w + 1, txt[:right_w - 1], attr)
            return start_y + rows

        y = draw_block(cpu_lines, net_lines, y)
        y = draw_block(mem_lines, disk_lines, y)
        return y

    # ── Process list ────────────────────────────────────────────────

    def _pin_cursor(self):
        """After a data refresh, keep _proc_cursor pointing at the same PID."""
        procs = self._sorted_procs()
        if not procs:
            return
        if self._pinned_pid is not None:
            for i, p in enumerate(procs):
                if p["pid"] == self._pinned_pid:
                    self._proc_cursor = i
                    return
        # PID gone (process exited) — keep cursor clamped to valid range
        self._proc_cursor = max(0, min(len(procs) - 1, self._proc_cursor))
        self._pinned_pid = procs[self._proc_cursor]["pid"]

    def _sorted_procs(self):
        procs = self.data.get("procs", [])
        if self.proc_sort == "cpu":
            return sorted(procs, key=lambda p: p["cpu_pct"], reverse=True)
        if self.proc_sort == "mem":
            return sorted(procs, key=lambda p: p["rss_kb"], reverse=True)
        if self.proc_sort == "pid":
            return sorted(procs, key=lambda p: p["pid"])
        return sorted(procs, key=lambda p: p["comm"].lower())

    def _draw_procs(self, y, x_off, height):
        """Draw process list in a pane starting at column x_off."""
        h, w = self.stdscr.getmaxyx()
        pane_w = x_off  # x_off IS the pane width (left pane width passed from _render)
        procs = self._sorted_procs()
        n = len(procs)

        def col(label, active):
            return f"{label}▼" if active else label

        focused = self._focus == "left"
        hdr_attr = (curses.color_pair(1) | curses.A_BOLD | curses.A_REVERSE) if focused \
                   else (curses.A_BOLD | curses.A_REVERSE)
        hdr = (f" {'PID':>7}  ST  "
               f"{col('CPU%', self.proc_sort=='cpu'):>6}  "
               f"{col('MEM%', self.proc_sort=='mem'):>5}  "
               f"{col('CMD', self.proc_sort=='name')}")
        self._addstr(y, 0, hdr[:pane_w - 1].ljust(pane_w - 1), hdr_attr)
        y += 1

        visible = height - 1
        self._proc_cursor = max(0, min(n - 1, self._proc_cursor)) if n else 0
        if self._proc_cursor < self.proc_scroll:
            self.proc_scroll = self._proc_cursor
        if self._proc_cursor >= self.proc_scroll + visible:
            self.proc_scroll = self._proc_cursor - visible + 1
        self.proc_scroll = max(0, self.proc_scroll)

        mem_tot = self.data.get("mem", {}).get("MemTotal", 1)

        for i, proc in enumerate(procs[self.proc_scroll:self.proc_scroll + visible]):
            if y >= h - 3:
                break
            abs_idx = self.proc_scroll + i
            is_cursor = (focused and abs_idx == self._proc_cursor)
            mem_pct = (proc["rss_kb"] / mem_tot * 100) if mem_tot else 0.0
            line = (f" {proc['pid']:>7}  {proc['state']:<2}  "
                    f"{proc['cpu_pct']:>5.1f}%  {mem_pct:>4.1f}%  {proc['comm']}")
            attr = self._cpu_attr(proc["cpu_pct"])
            if is_cursor:
                attr = attr | curses.A_REVERSE
            self._addstr(y, 0, line[:pane_w - 1], attr)
            y += 1

    # ── Lower panel tabs ────────────────────────────────────────────

    # ── Shared detail line renderer ──────────────────────────────────

    def _render_detail_lines(self, lines, scroll, y, x_off, pane_w, max_rows, focused):
        h = self.stdscr.getmaxyx()[0]
        max_scroll = max(0, len(lines) - max_rows)
        if focused:
            self._detail_scroll = min(self._detail_scroll, max_scroll)
            scroll = self._detail_scroll
            h_off = self._h_scroll
        else:
            scroll = 0
            h_off = 0
        for line in lines[scroll:scroll + max_rows]:
            if y >= h - 3:
                break
            if line.startswith("==") and line.endswith("=="):
                sec = line.strip("=").strip()
                ruler = f" {sec} " + "─" * max(0, pane_w - len(sec) - 4)
                self._addstr(y, x_off, ruler[h_off:h_off + pane_w - 1],
                             curses.color_pair(1) | curses.A_BOLD)
            elif line == "":
                pass
            elif line.startswith("  ") and ":" in line:
                # Render full key:value as one string, then apply h_off
                k, _, v = line.partition(":")
                full = (k + ":" + " " + v)
                visible = full[h_off:h_off + pane_w - 1]
                # Re-apply bold yellow to the key portion if still visible
                key_end = max(0, len(k) + 1 - h_off)
                if key_end > 0:
                    self._addstr(y, x_off, visible[:key_end],
                                 curses.color_pair(3) | curses.A_BOLD)
                if key_end < len(visible):
                    self._addstr(y, x_off + key_end, visible[key_end:])
            else:
                self._addstr(y, x_off, line[h_off:h_off + pane_w - 1])
            y += 1
        if focused and max_scroll > 0 and y > 1:
            pct = int(scroll / max(1, max_scroll) * 100)
            self._addstr(y - 1, x_off + pane_w - 6, f" {pct:>3}%", curses.A_DIM)

    # ── Process detail pane (right, in proc_detail mode) ─────────────

    def _draw_proc_detail_pane(self, y, x_off, pane_w, height):
        procs = self._sorted_procs()
        if not procs:
            self._addstr(y, x_off, " (no processes)"[:pane_w - 1]); return
        self._proc_cursor = max(0, min(len(procs) - 1, self._proc_cursor))
        proc = procs[self._proc_cursor]
        lines = _read_proc_detail(proc["pid"])
        focused = self._focus == "right"
        title = f" ◀ {proc['comm']}  [PID {proc['pid']}]  b/Esc:back "
        title_attr = ((curses.color_pair(1) if focused else curses.color_pair(6))
                      | curses.A_BOLD | curses.A_REVERSE)
        self._addstr(y, x_off, title[:pane_w - 1].ljust(pane_w - 1), title_attr)
        self._render_detail_lines(lines, self._detail_scroll,
                                  y + 1, x_off, pane_w, height - 1, focused)

    # ── Module detail pane (left, in mod_detail mode) ────────────────

    def _draw_mod_detail_pane(self, y, x_off, pane_w, height):
        mods = self._mod_cache
        if not mods:
            self._addstr(y, x_off, " (loading modules...)"[:pane_w - 1]); return
        self._mod_cursor = max(0, min(len(mods) - 1, self._mod_cursor))
        name = mods[self._mod_cursor]["name"]
        if name not in self._mod_detail_cache:
            self._mod_detail_cache[name] = _read_mod_detail(name)
        lines = self._mod_detail_cache[name]
        focused = self._focus == "left"
        title = f" ◀ {name}  b/Esc:back "
        title_attr = ((curses.color_pair(1) if focused else curses.color_pair(6))
                      | curses.A_BOLD | curses.A_REVERSE)
        self._addstr(y, x_off, title[:pane_w - 1].ljust(pane_w - 1), title_attr)
        self._render_detail_lines(lines, self._detail_scroll,
                                  y + 1, x_off, pane_w, height - 1, focused)

    # ── Module list pane (right, normal + mod_detail mode) ───────────

    def _draw_mod_list(self, y, x_off, pane_w, height):
        h = self.stdscr.getmaxyx()[0]
        mods = self._mod_cache
        focused = self._focus == "right" and self._mode != "proc_detail"
        title_attr = ((curses.color_pair(1) if focused else curses.A_BOLD)
                      | curses.A_REVERSE)
        count = f" ({len(mods)})" if mods else ""
        title = f" Kernel Modules{count}  Enter:detail "
        self._addstr(y, x_off, title[:pane_w - 1].ljust(pane_w - 1), title_attr)
        y += 1

        if not mods:
            self._addstr(y, x_off, " (loading...)"[:pane_w - 1]); return

        visible_h = height - 1
        self._mod_cursor = max(0, min(len(mods) - 1, self._mod_cursor))
        if self._mod_cursor < self._mod_list_scroll:
            self._mod_list_scroll = self._mod_cursor
        if self._mod_cursor >= self._mod_list_scroll + visible_h:
            self._mod_list_scroll = self._mod_cursor - visible_h + 1
        self._mod_list_scroll = max(0, self._mod_list_scroll)

        for i, mod in enumerate(mods[self._mod_list_scroll:
                                      self._mod_list_scroll + visible_h]):
            if y >= h - 3:
                break
            abs_idx = self._mod_list_scroll + i
            is_cursor = focused and abs_idx == self._mod_cursor
            state_attr = (curses.color_pair(3) if mod["state"] != "Live"
                          else curses.color_pair(5))
            if is_cursor:
                state_attr = state_attr | curses.A_REVERSE
            line = f" {mod['name']:<22}  {mod['use_count']:>3}  {mod['state']}"
            self._addstr(y, x_off, line[:pane_w - 1], state_attr)
            y += 1

    # ── PCI panes ────────────────────────────────────────────────────

    def _pci_active_list(self):
        """Return the current PCI row list: [(prefix, dev)] in flat or tree mode."""
        if self._pci_tree_mode:
            return self._pci_tree_flat
        return [("", d) for d in self._pci_cache]

    def _pci_selected_slot(self):
        """Return the slot string for the currently highlighted PCI device."""
        rows = self._pci_active_list()
        if not rows:
            return None
        idx = max(0, min(len(rows) - 1, self._pci_cursor))
        return rows[idx][1]["slot"]

    def _pci_clamp_scroll(self, visible):
        n = len(self._pci_active_list())
        self._pci_cursor = max(0, min(n - 1, self._pci_cursor)) if n else 0
        if self._pci_cursor < self._pci_scroll:
            self._pci_scroll = self._pci_cursor
        if self._pci_cursor >= self._pci_scroll + visible:
            self._pci_scroll = self._pci_cursor - visible + 1

    def _pci_row_line_flat(self, dev, pane_w):
        """One line for flat list mode."""
        drv   = dev["driver"] or "unbound"
        speed = dev.get("current_link_speed", "") or "—"
        iommu = dev.get("iommu_group", "") or "—"
        numa  = dev.get("numa_node", "") or "—"
        vd    = f"{dev['vendor']}:{dev['device']}"
        return (f" {dev['slot']:<14}  {dev['class_name']:<16}  {drv:<18}"
                f"  {speed:<12}  {iommu:>5}  {numa:>4}  {vd}")

    def _pci_row_line_tree(self, prefix, dev, pane_w):
        """One line for tree mode: prefix + slot + class + driver."""
        drv   = dev["driver"] or "unbound"
        slot  = dev["slot"]
        cls   = dev["class_name"]
        # Truncate prefix + slot to keep line useful on narrow panes
        pfx_slot = f"{prefix}{slot}"
        return f" {pfx_slot:<32}  {cls:<16}  {drv}"

    def _draw_pci_rows(self, rows, focused, y, x_off, pane_w, height, max_y):
        """Shared renderer for a scrollable PCI row list (flat or tree)."""
        visible = height - 1
        self._pci_clamp_scroll(visible)
        for idx, (prefix, dev) in enumerate(rows[self._pci_scroll:self._pci_scroll + visible]):
            if y >= max_y:
                break
            abs_idx = self._pci_scroll + idx
            is_cur  = focused and abs_idx == self._pci_cursor
            if self._pci_tree_mode:
                line = self._pci_row_line_tree(prefix, dev, pane_w)
            else:
                line = self._pci_row_line_flat(dev, pane_w)
            drv_attr = curses.color_pair(3) if not dev["driver"] else 0
            attr = curses.A_REVERSE if is_cur else drv_attr
            self._addstr(y, x_off, line[:pane_w - 1], attr)
            y += 1
        return y

    def _draw_pci_list(self, y, x_off, pane_w, height):
        """Left pane in pci_detail mode: scrollable PCI device list with cursor."""
        h = self.stdscr.getmaxyx()[0]
        rows = self._pci_active_list()
        focused = self._focus == "left"
        mode_tag = " [t:tree]" if not self._pci_tree_mode else " [t:flat]"
        hdr = (f" {'Slot/Tree':<32}  {'Class':<16}  Driver" if self._pci_tree_mode
               else f" {'Slot':<14}  {'Class':<16}  Driver")
        hdr_attr = (curses.color_pair(1) | curses.A_BOLD | curses.A_REVERSE) if focused \
                   else (curses.A_BOLD | curses.A_REVERSE)
        self._addstr(y, x_off, (hdr + mode_tag)[:pane_w - 1].ljust(pane_w - 1), hdr_attr)
        self._draw_pci_rows(rows, focused, y + 1, x_off, pane_w, height, h - 3)

    def _draw_pci_detail_pane(self, y, x_off, pane_w, height):
        """Right pane in pci_detail mode: full sysfs detail for selected device."""
        if not self._pci_cache:
            self._addstr(y, x_off, " (no PCI data)"[:pane_w - 1]); return
        slot = self._pci_selected_slot()
        if slot is None:
            return
        if slot not in self._pci_detail_cache:
            self._pci_detail_cache[slot] = _read_pci_detail(slot)
        lines = self._pci_detail_cache[slot]
        focused = self._focus == "right"
        title = f" ◀ {slot}  b/Esc:back "
        title_attr = ((curses.color_pair(1) if focused else curses.color_pair(6))
                      | curses.A_BOLD | curses.A_REVERSE)
        self._addstr(y, x_off, title[:pane_w - 1].ljust(pane_w - 1), title_attr)
        self._render_detail_lines(lines, self._detail_scroll,
                                  y + 1, x_off, pane_w, height - 1, focused)

    # ── PCI lower-panel list (normal mode) ───────────────────────────

    def _draw_pci_panel(self, y, h, w):
        """PCI device table in the lower panel, with cursor for drill-down."""
        if not self._pci_cache:
            self._addstr(y, 1, "Scanning PCI devices...", curses.A_DIM)
            return
        rows    = self._pci_active_list()
        focused = self._focus == "lower"
        mode_tag = "  [t:tree]" if not self._pci_tree_mode else "  [t:flat]"
        if self._pci_tree_mode:
            hdr = f" {'Slot/Tree':<32}  {'Class':<16}  {'Driver':<18}  Enter:detail"
        else:
            hdr = (f" {'Slot':<14}  {'Class':<16}  {'Driver':<18}"
                   f"  {'Speed':<12}  {'IOMMU':>5}  {'NUMA':>4}  Vendor:Device")
        hdr_attr = (curses.color_pair(1) | curses.A_BOLD | curses.A_REVERSE) if focused \
                   else (curses.A_BOLD | curses.A_REVERSE)
        self._addstr(y, 0, (hdr + mode_tag)[:w - 1].ljust(w - 1), hdr_attr)
        y += 1

        height = self._lower_height - 1
        end_y  = self._draw_pci_rows(rows, focused, y, 0, w, height, h - 2)

        n = len(rows)
        if focused and n > 0:
            shown_end = min(self._pci_scroll + height, n)
            self._addstr(end_y, 2,
                         f"{n} devices  ({self._pci_scroll + 1}–{shown_end} shown)"
                         f"  Enter:detail  t:toggle tree",
                         curses.color_pair(5) | curses.A_DIM)

        if focused and n > 0:
            self._addstr(y, 2,
                         f"{n} devices  ({self._pci_scroll + 1}–"
                         f"{min(self._pci_scroll + height, n)} shown)"
                         f"  Enter:drill-down",
                         curses.color_pair(5) | curses.A_DIM)

    # ── sysfs browser panes ──────────────────────────────────────────

    def _sysfs_cd(self, path):
        """Change to a sysfs directory and reset cursor/content."""
        self._sysfs_path    = path
        self._sysfs_entries = _parse_sysfs_dir(path)
        self._sysfs_cursor  = 0
        self._sysfs_scroll  = 0
        self._sysfs_content_scroll = 0
        self._sysfs_load_content()

    def _sysfs_load_content(self):
        """Load right-pane content for the currently highlighted entry."""
        entries = self._sysfs_entries
        if not entries:
            self._sysfs_content = []
            return
        idx = max(0, min(len(entries) - 1, self._sysfs_cursor))
        entry = entries[idx]
        kind  = entry["kind"]
        full  = os.path.join(self._sysfs_path, entry["name"])

        if kind == "error":
            self._sysfs_content = [entry["name"]]
        elif kind == "dir":
            try:
                sub = sorted(os.listdir(full))
                self._sysfs_content = (
                    [f"directory — {len(sub)} entries", ""]
                    + [(_sysfs_entry_label({"name": n, "kind":
                        "dir" if os.path.isdir(os.path.join(full, n)) else
                        ("link" if os.path.islink(os.path.join(full, n)) else "file"),
                        "target": (os.readlink(os.path.join(full, n))
                                   if os.path.islink(os.path.join(full, n)) else "")}))
                       for n in sub[:120]]
                )
            except OSError as e:
                self._sysfs_content = [f"({e})"]
        elif kind == "link":
            target = entry["target"]
            resolved = os.path.join(self._sysfs_path, target)
            self._sysfs_content = [f"-> {target}", ""]
            if os.path.isfile(resolved):
                self._sysfs_content += _read_sysfs_file(resolved)
            elif os.path.isdir(resolved):
                try:
                    sub = sorted(os.listdir(resolved))
                    self._sysfs_content += [f"(directory — {len(sub)} entries)"]
                except OSError:
                    pass
        else:  # file
            self._sysfs_content = _read_sysfs_file(full)

    def _draw_sysfs_list(self, y, x_off, pane_w, height):
        """Left pane: current directory listing with cursor."""
        h = self.stdscr.getmaxyx()[0]
        focused = self._focus == "left"
        # Header: show current path (truncated from left if too long)
        path_disp = self._sysfs_path
        if len(path_disp) > pane_w - 4:
            path_disp = "..." + path_disp[-(pane_w - 7):]
        hdr = f" {path_disp}"
        hdr_attr = (curses.color_pair(1) | curses.A_BOLD | curses.A_REVERSE) if focused \
                   else (curses.A_BOLD | curses.A_REVERSE)
        self._addstr(y, x_off, hdr[:pane_w - 1].ljust(pane_w - 1), hdr_attr)
        y += 1

        entries = self._sysfs_entries
        n = len(entries)
        visible = height - 1
        self._sysfs_cursor = max(0, min(n - 1, self._sysfs_cursor)) if n else 0
        if self._sysfs_cursor < self._sysfs_scroll:
            self._sysfs_scroll = self._sysfs_cursor
        if self._sysfs_cursor >= self._sysfs_scroll + visible:
            self._sysfs_scroll = self._sysfs_cursor - visible + 1

        for idx, entry in enumerate(entries[self._sysfs_scroll:self._sysfs_scroll + visible]):
            if y >= h - 3:
                break
            abs_idx = self._sysfs_scroll + idx
            is_cur  = focused and abs_idx == self._sysfs_cursor
            label   = _sysfs_entry_label(entry)
            kind    = entry["kind"]
            if kind == "dir":
                attr = curses.color_pair(1) | curses.A_BOLD
            elif kind == "link":
                attr = curses.color_pair(6)
            elif kind == "error":
                attr = curses.color_pair(4)
            else:
                attr = 0
            if is_cur:
                attr = attr | curses.A_REVERSE
            self._addstr(y, x_off, f" {label}"[:pane_w - 1], attr)
            y += 1

    def _draw_sysfs_content_pane(self, y, x_off, pane_w, height):
        """Right pane: file contents or directory preview."""
        focused = self._focus == "right"
        entries = self._sysfs_entries
        title = " (empty)"
        if entries:
            idx   = max(0, min(len(entries) - 1, self._sysfs_cursor))
            entry = entries[idx]
            title = f" {_sysfs_entry_label(entry)}"
        title_attr = ((curses.color_pair(1) if focused else curses.color_pair(6))
                      | curses.A_BOLD | curses.A_REVERSE)
        self._addstr(y, x_off, title[:pane_w - 1].ljust(pane_w - 1), title_attr)
        self._render_detail_lines(
            self._sysfs_content, self._sysfs_content_scroll,
            y + 1, x_off, pane_w, height - 1, focused)
        # Wire detail_scroll to sysfs_content_scroll when focused
        if focused:
            self._sysfs_content_scroll = self._detail_scroll

    # ── sysfs lower-panel preset list ───────────────────────────────

    def _draw_sysfs_panel(self, y, h, w):
        """Lower panel: preset entry points with cursor."""
        focused = self._focus == "lower"
        hdr = f" sysfs browser — select a starting path (Enter to open, or resume: {self._sysfs_path})"
        hdr_attr = (curses.color_pair(1) | curses.A_BOLD | curses.A_REVERSE) if focused \
                   else (curses.A_BOLD | curses.A_REVERSE)
        self._addstr(y, 0, hdr[:w - 1].ljust(w - 1), hdr_attr)
        y += 1

        n = len(_SYSFS_PRESETS)
        self._sysfs_preset_cursor = max(0, min(n - 1, self._sysfs_preset_cursor))

        for i, (path, desc) in enumerate(_SYSFS_PRESETS):
            if y >= h - 2:
                break
            is_cur = focused and i == self._sysfs_preset_cursor
            attr   = curses.A_REVERSE if is_cur else 0
            line   = f" {path:<24}  {desc}"
            self._addstr(y, 0, line[:w - 1], attr)
            y += 1

        if focused:
            self._addstr(y, 2, "Enter:open  r:resume last path",
                         curses.color_pair(5) | curses.A_DIM)

    def _do_scroll(self, delta):
        """Route scroll/cursor movement based on current mode and focus."""
        f, m = self._focus, self._mode
        n_procs = len(self._sorted_procs())
        n_mods  = max(0, len(self._mod_cache) - 1)

        n_pci = max(0, len(self._pci_active_list()) - 1)

        if f == "lower":
            if self.lower_panel == "pci":
                self._pci_cursor = max(0, min(n_pci, self._pci_cursor + delta))
            elif self.lower_panel == "sysfs":
                n_pre = max(0, len(_SYSFS_PRESETS) - 1)
                self._sysfs_preset_cursor = max(0, min(n_pre, self._sysfs_preset_cursor + delta))
            else:
                p = self.lower_panel
                self._lower_scroll[p] = max(0, self._lower_scroll.get(p, 0) + delta)
        elif f == "left":
            if m == "mod_detail":
                self._detail_scroll = max(0, self._detail_scroll + delta)
            elif m == "pci_detail":
                self._pci_cursor = max(0, min(n_pci, self._pci_cursor + delta))
            elif m == "sysfs_view":
                n_ent = max(0, len(self._sysfs_entries) - 1)
                self._sysfs_cursor = max(0, min(n_ent, self._sysfs_cursor + delta))
                self._sysfs_load_content()
                self._detail_scroll = 0
                self._sysfs_content_scroll = 0
            else:
                # Move proc cursor (normal or proc_detail)
                self._proc_cursor = max(0, min(n_procs - 1, self._proc_cursor + delta))
                procs = self._sorted_procs()
                if procs:
                    self._pinned_pid = procs[self._proc_cursor]["pid"]
        elif f == "right":
            if m in ("proc_detail", "pci_detail"):
                self._detail_scroll = max(0, self._detail_scroll + delta)
            elif m == "sysfs_view":
                self._detail_scroll = max(0, self._detail_scroll + delta)
                self._sysfs_content_scroll = self._detail_scroll
            else:
                # Move mod cursor (normal or mod_detail)
                self._mod_cursor = max(0, min(n_mods, self._mod_cursor + delta))
        self._render()

    def _draw_panel_tabs(self, y, w):
        tabs = ""
        for p in LOWER_PANELS:
            label = LOWER_LABELS[p]
            tabs += f" [{label}] " if p == self.lower_panel else f"  {label}  "
        focused = self._focus == "lower"
        line = "─" + tabs + "─" * max(0, w - len(tabs) - 2)
        attr = (curses.color_pair(1) | curses.A_BOLD) if focused else curses.A_DIM
        self._addstr(y, 0, line[:w - 1], attr)
        if focused:
            self._addstr(y, w - 14, " ↑↓ scrolling ", curses.color_pair(1))

    # ── Lower panel content ─────────────────────────────────────────

    def _draw_lower(self, y, w, height):
        h = self.stdscr.getmaxyx()[0]
        panel = self.lower_panel
        scroll = self._lower_scroll.get(panel, 0)

        def scrolled(rows):
            """Apply scroll offset and clamp, return (visible_rows, clamped_offset)."""
            max_off = max(0, len(rows) - (height - 1))
            off = min(scroll, max_off)
            self._lower_scroll[panel] = off
            return rows[off:off + height - 1], off, len(rows)

        if panel == "dmesg":
            visible, off, total = scrolled(self._dmesg_lines)
            for line in visible:
                if y >= h - 2:
                    break
                ll = line.lower()
                if any(x in ll for x in ("error", "err]", "fail", "oops", "panic", "bug:")):
                    attr = curses.color_pair(4)
                elif "warn" in ll:
                    attr = curses.color_pair(3)
                else:
                    attr = curses.color_pair(5) | curses.A_DIM
                self._addstr(y, 1, line[:w - 2], attr)
                y += 1

        elif panel == "io":
            disk = self.data.get("disk", {})
            if not disk:
                self._addstr(y, 1, "No disk activity detected"); return
            hdr = f" {'Device':<14}  {'Read/s':>10}  {'Write/s':>10}"
            self._addstr(y, 0, hdr[:w - 1], curses.A_BOLD); y += 1
            rows = sorted(disk.items())
            visible, _, _ = scrolled(rows)
            for dev, (r, wr) in visible:
                if y >= h - 2:
                    break
                line = f" {dev:<14}  {_fmt(r):>10}/s  {_fmt(wr):>10}/s"
                self._addstr(y, 0, line[:w - 1],
                             self._cpu_attr(min(100, (r + wr) / (100 * 1024 * 1024) * 100)))
                y += 1

        elif panel == "net":
            net = self.data.get("net", {})
            if not net:
                self._addstr(y, 1, "No network interfaces detected"); return
            hdr = f" {'Interface':<16}  {'RX/s':>12}  {'TX/s':>12}"
            self._addstr(y, 0, hdr[:w - 1], curses.A_BOLD); y += 1
            rows = sorted(net.items())
            visible, _, _ = scrolled(rows)
            for iface, (rx, tx) in visible:
                if y >= h - 2:
                    break
                self._addstr(y, 0,
                             f" {iface:<16}  {_fmt(rx):>12}/s  {_fmt(tx):>12}/s"[:w - 1])
                y += 1

        elif panel == "irq":
            if not self._irq_cache:
                self._addstr(y, 1, "No IRQ data"); return
            hdr = f" {'IRQ':<8}  {'Total':>14}  Name"
            self._addstr(y, 0, hdr[:w - 1], curses.A_BOLD); y += 1
            visible, _, _ = scrolled(self._irq_cache)
            for irq_id, total, name in visible:
                if y >= h - 2:
                    break
                self._addstr(y, 0,
                             f" {irq_id:<8}  {total:>14,}  {name}"[:w - 1])
                y += 1

        elif panel == "mods":
            mods = self._mod_cache
            if not mods:
                self._addstr(y, 1, "No module data"); return
            hdr = f" {'Module':<24}  {'Size':>10}  {'Used':>4}  {'State':<10}  Depends"
            self._addstr(y, 0, hdr[:w - 1], curses.A_BOLD); y += 1
            self._mod_cursor = max(0, min(len(mods) - 1, self._mod_cursor)) if mods else 0
            # Keep mod scroll in sync with cursor when lower is focused
            if self._focus == "lower" and panel == "mods":
                cur = self._mod_cursor
                if cur < self._lower_scroll.get("mods", 0):
                    self._lower_scroll["mods"] = cur
                if cur >= self._lower_scroll.get("mods", 0) + height - 1:
                    self._lower_scroll["mods"] = cur - height + 2
            visible, off, total = scrolled(mods)
            for idx, mod in enumerate(visible):
                if y >= h - 2:
                    break
                abs_idx = off + idx
                is_cursor = (self._focus == "lower" and panel == "mods"
                             and abs_idx == self._mod_cursor)
                state_attr = (curses.color_pair(3) if mod["state"] != "Live"
                              else curses.color_pair(5))
                if is_cursor:
                    state_attr = state_attr | curses.A_REVERSE
                line = (f" {mod['name']:<24}  {_fmt(mod['size']):>10}  "
                        f"{mod['use_count']:>4}  {mod['state']:<10}  {mod['depends']}")
                self._addstr(y, 0, line[:w - 1], state_attr)
                y += 1
            if y < h - 2:
                self._addstr(y, 2,
                             f"{total} modules loaded  ({off + 1}-{min(off + height - 1, total)} shown)",
                             curses.color_pair(5) | curses.A_DIM)

        elif panel == "dkms":
            lines = self._dkms_cache
            if not lines:
                self._addstr(y, 1, "No DKMS data (run: sudo dkms status)"); return
            hdr = " DKMS module status"
            self._addstr(y, 0, hdr[:w - 1], curses.A_BOLD); y += 1
            visible, _, _ = scrolled(lines)
            for line in visible:
                if y >= h - 2:
                    break
                ll = line.lower()
                if "installed" in ll:
                    attr = curses.color_pair(2)
                elif any(x in ll for x in ("error", "broken", "bad")):
                    attr = curses.color_pair(4)
                elif "built" in ll:
                    attr = curses.color_pair(3)
                else:
                    attr = curses.color_pair(5)
                self._addstr(y, 1, line[:w - 2], attr)
                y += 1

        elif panel == "pci":
            self._draw_pci_panel(y, h, w)

        elif panel == "sysfs":
            self._draw_sysfs_panel(y, h, w)

    # ── Footer ──────────────────────────────────────────────────────

    def _draw_footer(self, h, w):
        next_focus = {"left": "right", "right": "lower", "lower": "left"}
        if self._mode != "normal":
            mode_hint = f"  [b/Esc] back"
        else:
            mode_hint = f"  [Enter] drill-down"
        footer = (f" [Tab] focus:{self._focus}→{next_focus[self._focus]}"
                  f"{mode_hint}"
                  f"   sort:[c]pu [m]em [p]id [n]ame"
                  f"   [d]mesg [i]o n[e]t [r]rq d[x]ms [w]pci [t]ree [s]ysfs   [h]elp [q]uit ")
        self._addstr(h - 1, 0, footer[:w - 1].ljust(w - 1),
                     curses.A_REVERSE)


# ── Entry Point ──────────────────────────────────────────────────────

def cmd_top(args):
    require_root()
    interval = getattr(args, "interval", 5)
    curses.wrapper(lambda stdscr: TopUI(stdscr, interval).run())
