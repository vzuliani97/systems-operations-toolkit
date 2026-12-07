"""Host health from /proc and statvfs: memory, load, disk usage and the largest processes.

Everything is read from files, so tests point `proc` at a fixture directory instead of the real host.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from .model import FAIL, OK, UNKNOWN, WARN, Finding

REAL_FS = {"ext4", "xfs", "btrfs", "vfat", "zfs", "overlay", "ext3", "f2fs"}


def memory(proc: Path) -> Finding:
    try:
        info = {}
        for line in (proc / "meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            info[key] = int(rest.split()[0])
        total, avail = info["MemTotal"], info["MemAvailable"]
    except (OSError, KeyError, ValueError, IndexError) as exc:
        return Finding("MEMORY", "host", UNKNOWN, f"cannot read meminfo: {exc}")
    pct = round(100 * avail / total, 1)
    status = FAIL if pct < 10 else WARN if pct < 20 else OK
    return Finding("MEMORY", "host", status, f"{pct}% available", {"total_kib": total, "available_kib": avail})


def load(proc: Path, cpus: int | None = None) -> Finding:
    try:
        one, five, fifteen = (float(x) for x in (proc / "loadavg").read_text().split()[:3])
    except (OSError, ValueError) as exc:
        return Finding("LOAD", "host", UNKNOWN, f"cannot read loadavg: {exc}")
    cpus = cpus or os.cpu_count() or 1
    per_cpu = round(five / cpus, 2)
    status = FAIL if per_cpu > 4 else WARN if per_cpu > 2 else OK
    return Finding("LOAD", "host", status, f"5-min load {five} on {cpus} CPU(s)", {"load": [one, five, fifteen]})


def disks(proc: Path, usage=shutil.disk_usage) -> list[Finding]:
    out = []
    try:
        mounts = (proc / "mounts").read_text().splitlines()
    except OSError as exc:
        return [Finding("DISK", "host", UNKNOWN, f"cannot read mounts: {exc}")]
    seen: set[str] = set()
    for line in mounts:
        parts = line.split()
        if len(parts) < 3 or parts[2] not in REAL_FS or parts[1] in seen:
            continue
        seen.add(parts[1])
        try:
            u = usage(parts[1])
        except OSError as exc:
            out.append(Finding("DISK", parts[1], UNKNOWN, f"statvfs failed: {exc.strerror}"))
            continue
        pct = round(100 * u.used / u.total, 1) if u.total else 0.0
        status = FAIL if pct >= 90 else WARN if pct >= 80 else OK
        out.append(Finding("DISK", parts[1], status, f"{pct}% used", {"free_gib": round(u.free / 2**30, 2)}))
    return out or [Finding("DISK", "host", UNKNOWN, "no real filesystems found")]


def top_processes(proc: Path, n: int = 5) -> Finding:
    """Largest resident processes by name only: command lines can hold secrets, so they are not read."""
    rows = []
    for d in proc.iterdir() if proc.is_dir() else []:
        if not d.name.isdigit():
            continue
        try:
            fields = dict(line.split(":", 1) for line in (d / "status").read_text().splitlines() if ":" in line)
            rss = int(fields.get("VmRSS", "0 kB").split()[0])
            rows.append({"pid": int(d.name), "name": fields["Name"].strip(), "rss_kib": rss})
        except (OSError, KeyError, ValueError):
            continue  # processes come and go while we read
    rows.sort(key=lambda r: r["rss_kib"], reverse=True)
    return Finding("PROCESSES", "host", OK, f"{len(rows)} processes", {"largest": rows[:n]})


def run(proc: Path = Path("/proc")) -> list[Finding]:
    return [memory(proc), load(proc), *disks(proc), top_processes(proc)]
