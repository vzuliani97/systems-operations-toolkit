from collections import namedtuple
from pathlib import Path

from opskit import health
from opskit.model import FAIL, OK, WARN

FIX = Path(__file__).parent.parent / "fixtures"
Usage = namedtuple("Usage", "total used free")


def test_pressure_fixture_reports_memory_load_and_disk():
    proc = FIX / "proc-full"
    assert health.memory(proc).status == FAIL  # 5% available
    assert health.load(proc, cpus=2).status == FAIL  # 8.2 / 2 CPUs
    [disk] = health.disks(proc, usage=lambda _: Usage(100, 93, 7))
    assert (disk.target, disk.status) == ("/", FAIL)
    top = health.top_processes(proc)
    assert top.data["largest"][0] == {"pid": 1234, "name": "java", "rss_kib": 900000}


def test_healthy_fixture_and_thresholds():
    proc = FIX / "proc-ok"
    assert health.memory(proc).status == OK
    assert health.load(proc, cpus=4).status == OK
    assert health.disks(proc, usage=lambda _: Usage(100, 85, 15))[0].status == WARN


def test_unreadable_proc_is_unknown_not_ok(tmp_path):
    assert health.memory(tmp_path).status == "UNKNOWN"
    assert health.disks(tmp_path)[0].status == "UNKNOWN"


def test_command_lines_are_never_read():
    assert "cmdline" not in Path(health.__file__).read_text().replace("Command lines", "")
