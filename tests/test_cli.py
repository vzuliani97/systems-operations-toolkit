import json
from pathlib import Path

from opskit import cli


def test_health_cli_exit_code_follows_failures(capsys):
    fix = Path(__file__).parent.parent / "fixtures"
    assert cli.main(["health", "--proc", str(fix / "proc-full")]) == 1
    out = json.loads(capsys.readouterr().out)
    memory = next(f for f in out["findings"] if f["check"] == "MEMORY")
    assert memory["status"] == "FAIL"  # load and disk depend on the machine running the test


def test_network_outside_allowlist_is_a_usage_error(capsys):
    assert cli.main(["network", "example.com:443", "--allowlist", "/nonexistent"]) == 2
    assert "allowlist" in capsys.readouterr().err
