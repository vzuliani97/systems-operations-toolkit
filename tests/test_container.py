import json
import subprocess

import pytest

from opskit import container
from opskit.model import FAIL, OK, UNKNOWN, WARN


def fake(state, logs="", inspect_rc=0):
    calls = []

    def run(args):
        calls.append(args)
        if args[0] == "inspect":
            return subprocess.CompletedProcess(args, inspect_rc, json.dumps([{"State": state}]), "no such container")
        return subprocess.CompletedProcess(args, 0, logs, "")

    return run, calls


def test_oom_kill_is_named():
    run, _ = fake({"Status": "exited", "ExitCode": 137, "OOMKilled": True})
    [f] = container.run("api", docker=run)
    assert f.status == FAIL and "OOM killer" in f.detail


def test_command_not_found_and_restart_loop():
    run, _ = fake({"Status": "exited", "ExitCode": 127})
    assert "not found" in container.run("web", docker=run)[0].detail
    run, _ = fake({"Status": "restarting", "ExitCode": 1, "Restarting": True})
    assert container.run("web", docker=run)[0].status == WARN


FAKE_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"  # fake, split so secret scanners do not flag the test itself


def test_logs_are_redacted():
    logs = (
        "connecting postgresql://app:s3cr3t@db:5432/x\npassword=hunter2\n"
        f"key {FAKE_KEY}\nAuthorization: Bearer eyJhbGciOi.payload.sig\n"
    )
    run, _ = fake({"Status": "exited", "ExitCode": 1}, logs)
    text = "\n".join(container.run("api", docker=run)[0].data["last_logs"])
    for secret in ("s3cr3t", "hunter2", FAKE_KEY, "eyJhbGciOi"):
        assert secret not in text


def test_running_ok_missing_unknown_and_bad_name():
    run, calls = fake({"Status": "running", "ExitCode": 0})
    assert container.run("ok-1", docker=run)[0].status == OK
    assert calls[0] == ["inspect", "--type", "container", "ok-1"]
    run, _ = fake({}, inspect_rc=1)
    assert container.run("gone", docker=run)[0].status == UNKNOWN
    with pytest.raises(ValueError):
        container.run("x; rm -rf /", docker=run)
