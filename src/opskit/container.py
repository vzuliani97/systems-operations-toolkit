"""Explain why a container stopped: exit code, OOM kill, signal, and the last log lines with secrets masked.

Only `docker inspect` and `docker logs` run, with fixed arguments and a validated name: nothing from the
container's output is ever executed or passed to a shell.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable

from .model import FAIL, OK, UNKNOWN, WARN, Finding

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SECRETS = [
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[=:]\s*\S+"), r"\1=<redacted>"),
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), "<aws-access-key>"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*"), "Bearer <redacted>"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "<private-key>"),
    (
        re.compile(r"(?i)\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s]+@"),
        r"\1://<user>:<redacted>@",
    ),
]

HINTS = {
    0: "exited normally",
    1: "application error: read the last log lines",
    2: "misuse of a shell builtin or bad arguments",
    125: "docker could not start the container (bad run options)",
    126: "command found but not executable (permissions or wrong file)",
    127: "command not found in the image (typo, missing package or PATH)",
    137: "killed with SIGKILL (out of memory if OOMKilled, otherwise docker kill or a stop timeout)",
    139: "segmentation fault (SIGSEGV)",
    143: "stopped with SIGTERM (docker stop or the orchestrator)",
}

Runner = Callable[[list[str]], subprocess.CompletedProcess]


def _docker(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=20, check=False)  # noqa: S603, S607


def redact(text: str) -> str:
    for pattern, repl in SECRETS:
        text = pattern.sub(repl, text)
    return text


def run(name: str, tail: int = 20, docker: Runner = _docker) -> list[Finding]:
    if not NAME.match(name):
        raise ValueError(f"invalid container name {name!r}")
    insp = docker(["inspect", "--type", "container", name])
    if insp.returncode != 0:
        return [Finding("CONTAINER", name, UNKNOWN, redact(insp.stderr.strip()) or "docker inspect failed")]
    info = json.loads(insp.stdout)[0]
    state = info["State"]
    mem_limit = (info.get("HostConfig") or {}).get("Memory") or 0
    code, oom, status = state.get("ExitCode", 0), state.get("OOMKilled", False), state.get("Status", "?")
    hint = HINTS.get(code, "exit code set by the application" if code < 128 else f"killed by signal {code - 128}")
    if code == 137 and oom:
        hint = "killed by the kernel OOM killer: the memory limit is too low or the process leaks"
    elif code == 137 and mem_limit:
        # Docker does not always set OOMKilled on cgroup v2 hosts, so a SIGKILL under a limit is reported as likely OOM.
        hint = (
            f"SIGKILL under a {mem_limit // 2**20} MiB memory limit: most likely the OOM killer "
            "(Docker did not flag it; check the host's memory events)"
        )
    if status == "running":
        verdict, detail = OK, "running"
    elif status == "restarting" or state.get("Restarting"):
        verdict, detail = WARN, f"restart loop, last exit {code}: {hint}"
    else:
        verdict = OK if code == 0 else FAIL
        detail = f"{status}, exit {code}: {hint}"
    logs = docker(["logs", "--tail", str(int(tail)), name])
    lines = redact((logs.stdout + logs.stderr).strip()).splitlines()[-tail:]
    return [
        Finding(
            "CONTAINER",
            name,
            verdict,
            detail,
            {
                "exit_code": code,
                "oom_killed": oom,
                "memory_limit_mib": mem_limit // 2**20 if mem_limit else None,
                "error": redact(state.get("Error", "")),
                "finished_at": state.get("FinishedAt"),
                "restart_count": state.get("RestartCount"),
                "last_logs": lines,
            },
        )
    ]
