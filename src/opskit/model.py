"""Findings: OK, WARN, FAIL or UNKNOWN, always with a reason, collected into one JSON report."""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from typing import Any

OK, WARN, FAIL, UNKNOWN = "OK", "WARN", "FAIL", "UNKNOWN"


@dataclass
class Finding:
    check: str
    target: str
    status: str
    detail: str
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class Report:
    command: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, *items: Finding) -> None:
        self.findings.extend(items)

    def summary(self) -> dict[str, int]:
        out = {OK: 0, WARN: 0, FAIL: 0, UNKNOWN: 0}
        for f in self.findings:
            out[f.status] += 1
        return out

    def to_json(self) -> str:
        return json.dumps(
            {
                "command": self.command,
                "generated_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": self.summary(),
                "findings": [asdict(f) for f in self.findings],
            },
            indent=2,
            ensure_ascii=False,
        )
