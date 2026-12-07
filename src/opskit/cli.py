"""ops: health, network and container diagnostics. JSON on stdout; exit 1 when anything is FAIL."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import container, health, network
from .model import FAIL, Report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ops", description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    h = sub.add_parser("health", help="memory, load, disks and largest processes")
    h.add_argument("--proc", type=Path, default=Path("/proc"), help=argparse.SUPPRESS)
    n = sub.add_parser("network", help="DNS, TCP, TLS and HTTP for one allowlisted host:port")
    n.add_argument("target", help="host:port")
    n.add_argument("--path", default="/")
    n.add_argument("--tls", action=argparse.BooleanOptionalAction, default=None, help="default: on for port 443")
    n.add_argument("--timeout", type=float, default=3.0)
    n.add_argument("--allowlist", type=Path, default=Path("opskit-allowlist.txt"))
    d = sub.add_parser("docker", help="why a container stopped, with secrets masked in its logs")
    d.add_argument("name")
    d.add_argument("--tail", type=int, default=20)
    args = ap.parse_args(argv)

    report = Report(f"ops {args.command}")
    try:
        if args.command == "health":
            report.add(*health.run(args.proc))
        elif args.command == "network":
            allowed = network.load_allowlist(args.allowlist)
            report.add(*network.run(args.target, allowed, min(args.timeout, 30.0), args.path, args.tls))
        else:
            report.add(*container.run(args.name, max(1, min(args.tail, 500))))
    except (ValueError, PermissionError) as exc:
        print(f"ops: {exc}", file=sys.stderr)
        return 2
    print(report.to_json())
    return 1 if report.summary()[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())
