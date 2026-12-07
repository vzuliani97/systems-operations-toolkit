# Systems Operations Toolkit

[![ci](https://github.com/vzuliani97/systems-operations-toolkit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vzuliani97/systems-operations-toolkit/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/vzuliani97/systems-operations-toolkit/badge)](https://scorecard.dev/viewer/?uri=github.com/vzuliani97/systems-operations-toolkit)

Three diagnostics I reach for when a Linux service misbehaves, as one dependency-free Python CLI with JSON
output, plus an Ansible baseline that converges a fresh VM and proves it is idempotent. Personal portfolio
project.

| Command | Answers | Safety |
|---|---|---|
| `ops health` | Memory, load, disk usage, largest processes | Reads `/proc` and `statvfs`; process names only, never command lines |
| `ops network host:port` | Does it resolve, accept TCP, complete TLS, answer HTTP? | Allowlisted hosts only (`opskit-allowlist.txt` + loopback); hard timeouts |
| `ops docker NAME` | Why did this container stop? | Fixed `docker inspect`/`docker logs` arguments, validated name, secrets masked in logs |

Each finding is `OK`, `WARN`, `FAIL` or `UNKNOWN` with a reason; the exit code is 1 if anything failed.

```console
$ ops network 127.0.0.1:8089
{ ... "status": "FAIL", "check": "TCP", "detail": "connection refused: nothing listens on this port" ... }
$ ops docker oom
{ ... "detail": "exited, exit 137: killed by the kernel OOM killer: the memory limit is too low or the process leaks" ... }
```

## What CI proves on every push

The `drills` job treats the GitHub runner as a disposable VM:

1. **Ansible baseline** (`ansible/`): a system user without a shell or password, a templated config, and a
   loopback-only HTTP agent under a hardened systemd unit. The second run and a `--check` run must report
   `changed=0`; a hand edit to the config must show up as `changed` in `--check` and be repaired by the next run.
2. **Network**: agent up → OK; agent stopped → FAIL (refused); restarted → OK; wrong port → FAIL; a name that
   cannot resolve → FAIL at DNS; TLS and HTTP of my own site, recorded but not gated.
3. **Containers**: a crash with exit 3 (and a password in its log, which must not appear in the report), an
   OOM kill under a 32 MiB limit, and a command-not-found (127). Each must be named correctly.

The job summary lists every finding ([example run](https://github.com/vzuliani97/systems-operations-toolkit/actions/runs/47840383713); evidence in `evidence/index.json`). Unit tests use fixture `/proc` trees, local sockets and a fake docker runner.

## Limits

- One host at a time; no fleet inventory and no remediation. It reports, a person decides.
- The runner is a stand-in for a VM; semantics are the same for systemd, cgroups and Docker on Ubuntu.
- `ops health` thresholds are fixed (disk 80/90 %, memory 20/10 % available, load 2/4 per CPU).

## Run it

```bash
pip install -e .            # or: PYTHONPATH=src python -m opskit.cli ...
ops health
ops network valterzuliani.com:443
ops docker my-container --tail 50
ansible-playbook -i ansible/inventory.ini ansible/site.yml --check --diff
```

AI-assisted implementation (Claude); reviewed and run by the author. MIT licensed; no third-party code copied.
