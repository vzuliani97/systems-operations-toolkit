"""DNS, TCP, TLS and HTTP checks against an allowlist of your own endpoints, each with a hard timeout.

The allowlist keeps this a diagnostics tool rather than a scanner: a target that is not listed is
refused before any packet is sent.
"""

from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import http.client
import socket
import ssl
import time
from pathlib import Path

from .model import FAIL, OK, WARN, Finding

LOCAL = {"localhost", "127.0.0.1", "::1"}


def load_allowlist(path: Path | None) -> set[str]:
    allowed = set(LOCAL)
    if path and path.exists():
        for line in path.read_text().splitlines():
            line = line.split("#", 1)[0].strip().lower()
            if line:
                allowed.add(line)
    return allowed


def parse_target(target: str) -> tuple[str, int]:
    host, sep, port = target.rpartition(":")
    if not sep or not port.isdigit() or not 0 < int(port) < 65536 or not host:
        raise ValueError(f"target must be host:port, got {target!r}")
    return host.strip("[]").lower(), int(port)


def dns(host: str, timeout: float) -> tuple[Finding, list[str]]:
    # getaddrinfo has no timeout of its own, so it runs in a worker we stop waiting for.
    pool = cf.ThreadPoolExecutor(max_workers=1)
    fut = pool.submit(socket.getaddrinfo, host, None, proto=socket.IPPROTO_TCP)
    try:
        addrs = sorted({ai[4][0] for ai in fut.result(timeout=timeout)})
    except cf.TimeoutError:
        return Finding("DNS", host, FAIL, f"no answer within {timeout}s"), []
    except socket.gaierror as exc:
        return Finding("DNS", host, FAIL, f"resolution failed: {exc.strerror}"), []
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return Finding("DNS", host, OK, f"{len(addrs)} address(es)", {"addresses": addrs}), addrs


def tcp(host: str, port: int, timeout: float) -> Finding:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return Finding("TCP", f"{host}:{port}", OK, f"connected in {ms} ms", {"connect_ms": ms})
    except ConnectionRefusedError:
        return Finding("TCP", f"{host}:{port}", FAIL, "connection refused: nothing listens on this port")
    except TimeoutError:
        return Finding("TCP", f"{host}:{port}", FAIL, f"no answer within {timeout}s (filtered or down)")
    except OSError as exc:
        return Finding("TCP", f"{host}:{port}", FAIL, f"connect failed: {exc.strerror or exc}")


def tls(host: str, port: int, timeout: float, now: dt.datetime | None = None) -> Finding:
    ctx = ssl.create_default_context()
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as raw,
            ctx.wrap_socket(raw, server_hostname=host) as s,
        ):
            cert = s.getpeercert()
            version = s.version()
    except ssl.SSLCertVerificationError as exc:
        return Finding("TLS", f"{host}:{port}", FAIL, f"certificate not trusted: {exc.verify_message}")
    except (ssl.SSLError, OSError) as exc:
        return Finding("TLS", f"{host}:{port}", FAIL, f"handshake failed: {exc}")
    expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.UTC)
    days = (expires - (now or dt.datetime.now(dt.UTC))).days
    status = FAIL if days < 0 else WARN if days < 14 else OK
    return Finding(
        "TLS", f"{host}:{port}", status, f"{version}, certificate expires in {days} days", {"days_left": days}
    )


def http_get(host: str, port: int, path: str, use_tls: bool, timeout: float) -> Finding:
    conn_cls = http.client.HTTPSConnection if use_tls else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout)
    t0 = time.perf_counter()
    try:
        conn.request("GET", path, headers={"User-Agent": "opskit/0.1"})
        resp = conn.getresponse()
        resp.read(65536)
    except (OSError, http.client.HTTPException) as exc:
        return Finding("HTTP", f"{host}:{port}{path}", FAIL, f"request failed: {exc}")
    finally:
        conn.close()
    ms = round((time.perf_counter() - t0) * 1000, 1)
    status = OK if resp.status < 400 else WARN if resp.status < 500 else FAIL
    return Finding("HTTP", f"{host}:{port}{path}", status, f"HTTP {resp.status} in {ms} ms", {"status": resp.status})


def run(
    target: str, allowlist: set[str], timeout: float = 3.0, path: str = "/", use_tls: bool | None = None
) -> list[Finding]:
    host, port = parse_target(target)
    if host not in allowlist:
        raise PermissionError(f"{host} is not in the allowlist; add your own endpoint there first")
    use_tls = port == 443 if use_tls is None else use_tls
    found, addrs = dns(host, timeout)
    out = [found]
    if not addrs:
        return out
    out.append(tcp(host, port, timeout))
    if out[-1].status != OK:
        return out
    if use_tls:
        out.append(tls(host, port, timeout))
    out.append(http_get(host, port, path, use_tls, timeout))
    return out
