# SPDX-License-Identifier: Apache-2.0
"""The only network code in pqdocket: small HTTPS requests for time stamps, used only when asked
(--stamp, pqdocket stamp, verify --online). Only hashes and block heights are sent. No redirects,
20-second timeout, capped answers."""
from __future__ import annotations

import socket
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from http.client import HTTPResponse, HTTPSConnection
from typing import Any

USER_AGENT = "pqdocket (+https://github.com/altrudev/PostQuantum)"


class NetError(OSError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _connect(address: tuple[str, int], timeout: float = 20.0, source_address: object = None,
             *args: object) -> socket.socket:
    """Try IPv4 and IPv6 addresses in turn with a short wait each, so a host whose IPv6 is
    unreachable (common on servers) costs seconds, not minutes."""
    host, port = address
    infos = _resolve(host, port, 10.0)
    v4 = [i for i in infos if i[0] == socket.AF_INET]
    v6 = [i for i in infos if i[0] != socket.AF_INET]
    ordered = [x for pair in zip(v4, v6, strict=False) for x in pair] + v4[len(v6):] + v6[len(v4):]
    deadline = time.monotonic() + (timeout if isinstance(timeout, (int, float)) else 20.0)
    last: OSError = OSError(f"no address for {host}")
    for family, kind, proto, _, addr in ordered[:8]:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        sock = socket.socket(family, kind, proto)
        sock.settimeout(min(3.0, left))
        try:
            sock.connect(addr)
            sock.settimeout(timeout if isinstance(timeout, (int, float)) else 20.0)
            return sock
        except OSError as exc:
            last = exc
            sock.close()
    raise last


_DNS = ThreadPoolExecutor(max_workers=2, thread_name_prefix="pqdocket-dns")


def _resolve(host: str, port: int, limit: float) -> list[Any]:
    """getaddrinfo has no timeout of its own: give it one."""
    future = _DNS.submit(socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM)
    try:
        return future.result(timeout=limit)
    except FutureTimeout as exc:
        raise OSError(f"looking up {host} took too long") from exc


class _Conn(HTTPSConnection):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = _connect


class _Https(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> HTTPResponse:
        return self.do_open(_Conn, req)


_OPENER = urllib.request.build_opener(_NoRedirect(), _Https())


def http(method: str, url: str, data: bytes | None = None, headers: dict[str, str] | None = None,
         cap: int = 64 * 1024, timeout: float = 20.0, retry_429: bool = False) -> tuple[int, bytes]:
    """(status, body). Each attempt has one overall deadline (`timeout` seconds), not just a per-read
    timeout, so a server sending a byte at a time can't hold pqdocket for long.
    Raises NetError when the host can't be reached, is too slow, or answers too much."""
    if not url.startswith("https://"):
        raise NetError(f"refusing a non-https address: {url}")
    host = url.split("/")[2]
    status, body = 0, b""
    for attempt in range(2):
        deadline = time.monotonic() + timeout
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"User-Agent": USER_AGENT, **(headers or {})})
        try:
            try:
                resp = _OPENER.open(req, timeout=min(timeout, 10.0))
            except urllib.error.HTTPError as exc:
                resp = exc
            with resp:
                status = resp.status if hasattr(resp, "status") else resp.code
                # read1 returns what has arrived; read(n) would wait for all n bytes.
                read = getattr(resp, "read1", None) or resp.read
                chunks, total = [], 0
                while True:
                    if time.monotonic() > deadline:
                        raise NetError(f"{host} was too slow to answer")
                    chunk = read(min(8192, cap + 1 - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > cap:
                        raise NetError(f"{host} answered with too much data")
                body = b"".join(chunks)
        except NetError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise NetError(f"could not reach {host}: {exc}") from exc
        if status == 429 and retry_429 and attempt == 0:
            time.sleep(4)
            continue
        return status, body
    return status, body
