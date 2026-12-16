# SPDX-License-Identifier: Apache-2.0
"""The only network code in pqdocket: small HTTPS requests for time stamps, used only when asked
(--stamp, pqdocket stamp, verify --online). Only hashes and block heights are sent. No redirects,
20-second timeout, capped answers."""
from __future__ import annotations

import socket
import threading
import time
import urllib.error
import urllib.request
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


def _background(fn: Any, limit: float, what: str) -> Any:
    """Run fn in a daemon thread and wait at most `limit` seconds (a stuck call can't keep
    pqdocket from exiting)."""
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["value"] = fn()
        except Exception as exc:  # noqa: BLE001 - handed to the caller, re-raised there
            box["error"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(limit)
    if t.is_alive():
        raise TimeoutError(what)
    if "error" in box:
        raise box["error"]
    return box["value"]


def _resolve(host: str, port: int, limit: float) -> list[Any]:
    """getaddrinfo has no timeout of its own: give it one."""
    try:
        return list(_background(lambda: socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM), limit,
                                f"looking up {host} took too long"))
    except TimeoutError as exc:
        raise OSError(str(exc)) from exc


def _opener(conns: list[Any]) -> urllib.request.OpenerDirector:
    """An opener whose connections are recorded, so a request past its deadline can be cut off.
    Each entry is the raw socket and the connection; after TLS starts, the connection's own
    (TLS) socket is the one to shut down."""
    def connect(address: tuple[str, int], timeout: float = 20.0, *args: object) -> socket.socket:
        sock = _connect(address, timeout)
        conns.append(sock)
        return sock

    class Conn(HTTPSConnection):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._create_connection = connect
            conns.append(self)

    class Https(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> HTTPResponse:
            return self.do_open(Conn, req)

    return urllib.request.build_opener(_NoRedirect(), Https())


_OPENER: urllib.request.OpenerDirector | None = None  # tests may set a fixed opener


def _fetch(req: urllib.request.Request, opener: urllib.request.OpenerDirector, cap: int,
           per_read: float, host: str) -> tuple[int, bytes]:
    try:
        resp = opener.open(req, timeout=per_read)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        status = resp.status if hasattr(resp, "status") else resp.code
        read = getattr(resp, "read1", None) or resp.read  # read1: what has arrived, not all n bytes
        chunks, total = [], 0
        while True:
            chunk = read(min(8192, cap + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > cap:
                raise NetError(f"{host} answered with too much data")
    return status, b"".join(chunks)


def http(method: str, url: str, data: bytes | None = None, headers: dict[str, str] | None = None,
         cap: int = 64 * 1024, timeout: float = 20.0, retry_429: bool = False) -> tuple[int, bytes]:
    """(status, body). Each attempt, from DNS to the last byte, has one overall deadline of
    `timeout` seconds: past it, its connections are closed. Raises NetError when the host can't be
    reached, is too slow, or answers too much."""
    if not url.startswith("https://"):
        raise NetError(f"refusing a non-https address: {url}")
    host = url.split("/")[2]
    status, body = 0, b""
    for attempt in range(2):
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"User-Agent": USER_AGENT, **(headers or {})})
        sockets: list[Any] = []
        opener = _OPENER or _opener(sockets)
        try:
            status, body = _background(lambda: _fetch(req, opener, cap, min(timeout, 10.0), host),  # noqa: B023
                                       timeout, f"{host} was too slow to answer")
        except NetError:
            raise
        except TimeoutError as exc:
            for item in sockets:
                sock = getattr(item, "sock", item)  # the connection's TLS socket, or a raw one
                if sock is None:
                    continue
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
            raise NetError(str(exc)) from exc
        except (urllib.error.URLError, OSError) as exc:
            raise NetError(f"could not reach {host}: {exc}") from exc
        if status == 429 and retry_429 and attempt == 0:
            time.sleep(4)
            continue
        return status, body
    return status, body
