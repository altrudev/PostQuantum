# SPDX-License-Identifier: Apache-2.0
"""The only network code in pqdocket: small HTTPS requests for time stamps, used only when asked
(--stamp, pqdocket stamp, verify --online). Only hashes and block heights are sent. No redirects,
20-second timeout, capped answers."""
from __future__ import annotations

import socket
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
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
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
    """(status, body). Raises NetError when the host can't be reached or answers too much."""
    if not url.startswith("https://"):
        raise NetError(f"refusing a non-https address: {url}")
    for attempt in range(2):
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"User-Agent": USER_AGENT, **(headers or {})})
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                body = resp.read(cap + 1)
                status = resp.status
        except urllib.error.HTTPError as exc:
            body, status = exc.read(cap + 1), exc.code
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise NetError(f"could not reach {url.split('/')[2]}: {exc}") from exc
        if len(body) > cap:
            raise NetError(f"{url.split('/')[2]} answered with too much data")
        if status == 429 and retry_429 and attempt == 0:
            time.sleep(4)
            continue
        return status, body
    return status, body
