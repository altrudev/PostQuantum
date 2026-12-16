# SPDX-License-Identifier: Apache-2.0
"""OpenTimestamps proofs: read, write, merge, ask calendars, check against Bitcoin headers.

A Python port of PWX's lib/pwx-ots.mjs (same author, Apache-2.0), which follows
python-opentimestamps. A proof is a chain of hash operations from a digest to a Bitcoin block's
merkle root; nothing in it is a signature, so it keeps dating things after quantum computers
break RSA, ECDSA and Ed25519.

Strict on purpose: shortest-form varints only, sha256/append/prepend/reverse/hexlify only (SHA-1,
RIPEMD-160 and Keccak refused), depth 256, at most 64 attestations, 64 KB per proof.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .net import NetError, http

MAX_MSG, MAX_PAYLOAD, MAX_URI, MAX_DEPTH, MAX_ATTS = 4096, 8192, 1000, 256, 64
MAX_PROOF = 64 * 1024
HEADER_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
TAG_BITCOIN = bytes([0x05, 0x88, 0x96, 0x0D, 0x73, 0xD7, 0x19, 0x01])
TAG_PENDING = bytes([0x83, 0xDF, 0xE3, 0x0D, 0x2E, 0xF9, 0x0C, 0x8E])
DEFAULT_CALENDARS = ("https://a.pool.opentimestamps.org", "https://b.pool.opentimestamps.org")
CALENDAR_HOSTS = (".calendar.opentimestamps.org", ".calendar.eternitywall.com", ".calendar.catallaxy.com")
EXPLORERS = ("https://mempool.space/api", "https://blockstream.info/api", "https://mempool.emzy.de/api")
# No pqdocket record can be in a block before 2025; older heights could carry cheap difficulty.
MIN_HEIGHT = 880_000
MAX_TARGET = 0xFFFF << 208
MIN_DIFFICULTY = 50_000_000_000_000  # blocks from 2025 on ran above 1e14
MAX_CONFIRM = 4
URI_CHARS = re.compile(r"^[A-Za-z0-9._/:-]+$")


class OTSError(ValueError):
    pass


class ProofError(OTSError):
    """The proof itself is wrong, not just unconfirmed or an explorer being down."""


class NotYet(OTSError):
    pass


@dataclass
class Attestation:
    tag: bytes
    payload: bytes
    kind: str = "unknown"
    height: int = 0
    uri: str = ""


@dataclass
class Node:
    msg: bytes
    atts: list[Attestation] = field(default_factory=list)
    ops: list[tuple[int, bytes | None, Node]] = field(default_factory=list)


class _Reader:
    def __init__(self, data: bytes, i: int = 0) -> None:
        self.b, self.i = data, i

    def byte(self) -> int:
        if self.i >= len(self.b):
            raise OTSError("malformed proof")
        self.i += 1
        return self.b[self.i - 1]

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.b):
            raise OTSError("malformed proof")
        self.i += n
        return self.b[self.i - n:self.i]

    def varuint(self) -> int:
        value = 0
        for k in range(9):
            c = self.byte()
            value |= (c & 0x7F) << (7 * k)
            if not c & 0x80:
                if k > 0 and c == 0:
                    raise OTSError("malformed proof")  # not the shortest form
                return value
        raise OTSError("malformed proof")

    def varbytes(self, lo: int, hi: int) -> bytes:
        n = self.varuint()
        if n < lo or n > hi:
            raise OTSError("malformed proof")
        return self.take(n)


def _varuint(n: int) -> bytes:
    out = bytearray()
    while True:
        c = n & 0x7F
        n >>= 7
        out.append(c | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _apply(op: int, arg: bytes | None, msg: bytes) -> bytes:
    if len(msg) > MAX_MSG:
        raise OTSError("malformed proof")
    if op == 0x08:
        out = hashlib.sha256(msg).digest()
    elif op == 0xF0 and arg is not None:
        out = msg + arg
    elif op == 0xF1 and arg is not None:
        out = arg + msg
    elif op == 0xF2:
        if not msg:
            raise OTSError("malformed proof")
        out = msg[::-1]
    elif op == 0xF3:
        if not msg or len(msg) > MAX_MSG // 2:
            raise OTSError("malformed proof")
        out = msg.hex().encode()
    else:
        raise OTSError(f"unsupported operation 0x{op:02x}")
    if not out or len(out) > MAX_MSG:
        raise OTSError("malformed proof")
    return out


def _attestation(tag: bytes, payload: bytes, msg: bytes) -> Attestation:
    att = Attestation(tag, payload)
    r = _Reader(payload)
    if tag == TAG_BITCOIN:
        height = r.varuint()
        if height > 0xFFFFFFFF or r.i != len(payload) or len(msg) != 32:
            raise OTSError("malformed proof")
        att.kind, att.height = "bitcoin", height
    elif tag == TAG_PENDING:
        uri = r.varbytes(0, MAX_URI).decode("ascii", "replace")
        if r.i != len(payload) or not URI_CHARS.match(uri):
            raise OTSError("malformed proof")
        att.kind, att.uri = "pending", uri
    return att


def parse(proof: bytes, msg: bytes) -> Node:
    if len(proof) > MAX_PROOF:
        raise OTSError("proof too large")
    r, count = _Reader(proof), [0]
    node = _parse_node(r, msg, MAX_DEPTH, count)
    if r.i != len(proof):
        raise OTSError("malformed proof")
    return node


def _parse_node(r: _Reader, msg: bytes, depth: int, count: list[int]) -> Node:
    if depth == 0:
        raise OTSError("malformed proof")
    node = Node(msg)

    def item(tag: int) -> None:
        if tag == 0x00:
            t, payload = r.take(8), r.varbytes(0, MAX_PAYLOAD)
            count[0] += 1
            if count[0] > MAX_ATTS:
                raise OTSError("malformed proof")
            node.atts.append(_attestation(t, payload, msg))
            return
        arg = r.varbytes(1, MAX_MSG) if tag in (0xF0, 0xF1) else None
        nxt = _apply(tag, arg, msg)
        node.ops.append((tag, arg, _parse_node(r, nxt, depth - 1, count)))

    tag = r.byte()
    while tag == 0xFF:
        item(r.byte())
        tag = r.byte()
    item(tag)
    return node


def attestations(node: Node) -> list[tuple[Attestation, bytes]]:
    out = [(a, node.msg) for a in node.atts]
    for _, _, child in node.ops:
        out += attestations(child)
    return out


def serialize(node: Node) -> bytes:
    items = [b"\x00" + a.tag + _varuint(len(a.payload)) + a.payload for a in node.atts]
    items += [bytes([op]) + (_varuint(len(arg)) + arg if arg is not None else b"") + serialize(child)
              for op, arg, child in node.ops]
    if not items:
        raise OTSError("empty timestamp")
    return b"".join((b"\xff" + it if i < len(items) - 1 else it) for i, it in enumerate(items))


def merge(a: Node, b: Node) -> Node:
    if a.msg != b.msg:
        raise OTSError("can't merge timestamps of different messages")
    for x in b.atts:
        if not any(y.tag == x.tag and y.payload == x.payload for y in a.atts):
            a.atts.append(x)
    for op, arg, child in b.ops:
        same = next((c for o, g, c in a.ops if o == op and g == arg), None)
        if same is not None:
            merge(same, child)
        else:
            a.ops.append((op, arg, child))
    return a


def to_file(node: Node) -> bytes:
    """A detached .ots file for a SHA-256 digest (what `ots verify -d <digest> <file>` reads)."""
    return HEADER_MAGIC + b"\x01\x08" + node.msg + serialize(node)


def parse_file(data: bytes) -> tuple[bytes, Node]:
    if len(data) > MAX_PROOF + 100 or not data.startswith(HEADER_MAGIC):
        raise OTSError("not an OpenTimestamps proof")
    r = _Reader(data, len(HEADER_MAGIC))
    if r.byte() != 1:
        raise OTSError("unsupported proof version")
    if r.byte() != 0x08:
        raise OTSError("only SHA-256 file digests are supported")
    digest = r.take(32)
    return digest, parse(data[r.i:], digest)


# ---------------------------------------------------------------- calendars

def allowed_calendar(uri: str) -> bool:
    try:
        u = urlsplit(uri)
    except ValueError:
        return False
    if u.scheme != "https" or u.username or u.password or u.query or u.fragment or u.port or "@" in uri:
        return False
    host = u.hostname or ""
    return any(host.endswith(h) and len(host) > len(h) for h in CALENDAR_HOSTS)


ACCEPT = {"Accept": "application/vnd.opentimestamps.v1"}


def submit(calendar: str, digest: bytes) -> Node:
    if len(digest) != 32:
        raise OTSError("digest must be 32 bytes")
    status, body = http("POST", calendar.rstrip("/") + "/digest", data=digest, headers=ACCEPT, cap=MAX_PROOF)
    if status != 200:
        raise OTSError(f"{calendar} answered {status}")
    node = parse(body, digest)
    if not any(a.kind == "pending" for a, _ in attestations(node)):
        raise OTSError("the calendar's proof has no pending attestation")
    return node


def stamp(digest: bytes, calendars: tuple[str, ...] = DEFAULT_CALENDARS) -> Node:
    """Pending proof from every calendar that answers; at least one must."""
    tree, errors = Node(digest), []
    for cal in calendars:
        try:
            merge(tree, submit(cal, digest))
        except (OTSError, NetError) as exc:
            errors.append(str(exc))
    if not tree.atts and not tree.ops:
        raise OTSError("no OpenTimestamps calendar answered: " + "; ".join(errors))
    return tree


def upgrade(tree: Node, header_for: Callable[[int], Header]) -> tuple[int, str]:
    """Ask each pending calendar for its Bitcoin part; keep a part only if the block header
    confirms it. Returns (parts kept, why nothing was kept)."""
    got, why = 0, ""
    for att, msg in attestations(tree):
        if att.kind != "pending" or not allowed_calendar(att.uri):
            continue
        try:
            status, body = http("GET", att.uri.rstrip("/") + "/timestamp/" + msg.hex(), headers=ACCEPT,
                                cap=MAX_PROOF)
        except NetError:
            continue
        if status != 200:
            continue
        try:
            part = parse(body, msg)
        except OTSError:
            continue  # a misbehaving calendar is not evidence of anything; skip it
        if not any(a.kind == "bitcoin" for a, _ in attestations(part)):
            continue
        try:
            confirm(part, header_for)
        except ProofError as exc:
            why = f"{att.uri} gave a proof that doesn't reach its block ({exc}); not kept"
            continue
        except (OTSError, NetError) as exc:
            why = f"couldn't check the answer against Bitcoin now ({exc})"
            continue
        target = _find(tree, msg)
        if target is None:
            continue
        before = to_file(tree)
        merge(target, part)
        try:
            parse_file(to_file(tree))
            got += 1
        except OTSError:  # two answers within limits can exceed them together: undo
            _, restored = parse_file(before)
            tree.atts, tree.ops = restored.atts, restored.ops
    return got, why


def _find(node: Node, msg: bytes) -> Node | None:
    if node.msg == msg:
        return node
    for _, _, child in node.ops:
        found = _find(child, msg)
        if found is not None:
            return found
    return None


# ---------------------------------------------------------------- Bitcoin headers

@dataclass(frozen=True)
class Header:
    height: int
    hash: str
    raw: bytes
    time: int  # seconds since 1970
    merkle_root: bytes


def check_header(height: int, block_hash: str, raw: bytes) -> Header:
    if height < MIN_HEIGHT:
        raise OTSError(f"block heights below {MIN_HEIGHT} aren't accepted")
    if len(raw) != 80:
        raise OTSError("a block header is 80 bytes")
    h = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1]
    if h.hex() != block_hash.lower():
        raise OTSError("the header doesn't hash to its block hash")
    bits = int.from_bytes(raw[72:76], "little")
    exp, mant = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000 or mant == 0 or exp < 3 or exp > 32:
        raise OTSError("bad difficulty bits")
    target = mant << (8 * (exp - 3))
    if int.from_bytes(h, "big") > target:
        raise OTSError("the header doesn't meet its own proof of work")
    if target > MAX_TARGET // MIN_DIFFICULTY:
        raise OTSError("the header's proof of work is too easy for a real block at that height")
    return Header(height, block_hash.lower(), raw, int.from_bytes(raw[68:72], "little"), raw[36:68])


def esplora(base: str) -> Callable[[int], Header]:
    def text(path: str) -> str:
        status, body = http("GET", base + path, cap=1024, retry_429=True)
        if status != 200:
            raise OTSError(f"{base} answered {status}")
        return body.decode("ascii", "replace").strip()

    def header_at(height: int) -> Header:
        block_hash = text(f"/block-height/{height}")
        if not re.fullmatch(r"[0-9a-f]{64}", block_hash):
            raise OTSError("unexpected block hash")
        hx = text(f"/block/{block_hash}/header")
        if not re.fullmatch(r"[0-9a-f]{160}", hx):
            raise OTSError("unexpected block header")
        return check_header(height, block_hash, bytes.fromhex(hx))

    return header_at


def quorum(sources: list[Callable[[int], Header]], need: int) -> Callable[[int], Header]:
    """The header at least `need` sources agree on; one bad explorer can't vouch or block alone."""
    def header_at(height: int) -> Header:
        headers: list[Header] = []
        counts: list[int] = []
        last = ""
        for source in sources:
            try:
                h = source(height)
            except (OTSError, NetError) as exc:
                last = str(exc)
                continue
            for i, seen in enumerate(headers):
                if seen.raw == h.raw:
                    counts[i] += 1
                    break
            else:
                headers.append(h)
                counts.append(1)
        for h, n in zip(headers, counts, strict=True):
            if n >= need:
                return h
        if len(headers) > 1:
            raise OTSError(f"header sources disagree about block {height}")
        raise OTSError(f"block {height}: only {counts[0] if counts else 0} of {need} needed header sources answered"
                       + (f" ({last})" if last else ""))
    return header_at


def default_headers() -> Callable[[int], Header]:
    return quorum([esplora(b) for b in EXPLORERS], 2)


def confirm(node: Node, header_for: Callable[[int], Header]) -> Header:
    """The earliest Bitcoin block whose merkle root the proof reaches."""
    by_height: dict[int, list[bytes]] = {}
    for att, msg in attestations(node):
        if att.kind == "bitcoin":
            by_height.setdefault(att.height, []).append(msg)
    if not by_height:
        raise ProofError("no Bitcoin attestation")
    reasons, faults, tried = [], 0, 0
    for height in sorted(by_height):
        if height < MIN_HEIGHT:
            reasons.append(f"block {height} is below {MIN_HEIGHT}")
            faults += 1
            continue
        if tried >= MAX_CONFIRM:
            # A real proof names one or two blocks; more than MAX_CONFIRM is the proof's fault.
            reasons.append(f"block {height} not checked: the proof names more than {MAX_CONFIRM} blocks")
            faults += 1
            continue
        tried += 1
        try:
            h = header_for(height)
        except (OTSError, NetError) as exc:
            reasons.append(str(exc))
            continue
        if h.merkle_root in by_height[height]:
            return h
        reasons.append(f"the proof doesn't reach block {height}'s merkle root")
        faults += 1
    raise (ProofError if faults == len(by_height) else OTSError)("; ".join(reasons))
