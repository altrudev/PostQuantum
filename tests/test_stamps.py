import base64
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pqdocket import ots
from pqdocket import record as R

try:
    R.openssl()
    HAVE_OPENSSL = True
except R.RecordError:
    HAVE_OPENSSL = False

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit tests never reach the internet; a test that needs an answer stubs it."""
    from pqdocket import net, tsa

    def refuse(*args: object, **kwargs: object) -> tuple[int, bytes]:
        raise net.NetError("network disabled in tests")

    monkeypatch.setattr(ots, "http", refuse)
    monkeypatch.setattr(tsa, "http", refuse)
OTS = FIX / "ots"


def stamped() -> dict[str, Any]:
    """A real record stamped by FreeTSA on 2026-12-15 (Bitcoin stamp still pending)."""
    return json.loads((FIX / "records" / "stamped.json").read_text())


def _stamp(rec: dict[str, Any], kind: str) -> dict[str, Any]:
    return next(s for s in rec["stamps"] if s["type"] == kind)


# ---------------------------------------------------------------- OpenTimestamps reader

def test_real_proofs_parse_and_round_trip() -> None:
    for name in ("gdp2q25-2nd.pdf.ots", "incomplete.txt.ots", "merkle2.txt.ots", "two-calendars.txt.ots",
                 "unknown-notary.txt.ots"):
        data = (OTS / name).read_bytes()
        _, tree = ots.parse_file(data)
        assert ots.to_file(tree) == data
    digest, _ = ots.parse_file((OTS / "incomplete.txt.ots").read_bytes())
    assert digest == hashlib.sha256((OTS / "incomplete.txt").read_bytes()).digest()


def test_weak_hash_ops_refused() -> None:
    # hello-world.txt.ots goes through RIPEMD-160, which could let a proof be redirected.
    with pytest.raises(ots.OTSError, match="unsupported operation"):
        ots.parse_file((OTS / "hello-world.txt.ots").read_bytes())


def test_every_bit_flip_of_a_proof_is_refused_or_changes_it() -> None:
    data = (OTS / "gdp2q25-2nd.pdf.ots").read_bytes()
    raw = bytes.fromhex((OTS / "block-912095.hex").read_text().strip())
    block_hash = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
    def headers(height: int) -> ots.Header:
        # Like an explorer: only block 912095 has this header (a changed height asks for another block).
        if height != 912095:
            raise ots.OTSError(f"no header for {height} in this test")
        return ots.check_header(height, block_hash, raw)

    good = ots.confirm(ots.parse_file(data)[1], headers)
    assert good.height == 912095
    for i in range(len(ots.HEADER_MAGIC) + 2, len(data)):
        for bit in (0, 7):
            bad = bytearray(data)
            bad[i] ^= 1 << bit
            try:
                _, tree = ots.parse_file(bytes(bad))
                ots.confirm(tree, headers)
            except ots.OTSError:
                continue
            pytest.fail(f"flip at byte {i} bit {bit} still confirmed")


def test_header_checks() -> None:
    raw = bytes.fromhex((OTS / "block-912095.hex").read_text().strip())
    block_hash = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
    assert ots.check_header(912095, block_hash, raw).time == 1756386670
    with pytest.raises(ots.OTSError, match="below"):
        ots.check_header(100, block_hash, raw)
    with pytest.raises(ots.OTSError, match="hash to its block hash"):
        ots.check_header(912095, "00" * 32, raw)
    easy = bytearray(raw)
    easy[72:76] = (0x207FFFFF).to_bytes(4, "little")  # regtest difficulty
    with pytest.raises(ots.OTSError):
        h = hashlib.sha256(hashlib.sha256(bytes(easy)).digest()).digest()[::-1].hex()
        ots.check_header(912095, h, bytes(easy))


def test_quorum_needs_two_agreeing_sources() -> None:
    raw = bytes.fromhex((OTS / "block-912095.hex").read_text().strip())
    real = ots.check_header(912095, hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex(), raw)
    other = ots.Header(912095, "ab" * 32, b"x" * 80, 1, b"y" * 32)

    def down(height: int) -> ots.Header:
        raise ots.OTSError("down")

    assert ots.quorum([lambda h: real, lambda h: real, down], 2)(912095) == real
    with pytest.raises(ots.OTSError, match="only 1 of 2"):
        ots.quorum([lambda h: real, down, down], 2)(912095)
    with pytest.raises(ots.OTSError, match="disagree"):
        ots.quorum([lambda h: real, lambda h: other, down], 2)(912095)


@pytest.mark.parametrize("uri,ok", [
    ("https://alice.btc.calendar.opentimestamps.org", True),
    ("https://finney.calendar.eternitywall.com", True),
    ("http://alice.btc.calendar.opentimestamps.org", False),
    ("https://calendar.opentimestamps.org", False),
    ("https://evil.example/x.calendar.opentimestamps.org", False),
    ("https://user@alice.btc.calendar.opentimestamps.org", False),
    ("https://alice.btc.calendar.opentimestamps.org:8443", False),
])
def test_only_known_calendars_are_asked(uri: str, ok: bool) -> None:
    assert ots.allowed_calendar(uri) is ok


# ---------------------------------------------------------------- stamps on records

pytestmark_openssl = pytest.mark.skipif(not HAVE_OPENSSL, reason="needs OpenSSL 3.5+")


@pytestmark_openssl
def test_real_stamped_record_verifies_offline() -> None:
    result = R.verify(stamped())
    assert result.ok, result.problems
    assert [n for n, _ in result.existed_by] == ["FreeTSA"]
    # genTime 19:27:36.9xx plus FreeTSA's 500 ms accuracy, rounded up.
    assert result.existed_by[0][1].isoformat() == "2026-12-15T19:27:38+00:00"
    assert any("not in a Bitcoin block yet; 2 known calendar(s)" in note for _, note in result.notes)


@pytestmark_openssl
@pytest.mark.parametrize("offset", [40, 500, 2000, -300, -10])
def test_changed_freetsa_token_fails(offset: int) -> None:
    rec = stamped()
    st = _stamp(rec, "rfc3161")
    raw = bytearray(base64.b64decode(st["token"]))
    raw[offset] ^= 0x01
    st["token"] = base64.b64encode(bytes(raw)).decode()
    assert not R.verify(rec).ok


@pytestmark_openssl
def test_freetsa_token_of_something_else_fails() -> None:
    rec = stamped()
    # A genuine FreeTSA token, but for a different hash.
    other = (FIX / "freetsa" / "resp.tsr").read_bytes()
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        Path(t, "r.tsr").write_bytes(other)
        subprocess.run(["openssl", "ts", "-reply", "-in", f"{t}/r.tsr", "-token_out", "-out", f"{t}/tok"],
                       check=True, capture_output=True)
        _stamp(rec, "rfc3161")["token"] = base64.b64encode(Path(t, "tok").read_bytes()).decode()
    result = R.verify(rec)
    assert not result.ok and any("FreeTSA" in p for p in result.problems)


@pytestmark_openssl
def test_stamps_do_not_move_to_another_record(tmp_path: Path) -> None:
    # The stamps cover the signatures too: a re-signed copy of the same verdicts can't borrow them.
    keys = tmp_path / "k"
    R.keygen(keys)
    rec = stamped()
    bundle = json.loads(base64.b64decode(rec["bundle"]))
    mine = R.sign(bundle, keys)
    mine["stamps"] = copy.deepcopy(rec["stamps"])
    assert not R.verify(mine).ok


@pytestmark_openssl
def test_proof_for_another_digest_fails() -> None:
    rec = stamped()
    _stamp(rec, "opentimestamps")["proof"] = base64.b64encode((OTS / "merkle2.txt.ots").read_bytes()).decode()
    result = R.verify(rec)
    assert not result.ok and "something else" in " ".join(result.problems)


def _complete_proof(digest: bytes) -> tuple[bytes, ots.Header]:
    """A proof from digest to a made-up block whose merkle root is sha256(digest)."""
    tree = ots.Node(digest)
    child = ots.Node(hashlib.sha256(digest).digest())
    child.atts.append(ots.Attestation(ots.TAG_BITCOIN, bytes([0xDF, 0xD5, 0x37]), "bitcoin", 912095))
    tree.ops.append((0x08, None, child))
    header = ots.Header(912095, "00" * 32, b"\0" * 80, 1756386670, child.msg)
    return ots.to_file(tree), header


@pytestmark_openssl
def test_complete_bitcoin_stamp_offline_and_online() -> None:
    rec = stamped()
    proof, header = _complete_proof(R.stamp_digest(rec))
    _stamp(rec, "opentimestamps")["proof"] = base64.b64encode(proof).decode()
    offline = R.verify(rec)
    assert offline.ok and any("claims Bitcoin block 912095" in n for _, n in offline.notes)
    online = R.verify(rec, online=True, header_for=lambda h: header)
    assert online.ok and online.bitcoin and online.bitcoin.height == 912095
    wrong = ots.Header(912095, "00" * 32, b"\0" * 80, 1, b"\1" * 32)
    assert not R.verify(rec, online=True, header_for=lambda h: wrong).ok

    def down(height: int) -> ots.Header:
        raise ots.OTSError("explorers down")

    still = R.verify(rec, online=True, header_for=down)
    assert still.ok and any("couldn't check" in n for _, n in still.notes)  # an outage isn't tampering


@pytest.mark.parametrize("stamps", [
    [{"type": "rfc3161", "authority": "freetsa.org"}],
    [{"type": "rfc3161", "authority": "evil.example", "token": "AAAA"}],
    [{"type": "opentimestamps", "proof": "AAAA", "extra": "x"}],
    [{"type": "opentimestamps", "proof": "AAAA"}, {"type": "opentimestamps", "proof": "AAAA"}],
    [{"type": "sigstore", "bundle": "x"}],
    [{"type": "rfc3161", "authority": "freetsa.org", "token": 5}],
    {"type": "rfc3161"},
])
def test_stamp_shape(stamps: Any) -> None:
    assert R._stamps_shape(stamps) is not None


@pytestmark_openssl
def test_stamp_never_writes_an_invalid_record(tmp_path: Path) -> None:
    from pqdocket.cli import main
    rec = stamped()
    rec["sha256"] = "0" * 64
    path = tmp_path / "r.json"
    path.write_text(json.dumps(rec), encoding="utf-8")
    assert main(["stamp", str(path)]) == 2
    assert json.loads(path.read_text())["sha256"] == "0" * 64


def _real_header(height: int) -> ots.Header:
    raw = bytes.fromhex((OTS / f"block-{height}.hex").read_text().strip())
    return ots.check_header(height, hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex(), raw)


@pytestmark_openssl
def test_real_record_with_bitcoin_stamp() -> None:
    # Stamped 2026-12-15 by FreeTSA and OpenTimestamps; completed in Bitcoin block 980319 (header
    # fetched from mempool.space and mempool.emzy.de, which agreed).
    rec = json.loads((FIX / "records" / "stamped-bitcoin.json").read_text())
    offline = R.verify(rec)
    assert offline.ok and any("claims Bitcoin block 980319" in n for _, n in offline.notes)
    online = R.verify(rec, online=True, header_for=_real_header)
    assert online.ok, online.problems
    assert [(n, t.isoformat()) for n, t in online.existed_by] == [("FreeTSA", "2026-12-15T19:27:38+00:00")]
    assert online.bitcoin and (online.bitcoin.height, online.bitcoin.mined.isoformat()) == (
        980319, "2026-12-15T20:03:13+00:00")
    # The pending copy of the same record and the completed one carry the same signed bundle.
    assert rec["bundle"] == stamped()["bundle"]



# ---------------------------------------------------------------- review findings

def _enc(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + n.to_bytes(size, "big") + body


def _rebuild(token: bytes, change: str) -> bytes:
    """Re-encode a real token with one change that keeps its signature valid."""
    from pqdocket import tsa
    _, s, e = tsa._tlv(token, 0, len(token))
    ci = tsa._kids(token, s, e)
    sd_wrap = tsa._kids(token, ci[1][1], ci[1][2])[0]
    sd = tsa._kids(token, sd_wrap[1], sd_wrap[2])
    raw = [token[_start(token, t):t[2]] for t in sd]
    if change == "crl":
        raw.insert(len(raw) - 1, b"\xa1\x00")
    elif change == "unsigned":
        signers = tsa._kids(token, sd[-1][1], sd[-1][2])
        si = token[signers[0][1]:signers[0][2]] + _enc(0xA1, _enc(0x30, _enc(0x06, b"\x2a\x03") + _enc(0x31, b"\x05\x00")))
        raw[-1] = _enc(0x31, _enc(0x30, si))
    body = _enc(0x30, b"".join(raw))
    out = _enc(0x30, token[ci[0][1] - 2:ci[0][2]] + _enc(0xA0, body))
    return out


def _start(data: bytes, t: tuple[int, int, int]) -> int:
    """Offset of an element's tag byte, given its (tag, content start, content end)."""
    length = t[2] - t[1]
    head = 2 if length < 0x80 else 2 + (length.bit_length() + 7) // 8
    return t[1] - head


@pytestmark_openssl
@pytest.mark.parametrize("change", ["trailing", "indefinite", "crl", "unsigned"])
def test_lenient_token_encodings_refused_like_the_page(change: str) -> None:
    # Review finding: openssl accepted these re-encodings, the page's checker refused them.
    rec = stamped()
    st = _stamp(rec, "rfc3161")
    token = base64.b64decode(st["token"])
    assert _rebuild(token, "none") == token  # the rebuild itself changes nothing
    if change == "trailing":
        bad = token + b"\x00\x00"
    elif change == "indefinite":
        from pqdocket import tsa
        _, s, e = tsa._tlv(token, 0, len(token))
        bad = b"\x30\x80" + token[s:e] + b"\x00\x00"
    else:
        bad = _rebuild(token, change)
    st["token"] = base64.b64encode(bad).decode()
    result = R.verify(rec)
    assert not result.ok and any("FreeTSA" in p for p in result.problems)


def test_token_time_floor(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime

    from pqdocket import tsa
    old = datetime(2016, 12, 22, tzinfo=UTC)
    monkeypatch.setattr(tsa, "inspect", lambda token: tsa.Times(old, old))
    with pytest.raises(tsa.TSAError, match="before 2025"):
        tsa.verify("openssl", b"x", b"\0" * 32)


@pytest.mark.parametrize("stamps", [[{"type": ["x"]}], [{"type": {"a": 1}}], [{"type": None}], [5], ["x"]])
def test_odd_stamp_types_do_not_crash(stamps: Any) -> None:
    assert R._stamps_shape(stamps) is not None


def test_upgrade_keeps_only_confirmed_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    # Review finding: a calendar's Bitcoin answer was kept without checking the block.
    digest = hashlib.sha256(b"x").digest()
    tree = ots.Node(digest)
    uri = "https://alice.btc.calendar.opentimestamps.org"
    tree.atts.append(ots.Attestation(ots.TAG_PENDING, bytes([len(uri)]) + uri.encode(), "pending", 0, uri))
    bogus = ots.Node(digest)
    child = ots.Node(hashlib.sha256(digest).digest())
    child.atts.append(ots.Attestation(ots.TAG_BITCOIN, bytes([0xDF, 0xD5, 0x37]), "bitcoin", 912095))
    bogus.ops.append((0x08, None, child))
    monkeypatch.setattr(ots, "http", lambda *a, **k: (200, ots.serialize(bogus)))
    real = _real_header(912095)  # its merkle root is not sha256(digest)
    kept, why = ots.upgrade(tree, lambda h: real)
    assert kept == 0 and "doesn't reach" in why
    assert not any(a.kind == "bitcoin" for a, _ in ots.attestations(tree))
    good = ots.Header(912095, "00" * 32, b"\0" * 80, 1, child.msg)
    assert ots.upgrade(tree, lambda h: good)[0] == 1


def test_too_many_blocks_is_the_proofs_fault() -> None:
    digest = hashlib.sha256(b"y").digest()
    tree = ots.Node(digest)
    for h in range(900000, 900006):
        tree.atts.append(ots.Attestation(ots.TAG_BITCOIN, b"", "bitcoin", h))
    wrong = ots.Header(900000, "00" * 32, b"\0" * 80, 1, b"\1" * 32)
    with pytest.raises(ots.ProofError, match="more than 4 blocks"):
        ots.confirm(tree, lambda h: wrong)


@pytestmark_openssl
def test_stamp_merges_the_other_copy(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                     monkeypatch: pytest.MonkeyPatch) -> None:
    # Review finding: stamping x.html overwrote a more complete x.json.
    from pqdocket.cli import main
    pending, done = stamped(), json.loads((FIX / "records" / "stamped-bitcoin.json").read_text())
    (tmp_path / "x.html").write_text(R.render_html(pending), encoding="utf-8")
    (tmp_path / "x.json").write_text(json.dumps(done), encoding="utf-8")
    monkeypatch.setattr(R.tsa, "stamp", lambda *a: pytest.fail("no network expected"))
    monkeypatch.setattr(R.ots, "default_headers", lambda: _real_header)
    assert main(["stamp", str(tmp_path / "x.html")]) == 0
    saved = json.loads((tmp_path / "x.json").read_text())
    assert saved["stamps"] == done["stamps"]
    assert "already in block 980319 (checked)" in capsys.readouterr().out


@pytestmark_openssl
def test_summary_names_each_source(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                   monkeypatch: pytest.MonkeyPatch) -> None:
    from pqdocket.cli import main
    path = tmp_path / "r.json"
    path.write_text((FIX / "records" / "stamped-bitcoin.json").read_text(), encoding="utf-8")
    monkeypatch.setattr(R.ots, "default_headers", lambda: _real_header)
    assert main(["verify", str(path), "--online"]) == 0
    out = capsys.readouterr().out
    assert ("existed by 2026-12-15 19:27:38 UTC (FreeTSA); in Bitcoin block 980319, mined around "
            "2026-12-15 20:03 UTC") in out


@pytest.mark.parametrize("slow_part", ["body", "headers"])
def test_slow_server_hits_the_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, slow_part: str) -> None:
    # Review finding: one byte at a time kept a request going for minutes.
    import socket
    import ssl
    import subprocess
    import threading
    import time

    from pqdocket import net
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(tmp_path / "k.pem"), "-out", str(tmp_path / "c.pem"), "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-days", "1"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tmp_path / "c.pem"), str(tmp_path / "k.pem"))
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]

    def serve() -> None:
        conn, _ = server.accept()
        with ctx.wrap_socket(conn, server_side=True) as c:
            c.recv(4096)
            head = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"
            if slow_part == "body":
                c.send(head)
            drip = (b"x" if slow_part == "body" else head[:1]) * 20
            for i in range(20):
                try:
                    c.send(drip[i:i + 1] if slow_part == "body" else head[i:i + 1])
                except OSError:
                    return
                time.sleep(0.5)

    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "c.pem"))
    import urllib.request
    monkeypatch.setattr(net, "_OPENER", urllib.request.build_opener(
        net._NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(tmp_path / "c.pem")))))
    started = time.monotonic()
    with pytest.raises(net.NetError, match="too slow"):
        net.http("GET", f"https://localhost:{port}/x", timeout=2.0)
    assert time.monotonic() - started < 5
    server.close()


# ---------------------------------------------------------------- re-review findings

@pytestmark_openssl
@pytest.mark.parametrize("seconds", [2**80, 2**1100, 4000])
def test_absurd_accuracy_is_refused_not_a_crash(seconds: int) -> None:
    from pqdocket import tsa
    rec = stamped()
    token = base64.b64decode(_stamp(rec, "rfc3161")["token"])
    # Put an accuracy field with `seconds` into a copy of the real TSTInfo, then into the token.
    _, s, e = tsa._tlv(token, 0, len(token))
    ci = tsa._kids(token, s, e)
    sd_wrap = tsa._kids(token, ci[1][1], ci[1][2])[0]
    sd = tsa._kids(token, sd_wrap[1], sd_wrap[2])
    eci = tsa._kids(token, sd[2][1], sd[2][2])
    octet = tsa._kids(token, eci[1][1], eci[1][2])[0]
    info = token[octet[1]:octet[2]]
    _, i1, i2 = tsa._tlv(info, 0, len(info))
    fields = tsa._kids(info, i1, i2)
    acc = _enc(0x30, _enc(0x02, seconds.to_bytes((seconds.bit_length() + 8) // 8, "big")))
    new_fields = b"".join(info[_start(info, f):f[2]] if k != 5 else acc for k, f in enumerate(fields))
    new_info = _enc(0x30, new_fields)
    new_eci = _enc(0x30, token[_start(token, eci[0]):eci[0][2]] + _enc(0xA0, _enc(0x04, new_info)))
    raw = [token[_start(token, t):t[2]] for t in sd]
    raw[2] = new_eci
    bad = _enc(0x30, token[_start(token, ci[0]):ci[0][2]] + _enc(0xA0, _enc(0x30, b"".join(raw))))
    _stamp(rec, "rfc3161")["token"] = base64.b64encode(bad).decode()
    result = R.verify(rec)  # must not raise
    assert not result.ok and any("FreeTSA" in p for p in result.problems)


@pytestmark_openssl
def test_extra_certificate_refused_on_both_sides() -> None:
    rec = stamped()
    token = base64.b64decode(_stamp(rec, "rfc3161")["token"])
    from pqdocket import tsa
    _, s, e = tsa._tlv(token, 0, len(token))
    ci = tsa._kids(token, s, e)
    sd_wrap = tsa._kids(token, ci[1][1], ci[1][2])[0]
    sd = tsa._kids(token, sd_wrap[1], sd_wrap[2])
    raw = [token[_start(token, t):t[2]] for t in sd]
    certs = sd[3]
    extra = (FIX / "keys" / "ec-cert.der").read_bytes()
    raw[3] = _enc(0xA0, token[certs[1]:certs[2]] + extra)
    bad = _enc(0x30, token[_start(token, ci[0]):ci[0][2]] + _enc(0xA0, _enc(0x30, b"".join(raw))))
    _stamp(rec, "rfc3161")["token"] = base64.b64encode(bad).decode()
    result = R.verify(rec)
    assert not result.ok and "not FreeTSA's" in " ".join(result.problems)


@pytestmark_openssl
@pytest.mark.parametrize("sibling", [{"stamps": 5}, {"stamps": [{"x": 1}]}, {"bundle": 5}])
def test_malformed_other_copy_is_refused_cleanly(tmp_path: Path, sibling: dict[str, Any]) -> None:
    from pqdocket.cli import main
    rec = stamped()
    (tmp_path / "x.html").write_text(R.render_html(rec), encoding="utf-8")
    (tmp_path / "x.json").write_text(json.dumps({**rec, **sibling}), encoding="utf-8")
    assert main(["stamp", str(tmp_path / "x.html")]) == 2


@pytestmark_openssl
def test_unconfirmed_block_from_other_copy_not_taken(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    from pqdocket.cli import main
    pending = stamped()
    forged = copy.deepcopy(pending)
    proof, _ = _complete_proof(R.stamp_digest(pending))  # claims block 912095, made-up merkle root
    _stamp(forged, "opentimestamps")["proof"] = base64.b64encode(proof).decode()
    (tmp_path / "x.html").write_text(R.render_html(pending), encoding="utf-8")
    (tmp_path / "x.json").write_text(json.dumps(forged), encoding="utf-8")
    monkeypatch.setattr(R.ots, "default_headers", lambda: _real_header)
    monkeypatch.setattr(R.ots, "http", lambda *a, **k: (404, b""))  # calendars: not yet
    assert main(["stamp", str(tmp_path / "x.html")]) == 0
    assert "not taken" in capsys.readouterr().out
    saved = json.loads((tmp_path / "x.json").read_text())
    _, tree = ots.parse_file(base64.b64decode(_stamp(saved, "opentimestamps")["proof"]))
    assert not any(a.kind == "bitcoin" for a, _ in ots.attestations(tree))



@pytestmark_openssl
@pytest.mark.parametrize("which", [0, 1])
def test_repeated_certificate_refused_like_the_page(which: int) -> None:
    # Final-pass finding: a duplicated certificate was valid in the CLI, refused on the page.
    from pqdocket import tsa
    rec = stamped()
    token = base64.b64decode(_stamp(rec, "rfc3161")["token"])
    _, s, e = tsa._tlv(token, 0, len(token))
    ci = tsa._kids(token, s, e)
    sd_wrap = tsa._kids(token, ci[1][1], ci[1][2])[0]
    sd = tsa._kids(token, sd_wrap[1], sd_wrap[2])
    certs = tsa._kids(token, sd[3][1], sd[3][2])
    again = token[_start(token, certs[which]):certs[which][2]]
    raw = [token[_start(token, t):t[2]] for t in sd]
    raw[3] = _enc(0xA0, token[sd[3][1]:sd[3][2]] + again)
    bad = _enc(0x30, token[_start(token, ci[0]):ci[0][2]] + _enc(0xA0, _enc(0x30, b"".join(raw))))
    _stamp(rec, "rfc3161")["token"] = base64.b64encode(bad).decode()
    result = R.verify(rec)
    assert not result.ok and "appears twice" in " ".join(result.problems)


def test_pinned_tsa_certificate_is_the_one_freetsa_uses() -> None:
    # If FreeTSA renews its certificate, the real fixtures and new stamps diverge: this pin is why.
    from pqdocket import tsa
    for name in ("stamped.json", "stamped-bitcoin.json"):
        token = base64.b64decode(_stamp(json.loads((FIX / "records" / name).read_text()), "rfc3161")["token"])
        tsa.inspect(token)  # raises if a carried certificate is not pinned
    assert len(tsa.ALLOWED_CERTS) == 2
