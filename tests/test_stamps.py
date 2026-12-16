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
    assert result.existed_by[0][1].isoformat() == "2026-12-15T19:27:36+00:00"
    assert any("waiting" in note for _, note in result.notes)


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
    assert offline.ok and any("block 912095" in n for _, n in offline.notes)
    online = R.verify(rec, online=True, header_for=lambda h: header)
    assert online.ok and [n for n, _ in online.existed_by] == ["FreeTSA", "Bitcoin"]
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
    assert offline.ok and any("block 980319" in n for _, n in offline.notes)
    online = R.verify(rec, online=True, header_for=_real_header)
    assert online.ok, online.problems
    assert [(n, t.isoformat()) for n, t in online.existed_by] == [
        ("FreeTSA", "2026-12-15T19:27:36+00:00"), ("Bitcoin", "2026-12-15T20:03:13+00:00")]
    # The pending copy of the same record and the completed one carry the same signed bundle.
    assert rec["bundle"] == stamped()["bundle"]
