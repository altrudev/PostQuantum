import base64
import copy
import hashlib
import json
import re
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from pqdocket import record as R
from pqdocket.cli import main

try:
    R.openssl()
    HAVE_OPENSSL = True
except R.RecordError:
    HAVE_OPENSSL = False
RECORD_TAG = re.compile(re.escape(R.RECORD_OPEN) + "(.*?)" + re.escape(R.RECORD_CLOSE), re.DOTALL)
pytestmark = pytest.mark.skipif(not HAVE_OPENSSL, reason="needs OpenSSL 3.5+ with ML-DSA")

ROOT = Path(__file__).resolve().parents[1]
RESULT: dict[str, Any] = {"schema_version": "1.0.0", "target": "/x/app", "signed": False, "signing_note": "",
                          "verdicts": [{"statement": "s", "verdict": "unknown"}], "summary": {"unknown": 1}}


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("keys") / "k"
    R.keygen(folder)
    return folder


@pytest.fixture(scope="module")
def good(keys: Path) -> dict[str, Any]:
    return R.sign(R.make_bundle(RESULT), keys)


def test_keygen_private_files_and_no_overwrite(keys: Path) -> None:
    for name in R.KEY_FILES.values():
        assert stat.S_IMODE((keys / name).stat().st_mode) == 0o600
    assert stat.S_IMODE(keys.stat().st_mode) & 0o077 == 0
    with pytest.raises(R.RecordError, match="never overwrites"):
        R.keygen(keys)


def test_good_record_verifies_and_pins(good: dict[str, Any], keys: Path) -> None:
    kid = R.load_public(keys)["key_id"]
    assert R.verify(good).ok
    assert R.verify(good, R.format_key_id(kid)).ok
    assert not R.verify(good, kid[:32]).ok  # a shortened ID is not accepted as a pin
    pinned = R.verify(good, "0" * 64)
    assert not pinned.ok and "not the key you expected" in pinned.problems[0]
    bundle = json.loads(base64.b64decode(good["bundle"]))
    assert bundle["verdicts"]["signed"] is True


def _tamper(record: dict[str, Any], change: str) -> dict[str, Any]:
    bad = copy.deepcopy(record)
    if change == "bundle":
        data = json.loads(base64.b64decode(bad["bundle"]))
        data["verdicts"]["verdicts"][0]["verdict"] = "verified"
        bad["bundle"] = base64.b64encode(R.canonical(data)).decode()
        bad["sha256"] = hashlib.sha256(base64.b64decode(bad["bundle"])).hexdigest()
    elif change == "created_at":  # backdating without re-signing
        data = json.loads(base64.b64decode(bad["bundle"]))
        data["created_at"] = "2020-01-01T00:00:00+00:00"
        bad["bundle"] = base64.b64encode(R.canonical(data)).decode()
        bad["sha256"] = hashlib.sha256(base64.b64decode(bad["bundle"])).hexdigest()
    elif change in ("ed25519", "ml_dsa_65"):
        raw = bytearray(base64.b64decode(bad["signatures"][change]))
        raw[5] ^= 0x40
        bad["signatures"][change] = base64.b64encode(bytes(raw)).decode()
    elif change == "drop_ml_dsa":
        del bad["signatures"]["ml_dsa_65"]
    elif change == "key_id":
        bad["signer"]["key_id"] = "f" * 64
    elif change == "not_canonical":
        data = json.loads(base64.b64decode(bad["bundle"]))
        bad["bundle"] = base64.b64encode(json.dumps(data, indent=1).encode()).decode()
    return bad


@pytest.mark.parametrize("change", ["bundle", "created_at", "ed25519", "ml_dsa_65", "drop_ml_dsa", "key_id",
                                    "not_canonical"])
def test_every_kind_of_tampering_fails(good: dict[str, Any], change: str) -> None:
    assert not R.verify(_tamper(good, change)).ok


def test_swapped_key_with_other_signer_is_caught(good: dict[str, Any], tmp_path: Path) -> None:
    R.keygen(tmp_path / "other")
    mixed = copy.deepcopy(good)
    mixed["signer"]["ed25519"] = R.load_public(tmp_path / "other")["ed25519"]
    assert not R.verify(mixed).ok


def test_wrong_algorithm_key_refused(good: dict[str, Any]) -> None:
    bad = copy.deepcopy(good)
    bad["signer"]["ed25519"] = base64.b64encode(b"\x30" * 44).decode()
    result = R.verify(bad)
    assert not result.ok and "wrong form" in result.problems[0]


def test_floats_refused() -> None:
    with pytest.raises(R.RecordError, match="integers only"):
        R.canonical({"a": 1.5})


def test_cli_roundtrip_and_no_private_key_in_outputs(tmp_path: Path, keys: Path,
                                                     capsys: pytest.CaptureFixture[str]) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("key = RSA.generate(3072)\n", encoding="utf-8")
    html = proj / "pqdocket-record.html"  # inside the checked folder on purpose
    assert main(["check", str(proj), "--no-save", "--sign", "--keys", str(keys), "--record", str(html)]) == 0
    first = json.loads(html.with_suffix(".json").read_text())
    # A second run must not count the first record as an unreadable file of the project.
    assert main(["check", str(proj), "--no-save", "--sign", "--keys", str(keys), "--record", str(html)]) == 0
    second = json.loads(base64.b64decode(json.loads(html.with_suffix(".json").read_text())["bundle"]))
    assert second["verdicts"]["inputs"]["files_not_scanned"] == \
        json.loads(base64.b64decode(first["bundle"]))["verdicts"]["inputs"]["files_not_scanned"]
    capsys.readouterr()
    kid = R.load_public(keys)["key_id"]
    assert main(["verify", str(html), "--key-id", kid]) == 0
    out = capsys.readouterr().out
    assert "exactly what this pqdocket makes" in out and "Valid" in out and "Signed verdicts" in out
    page = html.read_text()
    for name in R.KEY_FILES.values():
        secret = "".join((keys / name).read_text().splitlines()[1:-1])
        assert secret[:40] not in page and secret[:40] not in out


def test_edited_page_fails(tmp_path: Path, good: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    page = tmp_path / "r.html"
    page.write_text(R.render_html(good).replace("Don't trust this record", "All good"), encoding="utf-8")
    assert main(["verify", str(page)]) == 1
    out = capsys.readouterr().out
    assert "NOT VALID AS A PAGE" in out and "Signed verdicts" in out


def test_comment_hidden_checker_fails(tmp_path: Path, good: dict[str, Any]) -> None:
    # Review finding: hide the real checker in a comment, add a forged one after it.
    html = R.render_html(good)
    m = R.VERIFIER_TAG.search(html)
    assert m
    forged = html[:m.start()] + "<!--" + m.group(0) + "-->" + m.group(0).replace(
        "renderBundle(kindOk ? bundle : {})", "renderBundle(FORGED)") + html[m.end():]
    page = tmp_path / "attack.html"
    page.write_text(forged, encoding="utf-8")
    assert main(["verify", str(page), "--key-id", good["signer"]["key_id"]]) == 1


def test_hidden_record_tag_fails(tmp_path: Path, good: dict[str, Any], keys: Path) -> None:
    html = R.render_html(good)
    m = RECORD_TAG.search(html)
    assert m
    page = tmp_path / "attack.html"
    page.write_text(html[:m.start()] + "<!--" + m.group(0) + "-->" + m.group(0) + html[m.end():], encoding="utf-8")
    assert main(["verify", str(page)]) == 1


def test_json_html_polyglot_is_not_a_record(tmp_path: Path, good: dict[str, Any]) -> None:
    # Review finding: a .html that is really JSON with a script in an extra field.
    page = tmp_path / "attack.html"
    page.write_text(json.dumps({"!": "<script>alert(1)</script>", **good}), encoding="utf-8")
    assert main(["verify", str(page)]) == 2  # no record tag: refused outright
    as_json = tmp_path / "attack.json"
    as_json.write_text(json.dumps({"!": "<script>alert(1)</script>", **good}), encoding="utf-8")
    assert main(["verify", str(as_json)]) == 1  # unknown field: format check fails
    other = tmp_path / "attack.txt"
    other.write_text(json.dumps(good), encoding="utf-8")
    assert main(["verify", str(other)]) == 2


IDENTITY = bytes.fromhex("01" + "00" * 31)
ORDER2 = (2**255 - 20).to_bytes(32, "little")
NONCANONICAL = (2**255 - 19 + 1).to_bytes(32, "little")


@pytest.mark.parametrize("point", [IDENTITY, ORDER2, NONCANONICAL], ids=["identity", "order2", "y>=p"])
def test_weak_ed25519_keys_refused(good: dict[str, Any], point: bytes) -> None:
    # Review finding: a small-order key makes a trivial Ed25519 "signature" verify for anything.
    bad = copy.deepcopy(good)
    prefix = R.SPKI_PREFIX["ed25519"][0]
    bad["signer"]["ed25519"] = base64.b64encode(prefix + point).decode()
    bad["signatures"]["ed25519"] = base64.b64encode(IDENTITY + b"\x00" * 32).decode()
    ed = base64.b64decode(bad["signer"]["ed25519"])
    bad["signer"]["key_id"] = R.key_id(ed, base64.b64decode(bad["signer"]["ml_dsa_65"]))
    result = R.verify(bad)
    assert not result.ok and "weak" in result.problems[0]


def test_stamps_and_extra_fields_refused(good: dict[str, Any]) -> None:
    stamped = copy.deepcopy(good)
    stamped["stamps"] = [{"tsa": "https://freetsa.org", "time": "2024-01-01T00:00:00Z", "token": "AAAA"}]
    assert "time stamp" in R.verify(stamped).problems[0]
    fake = copy.deepcopy(good)
    fake["stamps"] = [{"type": "rfc3161", "authority": "freetsa.org", "token": "AAAA"}]
    assert not R.verify(fake).ok
    noted = copy.deepcopy(good)
    noted["note"] = "<!--<script>"
    assert not R.verify(noted).ok
    typed = copy.deepcopy(good)
    typed["version"] = True
    assert not R.verify(typed).ok
    for field_name in ("signer", "signatures"):
        broken = copy.deepcopy(good)
        broken[field_name] = ["x"]
        assert not R.verify(broken).ok  # no traceback


def _sign_raw(data: bytes, keys: Path) -> dict[str, Any]:
    """Sign arbitrary bundle bytes (bypassing canonical()) to test what verifiers accept."""
    digest = hashlib.sha256(data).hexdigest()
    msg = keys.parent / "m"
    msg.write_bytes(R.message(digest))
    sigs = {}
    for alg, name in R.KEY_FILES.items():
        out = keys.parent / f"{alg}.sig"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(keys / name), "-rawin", "-in", str(msg),
                        "-out", str(out)], check=True)
        sigs[alg] = base64.b64encode(out.read_bytes()).decode()
    public = R.load_public(keys)
    return {"format": R.RECORD_FORMAT, "version": 1, "bundle": base64.b64encode(data).decode(), "sha256": digest,
            "signer": public, "signatures": sigs, "stamps": []}


@pytest.mark.parametrize("data", [b'{"a":1,"a":2}', b'{"b":1,"a":2}', b'{"a": 1}', b'{"a":1.5}',
                                  b'{"a":9007199254740993}', '{"\u00e9":1}'.encode(), b'{"a":"\\ud800"}',
                                  b"[1,2]", b'"x"', b'{"a":true}', b"[" * 70 + b"]" * 70])
def test_non_canonical_signed_bundles_refused(keys: Path, data: bytes) -> None:
    assert not R.verify(_sign_raw(data, keys)).ok


def test_deep_nesting_is_handled(tmp_path: Path, keys: Path) -> None:
    assert not R.verify(_sign_raw(b"[" * 100000 + b"]" * 100000, keys)).ok
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    assert main(["verify", str(deep)]) == 2


def test_record_never_overwrites_other_files(tmp_path: Path, good: dict[str, Any]) -> None:
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    with pytest.raises(R.RecordError, match="not a pqdocket record"):
        R.write_record(good, tmp_path / "package.html")
    assert (tmp_path / "package.json").read_text() == '{"name": "app"}'
    R.write_record(good, tmp_path / "rec.html")
    R.write_record(good, tmp_path / "rec.html")  # replacing an earlier record is fine
    older = (tmp_path / "rec.html").read_text().replace("made with pqdocket", "made with old pqdocket")
    (tmp_path / "rec.html").write_text(older)
    R.write_record(good, tmp_path / "rec.html")  # so is a page made by another version


def test_keygen_failure_leaves_nothing(tmp_path: Path) -> None:
    wrapper = tmp_path / "openssl"
    wrapper.write_text('#!/bin/sh\ncase "$*" in *genpkey*ML-DSA*) exit 1;; esac\nexec openssl "$@"\n')
    wrapper.chmod(0o755)
    folder = tmp_path / "keys"
    import os
    old = os.environ.get("PQDOCKET_OPENSSL")
    os.environ["PQDOCKET_OPENSSL"] = str(wrapper)
    try:
        with pytest.raises(R.RecordError):
            R.keygen(folder)
    finally:
        if old is None:
            del os.environ["PQDOCKET_OPENSSL"]
        else:
            os.environ["PQDOCKET_OPENSSL"] = old
    assert list(folder.iterdir()) == []
    R.keygen(folder)  # and a retry works


def test_keygen_refuses_shared_folder(tmp_path: Path) -> None:
    folder = tmp_path / "open"
    folder.mkdir()
    folder.chmod(0o777)
    with pytest.raises(R.RecordError, match="other users"):
        R.keygen(folder)


def test_empty_key_id_refused(tmp_path: Path, good: dict[str, Any]) -> None:
    rec = tmp_path / "r.json"
    rec.write_text(json.dumps(good), encoding="utf-8")
    assert main(["verify", str(rec), "--key-id", ""]) == 2


def test_saved_records_are_not_project_evidence(tmp_path: Path, good: dict[str, Any]) -> None:
    # Re-review finding: a committed record's ML-DSA fields counted as the project's PQC signing.
    from pqdocket.evidence import gather
    R.write_record(good, tmp_path / "rec.html")
    ctx = gather(tmp_path, [], set())
    assert ctx.report.summary.files_scanned == 0
    assert {p.name for p in ctx.excluded} == {"rec.html", "rec.json"}


def test_crlf_page_copy_is_not_exact(tmp_path: Path, good: dict[str, Any]) -> None:
    page = tmp_path / "r.html"
    page.write_bytes(R.render_html(good).replace("\n", "\r\n").encode())
    assert R.load_record(page).page != "exact"


def test_marker_fields_do_not_hide_project_files(tmp_path: Path) -> None:
    # Review finding: a project file claiming to be a pqdocket record was left out of the scan.
    from pqdocket.evidence import gather
    (tmp_path / "tls.json").write_text(json.dumps({"format": "pqdocket-record", "kex": "ECDH"}), encoding="utf-8")
    ctx = gather(tmp_path, [], set())
    assert ctx.report.summary.files_scanned == 1


def test_page_escapes_script_end_and_sets_csp(tmp_path: Path, keys: Path) -> None:
    result = copy.deepcopy(RESULT)
    result["verdicts"][0]["statement"] = "</script><script>alert(1)</script>"
    page = R.render_html(R.sign(R.make_bundle(result), keys))
    assert page.count("</script>") == 2  # only the record and checker tags
    m = RECORD_TAG.search(page)
    assert m and "<" not in m.group(1) and ">" not in m.group(1)
    assert re.search(r"default-src 'none'; script-src 'sha256-[A-Za-z0-9+/=]+'", page)
    assert "'unsafe-eval'" not in page and "'unsafe-inline'" not in page
    ours = (ROOT / "src" / "pqdocket" / "web" / "verify.js").read_text()
    assert "innerHTML" not in ours and "eval(" not in ours and "insertAdjacentHTML" not in ours


def test_openssl_only_recipe_in_docs(tmp_path: Path, good: dict[str, Any]) -> None:
    (tmp_path / "pqdocket-record.json").write_text(json.dumps(good), encoding="utf-8")
    doc = (ROOT / "docs" / "VERIFY.md").read_text()
    recipe = re.search(r"## 3\. OpenSSL only.*?```bash\n(.*?)```", doc, re.DOTALL)
    assert recipe
    done = subprocess.run(["bash", "-c", recipe.group(1)], cwd=tmp_path, capture_output=True, text=True,
                          timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    assert done.stdout.count("Signature Verified Successfully") == 2
    assert R.format_key_id(good["signer"]["key_id"]) in done.stdout


def test_noble_bundle_matches_audited_sources() -> None:
    done = subprocess.run(["python3", str(ROOT / "scripts" / "bundle_js.py"), "--check"],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr


def test_openssl_only_recipe_with_time_stamps(tmp_path: Path) -> None:
    rec = (ROOT / "tests" / "fixtures" / "records" / "stamped-bitcoin.json").read_text()
    (tmp_path / "pqdocket-record.json").write_text(rec, encoding="utf-8")
    doc = (ROOT / "docs" / "VERIFY.md").read_text()
    recipe = re.search(r"## 3\. OpenSSL only.*?```bash\n(.*?)```", doc, re.DOTALL)
    ts = re.search(r"### Time stamps.*?```bash\n(.*?)```", doc, re.DOTALL)
    assert recipe and ts
    (tmp_path / "cacert.pem").write_text((ROOT / "src" / "pqdocket" / "data" / "freetsa-root.pem").read_text())
    done = subprocess.run(["bash", "-c", recipe.group(1) + "\n" + ts.group(1)], cwd=tmp_path, capture_output=True,
                          text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    assert done.stdout.count("Signature Verified Successfully") == 2
    assert "Verification: OK" in done.stdout and "Time stamp: Dec 15 19:27:36" in done.stdout
    assert (tmp_path / "record.ots").exists()
