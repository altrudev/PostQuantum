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
    pinned = R.verify(good, "0" * 32)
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
        bad["signer"]["key_id"] = "f" * 32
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
    assert "same code as this pqdocket" in out and "Valid" in out
    page = html.read_text()
    for name in R.KEY_FILES.values():
        secret = "".join((keys / name).read_text().splitlines()[1:-1])
        assert secret[:40] not in page and secret[:40] not in out


def test_edited_page_checker_is_reported(tmp_path: Path, good: dict[str, Any],
                                         capsys: pytest.CaptureFixture[str]) -> None:
    page = tmp_path / "r.html"
    page.write_text(R.render_html(good).replace("Don't trust this record", "All good"), encoding="utf-8")
    assert main(["verify", str(page)]) == 0  # the signed data is still fine...
    assert "differs from this pqdocket's" in capsys.readouterr().out  # ...but the page was edited


def test_page_escapes_script_end_and_sets_csp(tmp_path: Path, keys: Path) -> None:
    result = copy.deepcopy(RESULT)
    result["verdicts"][0]["statement"] = "</script><script>alert(1)</script>"
    page = R.render_html(R.sign(R.make_bundle(result), keys))
    assert page.count("</script>") == 2  # only the record and checker tags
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
    done = subprocess.run(["python3", str(ROOT / "scripts" / "bundle_noble.py"), "--check"],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
