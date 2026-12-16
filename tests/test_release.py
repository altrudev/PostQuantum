import base64
import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pqdocket import record as R
from pqdocket.cli import main
from pqdocket.release import SIGNATURE_FILE, verify_release

try:
    R.openssl()
    HAVE_OPENSSL = True
except R.RecordError:
    HAVE_OPENSSL = False
pytestmark = pytest.mark.skipif(not HAVE_OPENSSL, reason="needs OpenSSL 3.5+ with ML-DSA")
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    from pqdocket import net, ots, tsa

    def refuse(*args: object, **kwargs: object) -> tuple[int, bytes]:
        raise net.NetError("network disabled in tests")

    monkeypatch.setattr(ots, "http", refuse)
    monkeypatch.setattr(tsa, "http", refuse)


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("relkeys") / "k"
    R.keygen(folder)
    return folder


def _release(tmp_path: Path, keys: Path) -> tuple[Path, str]:
    out = tmp_path / "out"
    out.mkdir()
    from pqdocket import __version__
    (out / f"pqdocket-{__version__}-py3-none-any.whl").write_bytes(b"wheel bytes")
    (out / f"pqdocket-{__version__}.tar.gz").write_bytes(b"sdist bytes")
    (out / "release-evidence.json").write_text('{"x": 1}\n')
    (out / "SHA256SUMS").write_text("not signed itself\n")
    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "sign_release.py"), "--dir", str(out),
                           "--keys", str(keys), "--no-stamp"], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return out, R.load_public(keys)["key_id"]


def test_signed_release_verifies(tmp_path: Path, keys: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out, kid = _release(tmp_path, keys)
    check = verify_release(out, kid)
    assert check.ok and [s for _, s in check.files] == ["ok", "ok", "ok"]
    capsys.readouterr()
    assert main(["verify-release", str(out), "--key-id", kid]) == 0
    assert "Valid: pqdocket" in capsys.readouterr().out


def test_changed_or_absent_files(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    wheel = next(out.glob("*.whl"))
    wheel.write_bytes(b"wheel bytez")
    check = verify_release(out, kid)
    assert not check.ok and ("changed" in dict(check.files).values())
    wheel.unlink()
    (out / "release-evidence.json").unlink()
    check = verify_release(out, kid)
    assert check.ok  # only the sdist is here, and it matches
    next(out.glob("*.tar.gz")).unlink()
    assert not verify_release(out, kid).ok  # nothing signed is here


def test_key_id_required_and_pinned(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    assert main(["verify-release", str(out)]) == 2
    assert main(["verify-release", str(out), "--key-id", "0" * 64]) == 1
    assert not verify_release(out, kid[:32]).ok


def test_release_and_verdicts_never_pass_for_each_other(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    sig = json.loads((out / SIGNATURE_FILE).read_text())
    assert not R.verify(sig).ok  # a release offered as verdicts
    assert main(["verify", str(out / SIGNATURE_FILE)]) == 2
    verdicts = R.sign(R.make_bundle({"verdicts": []}), keys)
    (out / SIGNATURE_FILE).write_text(json.dumps(verdicts))
    assert not verify_release(out, kid).ok  # verdicts offered as a release


@pytest.mark.parametrize("change", [
    lambda r: r.update(commit="abc"),
    lambda r: r.update(commit="A" * 40),
    lambda r: r.update(tag="v9.9.9"),
    lambda r: r["artifacts"].append(copy.deepcopy(r["artifacts"][0])),
    lambda r: r["artifacts"][0].update(name="../evil"),
    lambda r: r["artifacts"][0].update(bytes=-1),
    lambda r: r["artifacts"][0].update(sha256="X" * 64),
    lambda r: r.update(extra=1),
    lambda r: r.update(artifacts=[]),
])
def test_bad_release_bundles_refused(keys: Path, change: Any) -> None:
    bundle = R.make_release_bundle("pqdocket", "1.0.0", "a" * 40, [ROOT / "LICENSE"])
    change(bundle["release"])
    data = R.canonical(bundle)
    # Sign the bad bundle directly (sign() itself would refuse it).
    import hashlib
    digest = hashlib.sha256(data).hexdigest()
    rec = {"format": R.RECORD_FORMAT, "version": 1, "bundle": base64.b64encode(data).decode(), "sha256": digest,
           "signer": R.load_public(keys), "signatures": {}, "stamps": []}
    msg = keys.parent / "msg"
    msg.write_bytes(R.message(digest))
    for alg, name in R.KEY_FILES.items():
        sig = keys.parent / f"{alg}.sig"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(keys / name), "-rawin", "-in", str(msg),
                        "-out", str(sig)], check=True, capture_output=True)
        rec["signatures"][alg] = base64.b64encode(sig.read_bytes()).decode()
    result = R.verify(rec, kind="release")
    assert not result.ok and any("Contents" in p for p in result.problems)


def test_stamp_updates_only_the_json(tmp_path: Path, keys: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out, kid = _release(tmp_path, keys)
    assert main(["stamp", str(out / SIGNATURE_FILE)]) == 0
    assert "not stamped" in capsys.readouterr().out  # network is off in tests
    assert not (out / "release-signature.html").exists()
    assert verify_release(out, kid).ok


def test_release_script_refuses_unsigned_publish(tmp_path: Path) -> None:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    script = (ROOT / "scripts" / "release.sh").read_text()
    head = script.split('[ -z "$(git status')[0]  # only the option handling, before any git or build step
    done = subprocess.run(["bash", "-c", head, "release.sh", "--publish"], cwd=ROOT, env=env,
                          capture_output=True, text=True, check=False)
    assert done.returncode == 1 and "refusing to publish an unsigned release" in done.stdout
