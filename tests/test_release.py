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
    subprocess.run("sha256sum ./*.whl ./*.tar.gz release-evidence.json > SHA256SUMS", shell=True, cwd=out, check=True)
    kid = R.load_public(keys)["key_id"]
    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "sign_release.py"), "--dir", str(out),
                           "--keys", str(keys), "--no-stamp", "--expect-key-id", kid],
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return out, kid


def _ok(out: Path, kid: str, **kw: Any) -> Any:
    return verify_release(out, kid, require_stamp=False, **kw)


def test_signed_release_verifies(tmp_path: Path, keys: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out, kid = _release(tmp_path, keys)
    check = _ok(out, kid)
    assert check.ok and [s for _, s in check.files] == ["ok", "ok", "ok", "ok"]
    capsys.readouterr()
    assert main(["verify-release", str(out), "--key-id", kid, "--allow-unstamped"]) == 0
    assert "Valid for 4 of 4 signed files" in capsys.readouterr().out
    assert not verify_release(out, kid).ok  # without the dry-run flag a FreeTSA stamp is required


def test_changed_or_absent_files(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    wheel = next(out.glob("*.whl"))
    wheel.write_bytes(b"wheel bytez")
    check = _ok(out, kid)
    assert not check.ok and ("changed" in dict(check.files).values())
    wheel.unlink()
    (out / "release-evidence.json").unlink()
    assert _ok(out, kid).ok  # only the sdist (and SHA256SUMS) here, and they match
    next(out.glob("*.tar.gz")).unlink()
    assert not _ok(out, kid).ok  # no signed package is here


def test_unsigned_files_in_the_folder_fail(tmp_path: Path, keys: Path) -> None:
    # Review finding: a wheel under an unlisted name sat next to genuine files and verify said Valid.
    out, kid = _release(tmp_path, keys)
    (out / "pqdocket-0.7.1-py3-none-any.whl").write_bytes(b"EVIL")
    check = _ok(out, kid)
    assert not check.ok and ("pqdocket-0.7.1-py3-none-any.whl", "not covered") in check.files
    (out / "pqdocket-0.7.1-py3-none-any.whl").unlink()
    next(out.glob("*.whl")).rename(out / "x.WHL")
    next(out.glob("*.tar.gz")).unlink()
    assert not _ok(out, kid).ok  # only the evidence file matches: not enough


def test_symlinked_file_fails(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    wheel = next(out.glob("*.whl"))
    real = tmp_path / "real.whl"
    wheel.rename(real)
    wheel.symlink_to(real)
    check = _ok(out, kid)
    assert not check.ok and (wheel.name, "symlink") in check.files


def test_version_and_retirement_checks(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    from pqdocket import __version__
    assert _ok(out, kid, version=__version__).ok
    assert not _ok(out, kid, version="0.0.1").ok
    from datetime import UTC, datetime
    assert not _ok(out, kid, signed_before=datetime(2030, 1, 1, tzinfo=UTC)).ok  # no stamp: not shown


def test_sign_release_refuses_another_key(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    (out / SIGNATURE_FILE).unlink()

    def run(key_id: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "sign_release.py"), "--dir", str(out),
                               "--keys", str(keys), "--no-stamp", "--expect-key-id", key_id],
                              capture_output=True, text=True, check=False)

    done = run("0" * 64)
    assert done.returncode == 1 and "not the one in RELEASE-KEY-ID" in done.stderr
    assert not (out / SIGNATURE_FILE).exists()
    # Re-check finding: a file planted after SHA256SUMS was written got signed too.
    (out / "pqdocket-0.7.0-py2.py3-none-any.whl").write_bytes(b"EVIL")
    done = run(kid)
    assert done.returncode == 1 and "exactly the files in SHA256SUMS" in done.stderr
    (out / "pqdocket-0.7.0-py2.py3-none-any.whl").unlink()
    next(out.glob("*.tar.gz")).write_bytes(b"changed after SHA256SUMS")
    done = run(kid)
    assert done.returncode == 1 and not (out / SIGNATURE_FILE).exists()


def test_passphrase_protected_key(tmp_path: Path) -> None:
    folder = tmp_path / "pk"
    R.keygen(folder, "correct horse battery")
    assert R.keys_encrypted(folder)
    assert "ENCRYPTED PRIVATE KEY" in (folder / R.KEY_FILES["ml_dsa_65"]).read_text()
    bundle = R.make_release_bundle("pqdocket", "1.0.0", "a" * 40, [ROOT / "LICENSE"])
    rec = R.sign(bundle, folder, "correct horse battery")
    assert R.verify(rec, kind="release").ok
    with pytest.raises(R.RecordError, match="wrong passphrase"):
        R.sign(bundle, folder, "wrong")


def test_key_id_required_and_pinned(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    assert main(["verify-release", str(out)]) == 2
    assert main(["verify-release", str(out), "--key-id", "0" * 64, "--allow-unstamped"]) == 1
    assert not _ok(out, kid[:32]).ok


def test_release_and_verdicts_never_pass_for_each_other(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    sig = json.loads((out / SIGNATURE_FILE).read_text())
    assert not R.verify(sig).ok  # a release offered as verdicts
    assert main(["verify", str(out / SIGNATURE_FILE)]) == 2
    verdicts = R.sign(R.make_bundle({"verdicts": []}), keys)
    (out / SIGNATURE_FILE).write_text(json.dumps(verdicts))
    assert not _ok(out, kid).ok  # verdicts offered as a release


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
    lambda r: r.update(name="other"),
    lambda r: r["artifacts"][0].update(name="a.whl\n"),
    lambda r: r["artifacts"][0].update(sha256="0" * 64 + "\n"),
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
    assert _ok(out, kid).ok


def test_release_script_refuses_unsigned_publish(tmp_path: Path) -> None:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    script = (ROOT / "scripts" / "release.sh").read_text()
    head = script.split('[ -z "$(git status')[0]  # only the option handling, before any git or build step
    done = subprocess.run(["bash", "-c", head, "release.sh", "--publish"], cwd=ROOT, env=env,
                          capture_output=True, text=True, check=False)
    assert done.returncode == 1 and "refusing to publish an unsigned release" in done.stdout


def test_extra_bundle_fields_refused(keys: Path) -> None:
    bundle = R.make_release_bundle("pqdocket", "1.0.0", "a" * 40, [ROOT / "LICENSE"])
    bundle["note"] = "x"
    with pytest.raises(R.RecordError):
        R.sign(bundle, keys)


def test_folder_under_a_signed_name_fails(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    sdist = next(out.glob("*.tar.gz"))
    sdist.unlink()
    sdist.mkdir()
    (sdist / "setup.py").write_text("evil")
    check = _ok(out, kid)
    assert not check.ok and (sdist.name, "symlink") in check.files


def test_signature_elsewhere_leaves_no_room_for_a_stray_one(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    moved = tmp_path / "sig.json"
    (out / SIGNATURE_FILE).rename(moved)
    assert _ok(out, kid, signature=moved).ok
    (out / SIGNATURE_FILE).write_text('{"evil": 1}')
    assert not _ok(out, kid, signature=moved).ok


def test_signed_before_keeps_the_timezone(tmp_path: Path, keys: Path, monkeypatch: pytest.MonkeyPatch,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    from datetime import UTC, datetime

    out, kid = _release(tmp_path, keys)
    real = R.verify

    def stamped(*a: Any, **k: Any) -> Any:
        v = real(*a, **k)
        v.existed_by.append(("FreeTSA", datetime(2027, 3, 1, 10, 0, tzinfo=UTC)))
        return v

    monkeypatch.setattr("pqdocket.release.verify", stamped)
    assert main(["verify-release", str(out), "--key-id", kid, "--signed-before", "2027-03-01T12:00+05:00"]) == 1
    assert main(["verify-release", str(out), "--key-id", kid, "--signed-before", "2027-03-01T12:00"]) == 0


def test_encrypted_key_uses_scrypt_and_needs_the_passphrase(tmp_path: Path) -> None:
    folder = tmp_path / "pk"
    R.keygen(folder, "a long test passphrase")
    for name in R.KEY_FILES.values():
        out = subprocess.run(["openssl", "asn1parse", "-in", str(folder / name)], capture_output=True, text=True,
                             check=True).stdout
        assert ":scrypt" in out
    bundle = R.make_release_bundle("pqdocket", "1.0.0", "a" * 40, [ROOT / "LICENSE"])
    for wrong in (None, ""):
        with pytest.raises(R.RecordError):
            R.sign(bundle, folder, wrong)


def test_release_script_keeps_work_files_out_of_the_release() -> None:
    # Re-check finding: junit.xml in release-out made every signed release fail its own check.
    script = (ROOT / "scripts" / "release.sh").read_text()
    assert '--junitxml="$work/junit.xml"' in script and '"$out/junit.xml"' not in script
