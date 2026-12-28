import base64
import copy
import importlib.util
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from pqdocket import record as R
from pqdocket.cli import _verify_release, main
from pqdocket.release import SIGNATURE_FILE, verify_release

try:
    R.openssl()
    HAVE_OPENSSL = True
except R.RecordError:
    HAVE_OPENSSL = False
pytestmark = pytest.mark.skipif(not HAVE_OPENSSL, reason="needs OpenSSL 3.5+ with ML-DSA")
ROOT = Path(__file__).resolve().parents[1]
PASS = "a long test passphrase"


def _script(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SR = _script("sign_release")


def _git_repo(path: Path) -> tuple[Path, str]:
    """A throwaway repository with one commit, standing in for the pqdocket checkout."""
    path.mkdir(parents=True)
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    subprocess.run([*git, "init", "-q"], cwd=path, check=True)
    (path / "a.txt").write_text("a\n")
    subprocess.run([*git, "add", "a.txt"], cwd=path, check=True)
    subprocess.run([*git, "commit", "-q", "-m", "one"], cwd=path, check=True)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=path, capture_output=True, text=True, check=True)
    return path, head.stdout.strip()


def _sign(out: Path, keys: Path, key_id: str, repo: tuple[Path, str], *extra: str,
          agents: Any = list, ask: Any = lambda k: PASS) -> int:
    path, head = repo
    return int(SR.main(["--dir", str(out), "--keys", str(keys), "--no-stamp", "--expect-key-id", key_id,
                        "--commit", head, *extra], ask=ask, agents=agents, repo=path))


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
    R.keygen(folder, PASS)
    return folder


@pytest.fixture(scope="module")
def repo(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:
    return _git_repo(tmp_path_factory.mktemp("repo") / "r")


_REPO: tuple[Path, str] | None = None


@pytest.fixture(autouse=True)
def _shared_repo(repo: tuple[Path, str]) -> None:
    global _REPO
    _REPO = repo


def _release(tmp_path: Path, keys: Path) -> tuple[Path, str]:
    out = tmp_path / "out"
    out.mkdir()
    from pqdocket import __version__
    (out / f"pqdocket-{__version__}-py3-none-any.whl").write_bytes(b"wheel bytes")
    (out / f"pqdocket-{__version__}.tar.gz").write_bytes(b"sdist bytes")
    (out / "release-evidence.json").write_text('{"x": 1}\n')
    subprocess.run("sha256sum ./*.whl ./*.tar.gz release-evidence.json > SHA256SUMS", shell=True, cwd=out, check=True)
    kid = R.load_public(keys)["key_id"]
    assert _REPO is not None
    assert _sign(out, keys, kid, _REPO) == 0
    return out, kid


def _ok(out: Path, kid: str, **kw: Any) -> Any:
    return verify_release(out, kid, require_stamp=False, **kw)


def test_signed_release_verifies(tmp_path: Path, keys: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out, kid = _release(tmp_path, keys)
    check = _ok(out, kid)
    assert check.ok and [s for _, s in check.files] == ["ok", "ok", "ok", "ok"]
    capsys.readouterr()
    assert _verify_release(out, kid, False, None, allow_unstamped=True) == 0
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


def test_sign_release_refuses_another_key(tmp_path: Path, keys: Path, repo: tuple[Path, str],
                                         capsys: pytest.CaptureFixture[str]) -> None:
    out, kid = _release(tmp_path, keys)
    (out / SIGNATURE_FILE).unlink()
    capsys.readouterr()
    assert _sign(out, keys, "0" * 64, repo) == 1
    assert "not the one in RELEASE-KEY-ID" in capsys.readouterr().err
    assert not (out / SIGNATURE_FILE).exists()
    # Re-check finding: a file planted after SHA256SUMS was written got signed too.
    (out / "pqdocket-0.7.0-py2.py3-none-any.whl").write_bytes(b"EVIL")
    assert _sign(out, keys, kid, repo) == 1
    assert "exactly the files in SHA256SUMS" in capsys.readouterr().err
    (out / "pqdocket-0.7.0-py2.py3-none-any.whl").unlink()
    next(out.glob("*.tar.gz")).write_bytes(b"changed after SHA256SUMS")
    assert _sign(out, keys, kid, repo) == 1 and not (out / SIGNATURE_FILE).exists()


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
    assert _verify_release(out, "0" * 64, False, None, allow_unstamped=True) == 1
    assert not _ok(out, kid[:32]).ok


def test_release_and_verdicts_never_pass_for_each_other(tmp_path: Path, keys: Path) -> None:
    out, kid = _release(tmp_path, keys)
    sig = json.loads((out / SIGNATURE_FILE).read_text())
    assert not R.verify(sig).ok  # a release offered as verdicts
    assert main(["verify", str(out / SIGNATURE_FILE)]) == 2
    verdicts = R.sign(R.make_bundle({"verdicts": []}), keys, PASS)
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
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(keys / name), "-passin", f"pass:{PASS}",
                        "-rawin", "-in", str(msg), "-out", str(sig)], check=True, capture_output=True)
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
        R.sign(bundle, keys, PASS)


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


# --- 2026-12-20 DDC Radial audit findings (PQ-01..PQ-04, PQ-07) ---

def _release_files(tmp_path: Path) -> Path:
    out = tmp_path / "out"
    out.mkdir()
    from pqdocket import __version__
    (out / f"pqdocket-{__version__}-py3-none-any.whl").write_bytes(b"wheel bytes")
    (out / f"pqdocket-{__version__}.tar.gz").write_bytes(b"sdist bytes")
    (out / "release-evidence.json").write_text('{"x": 1}\n')
    subprocess.run("sha256sum ./*.whl ./*.tar.gz release-evidence.json > SHA256SUMS", shell=True, cwd=out, check=True)
    return out


def test_pq01_release_script_refuses_untracked_files_and_builds_from_the_commit(tmp_path: Path) -> None:
    # PQ-01: an untracked file passed the clean check and was packed into the wheel and sdist.
    script = (ROOT / "scripts" / "release.sh").read_text()
    assert "--untracked-files=no" not in script
    assert 'git archive "$commit"' in script and '$py -m build -q "$work/tree"' in script
    guard = script[script.index('[ -z "$(git status'):script.index("branch=$(git")]
    path, _ = _git_repo(tmp_path / "r")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    assert subprocess.run(["bash", "-c", guard], check=False, cwd=path, env=env, capture_output=True).returncode == 0
    (path / "planted.py").write_text("print('not in any commit')\n")
    done = subprocess.run(["bash", "-c", guard], check=False, cwd=path, env=env, capture_output=True, text=True)
    assert done.returncode == 1 and "untracked" in done.stdout and "planted.py" in done.stdout


def test_pq01_pq04_sign_release_needs_the_built_commit_and_a_clean_repo(tmp_path: Path, keys: Path,
                                                                       capsys: pytest.CaptureFixture[str]) -> None:
    out = _release_files(tmp_path)
    kid = R.load_public(keys)["key_id"]
    path, head = _git_repo(tmp_path / "r")
    (path / "untracked.py").write_text("x = 1\n")
    assert _sign(out, keys, kid, (path, head)) == 1
    assert "untracked.py" in capsys.readouterr().err and not (out / SIGNATURE_FILE).exists()
    (path / "untracked.py").unlink()
    (path / "a.txt").write_text("changed\n")
    assert _sign(out, keys, kid, (path, head)) == 1 and "changes" in capsys.readouterr().err
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                    "commit", "-q", "-am", "two"], cwd=path, check=True)
    assert _sign(out, keys, kid, (path, head)) == 1  # HEAD moved after the build
    assert "HEAD moved" in capsys.readouterr().err and not (out / SIGNATURE_FILE).exists()
    assert _sign(out, keys, kid, (path, "abc")) == 1 and "not a full commit hash" in capsys.readouterr().err
    new = subprocess.run(["git", "rev-parse", "HEAD"], cwd=path, capture_output=True, text=True, check=True).stdout.strip()
    assert _sign(out, keys, kid, (path, new)) == 0
    sig = json.loads((out / SIGNATURE_FILE).read_text())
    assert json.loads(base64.b64decode(sig["bundle"]))["release"]["commit"] == new
    script = (ROOT / "scripts" / "release.sh").read_text()
    assert '--commit "$commit"' in script and 'git tag -a "$tag" "$commit"' in script
    assert script.count('"$(git rev-parse HEAD)" = "$commit"') == 1  # re-checked before tagging


def test_pq02_agent_sessions_block_signing(tmp_path: Path, keys: Path, repo: tuple[Path, str],
                                         capsys: pytest.CaptureFixture[str]) -> None:
    out = _release_files(tmp_path)
    kid = R.load_public(keys)["key_id"]
    asked: list[Path] = []
    assert _sign(out, keys, kid, repo, agents=lambda: ["7158 altru-remote-agent"],
                 ask=lambda k: asked.append(k) or PASS) == 1
    assert "altru-remote-agent" in capsys.readouterr().err
    assert not asked and not (out / SIGNATURE_FILE).exists()  # refused before the passphrase is asked
    path, head = repo
    assert SR.main(["--preflight", "--commit", head], agents=lambda: ["1 claude"], repo=path) == 1
    assert SR.main(["--preflight", "--commit", head], agents=list, repo=path) == 0
    assert "--preflight" in (ROOT / "scripts" / "release.sh").read_text()


def test_pq02_running_agents_reads_the_process_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proc = tmp_path / "proc"
    for pid, argv in {"7158": b"/usr/local/bin/altru-remote-agent\0",
                      "1580077": b"/home/u/.local/share/lullwire-0.4.5/lullwire\0tool\0serve\0--\0x\0",
                      "6091": b"/x/.venv/bin/python\0/x/Frequency-Commander/mcp_bridge\0",
                      "6092": b"node\0/usr/lib/node_modules/.bin/codex\0--full-auto\0",
                      "500": b"/usr/bin/vim\0notes-about-claude.txt\0",
                      "501": b"/opt/tool/custom-agentd\0"}.items():
        (proc / pid).mkdir(parents=True)
        (proc / pid / "cmdline").write_bytes(argv)
    (proc / "self").mkdir()
    found = SR.running_agents(proc)
    assert [f.split()[0] for f in found] == ["1580077", "6091", "6092", "7158"]  # vim is not an agent
    monkeypatch.setenv("PQDOCKET_AGENT_PATTERNS", "custom-agentd")
    assert "501" in [f.split()[0] for f in SR.running_agents(proc)]
    with pytest.raises(R.RecordError, match="no /proc"):
        SR.running_agents(tmp_path / "missing")  # can't look: fail closed


def test_pq03_release_key_must_be_passphrase_protected(tmp_path: Path, repo: tuple[Path, str],
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    out = _release_files(tmp_path)
    plain = tmp_path / "plain"
    R.keygen(plain)
    assert not R.keys_fully_encrypted(plain)
    assert _sign(out, plain, R.load_public(plain)["key_id"], repo, ask=lambda k: None) == 1
    assert "passphrase-protected" in capsys.readouterr().err and not (out / SIGNATURE_FILE).exists()
    half = tmp_path / "half"
    R.keygen(half, PASS)
    ed = half / R.KEY_FILES["ed25519"]
    plain_ed = subprocess.run(["openssl", "pkey", "-in", str(ed), "-passin", f"pass:{PASS}"], capture_output=True,
                              check=True).stdout
    ed.write_bytes(plain_ed)  # one key file left unprotected
    assert R.keys_encrypted(half) and not R.keys_fully_encrypted(half)
    assert _sign(out, half, R.load_public(half)["key_id"], repo) == 1


def test_pq07_public_cli_has_no_unstamped_switch(tmp_path: Path, keys: Path,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    out, kid = _release(tmp_path, keys)
    with pytest.raises(SystemExit):
        main(["verify-release", str(out), "--key-id", kid, "--allow-unstamped"])
    assert main(["verify-release", str(out), "--key-id", kid]) == 1  # undated: refused
    from pqdocket import __version__
    dry = _script("verify_dry_run")
    capsys.readouterr()
    assert dry.main([str(out), "--key-id", kid, "--version", __version__]) == 0
    assert "DRY RUN" in capsys.readouterr().out
    script = (ROOT / "scripts" / "release.sh").read_text()
    assert "--allow-unstamped" not in script and "scripts/verify_dry_run.py" in script
