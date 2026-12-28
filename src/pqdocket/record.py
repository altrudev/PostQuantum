# SPDX-License-Identifier: Apache-2.0
"""Signed evidence records (R4).

A record is a content-hashed bundle of `pqdocket check` verdicts, signed with the operator's own
hybrid key: Ed25519 and ML-DSA-65 both sign the same message, and both must verify. Signing and
command-line verification use the `openssl` program (3.5 or later, which has ML-DSA), so pqdocket
keeps no Python dependencies. The HTML form checks itself in a browser (see web/verify.js).

Signed message: b"pqdocket-record-v1\\n" + lowercase hex SHA-256 of the canonical bundle bytes.
Canonical bundle: JSON, keys sorted, no spaces, UTF-8, no floats, no NaN.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

from . import __version__, ots, tsa
from .models import utc_now
from .net import NetError

RECORD_FORMAT = "pqdocket-record"
RECORD_VERSION = 1
DOMAIN = b"pqdocket-record-v1\n"
STAMP_DOMAIN = b"pqdocket-stamp-v1\n"
KEY_DOMAIN = b"pqdocket-key-v1\n"
# Fixed SubjectPublicKeyInfo prefixes: an Ed25519 or ML-DSA-65 public key is exactly this
# prefix followed by the raw key, so a key of any other algorithm or size is refused outright.
SPKI_PREFIX = {
    "ed25519": (bytes.fromhex("302a300506032b6570032100"), 32),
    "ml_dsa_65": (bytes.fromhex("308207b2300b0609608648016503040312038207a100"), 1952),
}
SIG_LENGTH = {"ed25519": 64, "ml_dsa_65": 3309}
OPENSSL_ALG = {"ed25519": "ED25519", "ml_dsa_65": "ML-DSA-65"}
NAMES = {"ed25519": "Ed25519", "ml_dsa_65": "ML-DSA-65"}
KEY_FILES = {"ed25519": "signing-ed25519.pem", "ml_dsa_65": "signing-ml-dsa-65.pem"}
PUBLIC_FILE = "public-key.json"
MAX_RECORD_BYTES = 20_000_000
MAX_SAFE_INT = 2**53 - 1  # larger integers would read differently in the browser's JSON
RECORD_OPEN, RECORD_CLOSE = '<script type="application/json" id="pqdocket-record">', "</script>"
VERIFIER_TAG = re.compile(r'<script id="pqdocket-verifier">(.*?)</script>', re.DOTALL)
HEX64 = re.compile(r"^[0-9a-f]{64}$")
# Ed25519 public keys of small order (any signature "verifies" for them): y-coordinates of the
# identity, order-2, order-4 and the two order-8 points. Checked with the sign bit cleared.
ED25519_P = 2**255 - 19
SMALL_ORDER_Y = {0, 1, ED25519_P - 1,
                 int.from_bytes(bytes.fromhex(
                     "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little"),
                 int.from_bytes(bytes.fromhex(
                     "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), "little")}


class RecordError(ValueError):
    pass


# ---------------------------------------------------------------- openssl

def openssl() -> str:
    """Path of an openssl that can do ML-DSA-65, or RecordError explaining what is missing."""
    exe = os.environ.get("PQDOCKET_OPENSSL") or shutil.which("openssl")
    if not exe:
        raise RecordError("openssl not found; signing and verifying need OpenSSL 3.5 or later")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            env = tsa.clean_env(Path(tmp))
            out = subprocess.run([exe, "list", "-signature-algorithms"], capture_output=True, text=True,
                                 env=env, timeout=30, check=True).stdout
            version = subprocess.run([exe, "version"], capture_output=True, text=True, env=env, timeout=30,
                                     check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise RecordError(f"could not run {exe}: {exc}") from exc
    if "ML-DSA-65" not in out:
        raise RecordError(f"{version} has no ML-DSA-65; OpenSSL 3.5 or later is needed")
    return exe


def _run_with_pass_fd(args: list[str], data: bytes, passphrase: str) -> subprocess.CompletedProcess[bytes]:
    """openssl with `data` on stdin and the passphrase on a separate pipe (-passout fd:N)."""
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, passphrase.encode() + b"\n")
        os.close(write_fd)
        write_fd = -1
        with tempfile.TemporaryDirectory() as t:
            return subprocess.run([*args, "-passout", f"fd:{read_fd}"], input=data, capture_output=True,
                                  timeout=60, check=False, pass_fds=(read_fd,), env=tsa.clean_env(Path(t)))
    except (OSError, subprocess.SubprocessError) as exc:
        raise RecordError(f"key encryption failed: {exc}") from exc
    finally:
        os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)


def _run(args: list[str], what: str, passphrase: str | None = None) -> subprocess.CompletedProcess[bytes]:
    """Run openssl. A passphrase goes to it on stdin, never on the command line or in the environment."""
    try:
        with tempfile.TemporaryDirectory() as t:
            return subprocess.run(args, capture_output=True, timeout=60, check=False, env=tsa.clean_env(Path(t)),
                                  input=(passphrase + "\n").encode() if passphrase is not None else None)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RecordError(f"{what} failed: {exc}") from exc


# ---------------------------------------------------------------- canonical form

MAX_DEPTH = 64


def _no_floats(value: Any, where: str = "bundle", depth: int = 0) -> None:
    """Keep the bundle to what JSON in Python and in browsers read identically."""
    if depth > MAX_DEPTH:
        raise RecordError(f"{where} is nested more than {MAX_DEPTH} levels deep")
    if isinstance(value, float):
        raise RecordError(f"{where} contains a number with a fraction; records allow integers only")
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > MAX_SAFE_INT:
        raise RecordError(f"{where} has an integer too large for browsers to read exactly")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or not k.isascii():
                raise RecordError(f"{where} has a key that is not plain ASCII text")
            _no_floats(v, f"{where}.{k}", depth + 1)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _no_floats(v, f"{where}[{i}]", depth + 1)


def canonical(value: Any) -> bytes:
    _no_floats(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def message(digest_hex: str) -> bytes:
    return DOMAIN + digest_hex.encode("ascii")


def key_id(ed_spki: bytes, ml_spki: bytes) -> str:
    """Full SHA-256 (256 bits): a shorter ID would be weaker than ML-DSA-65 itself."""
    return hashlib.sha256(KEY_DOMAIN + ed_spki + ml_spki).hexdigest()


def format_key_id(kid: str) -> str:
    return " ".join(kid[i:i + 4] for i in range(0, len(kid), 4))


def normalize_key_id(text: str) -> str:
    return re.sub(r"[\s:-]", "", text).lower()


# ---------------------------------------------------------------- keys

def default_keys_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "pqdocket" / "keys"


def _safe_keys_dir(keys_dir: Path) -> None:
    keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = keys_dir.stat()
    if keys_dir.is_symlink() or info.st_uid != os.getuid():
        raise RecordError(f"{keys_dir} is not a folder you own; pick another with --keys")
    if info.st_mode & 0o022:
        raise RecordError(f"{keys_dir} can be written by other users; run: chmod 700 {keys_dir}")


def keygen(keys_dir: Path, passphrase: str | None = None) -> dict[str, Any]:
    """Make a new hybrid signing key. Refuses to overwrite an existing one.

    Keys are made in a private temporary folder inside the key folder and moved into place only
    when both exist, so a failure leaves nothing behind.
    """
    exe = openssl()
    _safe_keys_dir(keys_dir)
    for name in (*KEY_FILES.values(), PUBLIC_FILE):
        if (keys_dir / name).exists() or (keys_dir / name).is_symlink():
            raise RecordError(f"{keys_dir / name} already exists; pqdocket never overwrites a key")
    work = Path(tempfile.mkdtemp(prefix=".keygen-", dir=keys_dir))  # mode 0700
    try:
        spki = {}
        for alg, name in KEY_FILES.items():
            path = work / name
            if passphrase is None:
                done = _run([exe, "genpkey", "-algorithm", OPENSSL_ALG[alg], "-out", str(path)], "key generation")
            else:
                # The plain key stays in memory; it is written only encrypted, with scrypt (much
                # slower to guess offline than openssl's default 2048-round PBKDF2).
                plain = _run([exe, "genpkey", "-algorithm", OPENSSL_ALG[alg]], "key generation")
                if plain.returncode != 0:
                    raise RecordError(f"openssl could not make an {OPENSSL_ALG[alg]} key")
                done = _run_with_pass_fd([exe, "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-scrypt",
                                          "-out", str(path)], plain.stdout, passphrase)
            if done.returncode != 0 or not path.is_file():
                raise RecordError(f"openssl could not make an {OPENSSL_ALG[alg]} key")
            os.chmod(path, 0o600)
            pub = _run([exe, "pkey", "-in", str(path), "-pubout", "-outform", "DER"]
                       + (["-passin", "stdin"] if passphrase is not None else []), "public key export", passphrase)
            if pub.returncode != 0:
                raise RecordError(f"openssl could not export the {OPENSSL_ALG[alg]} public key")
            spki[alg] = _check_spki(alg, pub.stdout)
        public = {"format": "pqdocket-public-key", "version": 1,
                  "key_id": key_id(spki["ed25519"], spki["ml_dsa_65"]),
                  "ed25519": base64.b64encode(spki["ed25519"]).decode(),
                  "ml_dsa_65": base64.b64encode(spki["ml_dsa_65"]).decode()}
        (work / PUBLIC_FILE).write_text(json.dumps(public, indent=2) + "\n", encoding="utf-8")
        for name in (*KEY_FILES.values(), PUBLIC_FILE):
            os.rename(work / name, keys_dir / name)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return public


def load_public(keys_dir: Path) -> dict[str, Any]:
    try:
        public = json.loads((keys_dir / PUBLIC_FILE).read_text("utf-8"))
    except (OSError, ValueError) as exc:
        raise RecordError(f"no signing key in {keys_dir}; make one with: pqdocket keygen") from exc
    ed = _check_spki("ed25519", _b64(public.get("ed25519"), "ed25519 key"))
    ml = _check_spki("ml_dsa_65", _b64(public.get("ml_dsa_65"), "ML-DSA-65 key"))
    if public.get("key_id") != key_id(ed, ml):
        raise RecordError(f"{keys_dir / PUBLIC_FILE} key_id does not match its keys")
    return {k: public[k] for k in ("key_id", "ed25519", "ml_dsa_65")}


def _check_spki(alg: str, spki: bytes) -> bytes:
    prefix, size = SPKI_PREFIX[alg]
    if len(spki) != len(prefix) + size or not spki.startswith(prefix):
        raise RecordError(f"{NAMES[alg]} public key has the wrong form")
    if alg == "ed25519":
        raw = bytearray(spki[len(prefix):])
        raw[31] &= 0x7F
        y = int.from_bytes(raw, "little")
        if y >= ED25519_P or y in SMALL_ORDER_Y:
            raise RecordError("Ed25519 public key is a weak (small-order or non-canonical) point")
    return spki


def _b64(value: Any, what: str) -> bytes:
    if not isinstance(value, str):
        raise RecordError(f"{what} missing")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RecordError(f"{what} is not valid base64") from exc


# ---------------------------------------------------------------- sign

def make_bundle(result: dict[str, Any], checked_now: bool = False) -> dict[str, Any]:
    """Wrap `pqdocket check` verdicts in the bundle that gets hashed and signed.

    `checked_now`: the verdicts come straight from a check in this run. Otherwise they come from a
    file somebody could have edited, and the record says so. Records are made to be shared, so
    folder paths on the operator's machine are cut down to names."""
    from .rules import RULES
    rules = hashlib.sha256("\n".join(f"{r.rule_id}:{r.pattern.pattern}" for r in RULES).encode())
    result = dict(result)
    result["signed"] = True
    result["signed_from"] = "check" if checked_now else "file"
    target = str(result.get("target", ""))
    result["target"] = Path(target).name or target
    inputs = result.get("inputs")
    if isinstance(inputs, dict):
        inputs = dict(inputs)
        if isinstance(inputs.get("cbom_sources"), list):
            inputs["cbom_sources"] = [{**c, "path": Path(str(c.get("path", ""))).name} if isinstance(c, dict) else c
                                      for c in inputs["cbom_sources"]]
        if isinstance(inputs.get("cbom_errors"), list):
            inputs["cbom_errors"] = [str(e).replace(target.rstrip("/") + "/", "") if target else str(e)
                                     for e in inputs["cbom_errors"]]
        result["inputs"] = inputs
    result["signing_note"] = ("Signed by the operator's own key (see the record's signer key ID). "
                              "The pqdocket authors do not sign or vouch for these verdicts.")
    return {"bundle_type": "pqdocket-verdicts", "bundle_version": 1, "created_at": utc_now(),
            "pqdocket": {"version": __version__, "rules_sha256": rules.hexdigest()},
            "verdicts": result}


def make_release_bundle(name: str, version: str, commit: str, files: list[Path]) -> dict[str, Any]:
    """The bundle a release signature covers: which commit, and each file's size and SHA-256."""
    arts = []
    for f in sorted(files, key=lambda p: p.name):
        h = hashlib.sha256()
        with f.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        arts.append({"name": f.name, "bytes": f.stat().st_size, "sha256": h.hexdigest()})
    release = {"name": name, "version": version, "tag": "v" + version, "commit": commit, "artifacts": arts}
    if not _release_ok(release):
        raise RecordError("release details are not in the expected form (commit, tag, file names)")
    return {"bundle_type": "pqdocket-release", "bundle_version": 1, "created_at": utc_now(), "release": release}


def keys_encrypted(keys_dir: Path) -> bool:
    """True if either private key file is passphrase-protected."""
    for name in KEY_FILES.values():
        try:
            if "ENCRYPTED PRIVATE KEY" in (keys_dir / name).read_text("ascii", "replace"):
                return True
        except OSError:
            continue
    return False


def keys_fully_encrypted(keys_dir: Path) -> bool:
    """True only if every private key file is passphrase-protected (release keys must be)."""
    try:
        return all("ENCRYPTED PRIVATE KEY" in (keys_dir / name).read_text("ascii", "replace")
                   for name in KEY_FILES.values())
    except OSError:
        return False


def sign(bundle: dict[str, Any], keys_dir: Path, passphrase: str | None = None) -> dict[str, Any]:
    exe = openssl()
    public = load_public(keys_dir)
    if keys_encrypted(keys_dir) and passphrase is None:
        raise RecordError(f"the key in {keys_dir} needs its passphrase")
    if not keys_encrypted(keys_dir):
        passphrase = None
    data = canonical(bundle)
    digest = hashlib.sha256(data).hexdigest()
    msg = message(digest)
    signatures = {}
    with tempfile.TemporaryDirectory() as tmp:
        mpath = Path(tmp) / "message"
        mpath.write_bytes(msg)
        for alg, name in KEY_FILES.items():
            spath = Path(tmp) / f"{alg}.sig"
            done = _run([exe, "pkeyutl", "-sign", "-inkey", str(keys_dir / name), "-rawin",
                         "-in", str(mpath), "-out", str(spath)] + (["-passin", "stdin"] if passphrase is not None else []),
                        "signing", passphrase)
            if done.returncode != 0:
                raise RecordError(f"openssl could not sign with {keys_dir / name}"
                                  + (" (wrong passphrase?)" if passphrase else ""))
            sig = spath.read_bytes()
            if len(sig) != SIG_LENGTH[alg]:
                raise RecordError(f"{OPENSSL_ALG[alg]} signature has the wrong length")
            signatures[alg] = base64.b64encode(sig).decode()
    record = {"format": RECORD_FORMAT, "version": RECORD_VERSION,
              "bundle": base64.b64encode(data).decode(), "sha256": digest,
              "signer": {"key_id": public["key_id"], "ed25519": public["ed25519"],
                         "ml_dsa_65": public["ml_dsa_65"]},
              "signatures": signatures, "stamps": []}
    kind = "release" if bundle.get("bundle_type") == "pqdocket-release" else "verdicts"
    result = verify(record, kind=kind)
    if not result.ok:  # never hand out a record that does not verify
        raise RecordError("the new record did not verify: " + "; ".join(result.problems))
    return record


# ---------------------------------------------------------------- verify

@dataclass
class Verification:
    ok: bool = False
    key_id: str = ""
    key_pinned: bool = False
    checks: list[tuple[str, bool, str]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notes: list[tuple[str, str]] = field(default_factory=list)  # informational: never makes it invalid
    existed_by: list[tuple[str, datetime]] = field(default_factory=list)
    bitcoin: Bitcoin | None = None
    bundle: dict[str, Any] = field(default_factory=dict)

    def add(self, name: str, passed: bool, detail: str) -> None:
        self.checks.append((name, passed, detail))
        if not passed:
            self.problems.append(f"{name}: {detail}")


def _shape(record: Any) -> str | None:
    """Exact record layout: unknown, missing or wrongly typed fields are refused."""
    if not isinstance(record, dict) or record.get("format") != RECORD_FORMAT:
        return "not a pqdocket record"
    if set(record) != {"format", "version", "bundle", "sha256", "signer", "signatures", "stamps"}:
        return "record has missing or unknown fields"
    if type(record["version"]) is not int or record["version"] != RECORD_VERSION:
        return f"record version {record['version']!r} is not supported"
    signer, sigs = record["signer"], record["signatures"]
    if not isinstance(signer, dict) or set(signer) != {"key_id", "ed25519", "ml_dsa_65"}:
        return "signer has missing or unknown fields"
    if not isinstance(sigs, dict) or set(sigs) != {"ed25519", "ml_dsa_65"}:
        return "signatures have missing or unknown fields"
    if not all(isinstance(v, str) for v in (record["bundle"], record["sha256"], *signer.values(), *sigs.values())):
        return "record fields must be text"
    if not HEX64.match(record["sha256"]) or not HEX64.match(signer["key_id"]):
        return "hash or key ID has the wrong form"
    return _stamps_shape(record["stamps"])


STAMP_FIELDS = {"rfc3161": {"type", "authority", "token"}, "opentimestamps": {"type", "proof"}}


def _stamps_shape(stamps: Any) -> str | None:
    if not isinstance(stamps, list) or len(stamps) > len(STAMP_FIELDS):
        return "stamps must be a list of at most one FreeTSA and one OpenTimestamps stamp"
    seen = set()
    for st in stamps:
        kind = st.get("type") if isinstance(st, dict) else None
        if not isinstance(kind, str) or kind not in STAMP_FIELDS or kind in seen or set(st) != STAMP_FIELDS[kind]:
            return "a time stamp has an unknown type, unknown fields, or is repeated"
        seen.add(kind)
        if not all(isinstance(v, str) for v in st.values()):
            return "time stamp fields must be text"
        if kind == "rfc3161" and st["authority"] != "freetsa.org":
            return "only FreeTSA time stamps are supported"
    return None


def stamp_digest(record: dict[str, Any]) -> bytes:
    """What the time stamps cover: the signed hash and both signatures, so they date the signing."""
    sig = {alg: hashlib.sha256(_b64(record["signatures"][alg], "signature")).hexdigest() for alg in SPKI_PREFIX}
    text = f"{record['sha256']}\n{sig['ed25519']}\n{sig['ml_dsa_65']}\n".encode("ascii")
    return hashlib.sha256(STAMP_DOMAIN + text).digest()


KINDS = {"verdicts": ("pqdocket-verdicts", "pqdocket verdicts"),
         "release": ("pqdocket-release", "a pqdocket release")}
HEX_SHA256 = re.compile(r"[0-9a-f]{64}")
ARTIFACT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,199}")


def _release_ok(release: Any) -> bool:
    """A release bundle: name, version, tag, commit, and the artifacts by name, size and SHA-256."""
    if not isinstance(release, dict) or set(release) != {"name", "version", "tag", "commit", "artifacts"}:
        return False
    if not all(isinstance(release[k], str) for k in ("name", "version", "tag", "commit")):
        return False
    if release["name"] != "pqdocket" or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+-]*", release["version"]):
        return False
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", release["commit"]) or release["tag"] != "v" + release["version"]:
        return False
    arts = release["artifacts"]
    if not isinstance(arts, list) or not 1 <= len(arts) <= 64:
        return False
    names = set()
    for a in arts:
        if not isinstance(a, dict) or set(a) != {"name", "bytes", "sha256"}:
            return False
        if not isinstance(a["name"], str) or not ARTIFACT_NAME.fullmatch(a["name"]) or a["name"] in names:
            return False
        if type(a["bytes"]) is not int or a["bytes"] < 0 or not isinstance(a["sha256"], str) \
                or not HEX_SHA256.fullmatch(a["sha256"]):
            return False
        names.add(a["name"])
    return True


def verify(record: dict[str, Any], expected_key_id: str | None = None, online: bool = False,
           header_for: Callable[[int], ots.Header] | None = None, kind: str = "verdicts") -> Verification:
    """Check a record. `kind` is what the caller expects it to hold: a record of the other kind
    (a signed release offered as verdicts, or the reverse) fails the Contents check."""
    out = Verification()
    problem = _shape(record)
    if problem:
        out.add("Format", False, problem)
        return out
    try:
        data = _b64(record["bundle"], "bundle")
        signer = record["signer"]
        sigs = record["signatures"]
        spki = {alg: _check_spki(alg, _b64(signer[alg], f"{NAMES[alg]} key")) for alg in SPKI_PREFIX}
        sig = {alg: _b64(sigs[alg], f"{NAMES[alg]} signature") for alg in SPKI_PREFIX}
    except RecordError as exc:
        out.add("Format", False, str(exc))
        return out

    digest = hashlib.sha256(data).hexdigest()
    out.add("Content hash", digest == record.get("sha256"),
            f"SHA-256 {digest}" if digest == record.get("sha256") else "bundle was changed after signing")
    try:
        bundle = _strict_json(data.decode("utf-8"))
        same = canonical(bundle) == data
    except (UnicodeDecodeError, ValueError, RecordError, RecursionError):
        bundle, same = {}, False
    out.add("Canonical form", same, "bundle is in canonical form" if same else "bundle is not canonical JSON")
    btype, label = KINDS[kind]
    good = isinstance(bundle, dict) and bundle.get("bundle_type") == btype and \
        type(bundle.get("bundle_version")) is int and bundle.get("bundle_version") == 1 and \
        (isinstance(bundle.get("verdicts"), dict) if kind == "verdicts" else
         set(bundle) == {"bundle_type", "bundle_version", "created_at", "release"} and
         isinstance(bundle.get("created_at"), str) and _release_ok(bundle.get("release")))
    out.add("Contents", good, f"{label}, bundle version 1" if good else f"not {label}")
    out.bundle = bundle if isinstance(bundle, dict) else {}

    kid = key_id(spki["ed25519"], spki["ml_dsa_65"])
    out.key_id = kid
    out.add("Signer key ID", signer.get("key_id") == kid,
            format_key_id(kid) if signer.get("key_id") == kid else "stated key ID does not match the keys")

    exe = openssl()
    msg = message(digest)
    with tempfile.TemporaryDirectory() as tmp:
        mpath = Path(tmp) / "message"
        mpath.write_bytes(msg)
        for alg in SPKI_PREFIX:
            kpath, spath = Path(tmp) / f"{alg}.der", Path(tmp) / f"{alg}.sig"
            kpath.write_bytes(spki[alg])
            spath.write_bytes(sig[alg])
            good = len(sig[alg]) == SIG_LENGTH[alg] and _run(
                [exe, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(kpath), "-rawin",
                 "-in", str(mpath), "-sigfile", str(spath)], "verification").returncode == 0
            out.add(f"{NAMES[alg]} signature", good, "valid" if good else "does not verify")

    if expected_key_id is not None:
        out.key_pinned = True
        match = normalize_key_id(expected_key_id) == kid
        out.add("Expected signer", match, "matches the key ID you gave" if match else
                f"signed by {format_key_id(kid)}, not the key you expected")
    if record["stamps"]:
        _verify_stamps(out, record, exe, online, header_for)
    out.ok = not out.problems
    return out


@dataclass(frozen=True)
class Bitcoin:
    height: int
    mined: datetime  # the block's own time stamp: approximate (miners may set it off by an hour or two)


def _verify_stamps(out: Verification, record: dict[str, Any], exe: str, online: bool,
                   header_for: Callable[[int], ots.Header] | None) -> None:
    digest = stamp_digest(record)
    has_bitcoin = any(st["type"] == "opentimestamps" for st in record["stamps"])
    for st in record["stamps"]:
        if st["type"] == "rfc3161":
            try:
                when = tsa.verify(exe, _b64(st["token"], "FreeTSA token"), digest)
                out.existed_by.append(("FreeTSA", when))
                out.add("FreeTSA time stamp", True, f"existed by {when:%Y-%m-%d %H:%M:%S} UTC (FreeTSA's signature "
                        "is classical" + ("; the Bitcoin stamp does not depend on it)" if has_bitcoin else ")"))
            except (tsa.TSAError, RecordError) as exc:
                out.add("FreeTSA time stamp", False, str(exc))
            continue
        try:
            stamped, tree = ots.parse_file(_b64(st["proof"], "OpenTimestamps proof"))
        except (ots.OTSError, RecordError) as exc:
            out.add("Bitcoin time stamp", False, f"proof can't be read: {exc}")
            continue
        if stamped != digest:
            out.add("Bitcoin time stamp", False, "the proof is for something else, not this record")
            continue
        found = ots.attestations(tree)
        heights = sorted({a.height for a, _ in found if a.kind == "bitcoin"})
        if not heights:
            usable = sum(a.kind == "pending" and ots.allowed_calendar(a.uri) for a, _ in found)
            out.notes.append(("Bitcoin time stamp",
                              f"not in a Bitcoin block yet; {usable} known calendar(s) can complete it: run "
                              "pqdocket stamp on this record later" if usable else
                              "not in a Bitcoin block, and no known calendar can complete it"))
            continue
        if not online:
            out.notes.append(("Bitcoin time stamp", (f"the proof claims Bitcoin block {heights[0]}; not checked here "
                              "(run pqdocket verify --online)")))
            continue
        try:
            header = ots.confirm(tree, header_for or ots.default_headers())
            out.bitcoin = Bitcoin(header.height, datetime.fromtimestamp(header.time, UTC))
            out.add("Bitcoin time stamp", True, (f"in Bitcoin block {header.height}, mined around "
                    f"{out.bitcoin.mined:%Y-%m-%d %H:%M} UTC (block times are approximate); the header came "
                    "from at least 2 public explorers that agreed"))
        except ots.ProofError as exc:
            out.add("Bitcoin time stamp", False, str(exc))
        except (ots.OTSError, NetError) as exc:
            out.notes.append(("Bitcoin time stamp", f"couldn't check against Bitcoin now: {exc}"))


def merge_stamps(record: dict[str, Any], other: dict[str, Any],
                 header_for: Callable[[int], ots.Header] | None = None) -> list[str]:
    """Take stamps from another copy of the same signed record (e.g. the .json beside the .html).

    A Bitcoin part from the other copy is taken only once its block header confirms it, as with
    an answer from a calendar. Returns what happened."""
    for name, rec in (("this record", record), ("the other copy", other)):
        problem = _shape(rec)
        if problem:
            raise RecordError(f"{name} is not a well-formed record: {problem}")
    if any(record[k] != other[k] for k in ("bundle", "sha256", "signer", "signatures")):
        raise RecordError("the .html and .json copies hold different signed records; keep one and try again")
    mine = {st["type"]: st for st in record["stamps"]}
    said = []
    for st in other["stamps"]:
        kind = st["type"]
        if kind == "rfc3161":
            mine.setdefault(kind, st)
            continue
        try:
            d2, t2 = ots.parse_file(_b64(st["proof"], "proof"))
        except (ots.OTSError, RecordError):
            said.append("Bitcoin: the other copy's proof can't be read; not taken")
            continue
        if d2 != stamp_digest(record):
            said.append("Bitcoin: the other copy's proof is for something else; not taken")
            continue
        if any(a.kind == "bitcoin" for a, _ in ots.attestations(t2)):
            try:
                ots.confirm(t2, header_for or ots.default_headers())
            except (ots.OTSError, NetError) as exc:
                said.append(f"Bitcoin: the other copy's block wasn't confirmed ({exc}); not taken")
                if kind in mine:
                    continue
                pending = _pending_only(t2)
                if pending is None:
                    continue
                t2 = pending
        if kind in mine:
            _, t1 = ots.parse_file(_b64(mine[kind]["proof"], "proof"))
            t2 = ots.merge(t1, t2)
        mine[kind] = {"type": kind, "proof": base64.b64encode(ots.to_file(t2)).decode()}
    record["stamps"] = [mine[k] for k in ("rfc3161", "opentimestamps") if k in mine]
    return said


def _pending_only(tree: ots.Node) -> ots.Node | None:
    """The tree without its Bitcoin branches (keeps what calendars can still complete)."""
    def strip(node: ots.Node) -> bool:
        node.atts = [a for a in node.atts if a.kind != "bitcoin"]
        node.ops = [(op, arg, child) for op, arg, child in node.ops if strip(child)]
        return bool(node.atts or node.ops)
    return tree if strip(tree) else None


def add_stamps(record: dict[str, Any], freetsa: bool = True, bitcoin: bool = True,
               header_for: Callable[[int], ots.Header] | None = None) -> list[str]:
    """Add missing stamps and complete a waiting Bitcoin stamp, in place. Returns what happened.

    Stamps sit outside the signed bundle (they date it), so adding them needs no key. A calendar's
    Bitcoin answer is kept only after the block header confirms it, so a misbehaving calendar can't
    make a valid record invalid."""
    exe = openssl()
    digest = stamp_digest(record)
    stamps = {st["type"]: st for st in record["stamps"]}
    said = []
    if freetsa and "rfc3161" not in stamps:
        try:
            got = tsa.stamp(exe, digest)
            stamps["rfc3161"] = {"type": "rfc3161", "authority": "freetsa.org",
                                 "token": base64.b64encode(got.token).decode()}
            said.append(f"FreeTSA: existed by {got.time:%Y-%m-%d %H:%M:%S} UTC")
        except (tsa.TSAError, NetError) as exc:
            said.append(f"FreeTSA: not stamped ({exc})")
    if bitcoin:
        if "opentimestamps" not in stamps:
            try:
                tree = ots.stamp(digest)
                stamps["opentimestamps"] = {"type": "opentimestamps",
                                            "proof": base64.b64encode(ots.to_file(tree)).decode()}
                said.append("Bitcoin: sent to OpenTimestamps; complete it in a few hours with pqdocket stamp")
            except (ots.OTSError, NetError) as exc:
                said.append(f"Bitcoin: not stamped ({exc})")
        else:
            _, tree = ots.parse_file(_b64(stamps["opentimestamps"]["proof"], "OpenTimestamps proof"))
            headers = header_for or ots.default_headers()
            done = False
            if any(a.kind == "bitcoin" for a, _ in ots.attestations(tree)):
                try:
                    block = ots.confirm(tree, headers)
                    said.append(f"Bitcoin: already in block {block.height} (checked)")
                    done = True
                except ots.ProofError as exc:
                    said.append(f"Bitcoin: the proof's block doesn't check out ({exc}); asking the calendars again")
                except (ots.OTSError, NetError) as exc:
                    said.append(f"Bitcoin: claims a block, couldn't check it now ({exc})")
                    done = True
            if not done:
                kept, why = ots.upgrade(tree, headers)
                if kept:
                    stamps["opentimestamps"]["proof"] = base64.b64encode(ots.to_file(tree)).decode()
                    said.append("Bitcoin: completed and checked against the block header")
                else:
                    said.append("Bitcoin: not completed yet" + (f" ({why})" if why else "; try again later"))
    record["stamps"] = [stamps[k] for k in ("rfc3161", "opentimestamps") if k in stamps]
    return said


# ---------------------------------------------------------------- files

def verifier_script() -> str:
    web = resources.files("pqdocket") / "web"
    return "\n".join((web / name).read_text("utf-8") for name in ("noble-ml-dsa.js", "stamps.js", "verify.js"))


def _strict_json(text: str) -> Any:
    """json.loads that refuses duplicate keys and NaN/Infinity."""
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in items:
            if k in out:
                raise RecordError(f"duplicate key {k!r}")
            out[k] = v
        return out

    def no_constants(name: str) -> Any:
        raise RecordError(f"{name} is not allowed")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=no_constants)


def _payload(record: dict[str, Any]) -> str:
    """Record JSON safe inside a <script> element: no <, > or & at all."""
    text = json.dumps(record, ensure_ascii=True, sort_keys=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_html(record: dict[str, Any]) -> str:
    web = resources.files("pqdocket") / "web"
    template = (web / "record.html").read_text("utf-8")
    style = (web / "record.css").read_text("utf-8")
    script = verifier_script()
    csp_script = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode()
    csp_style = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest()).decode()
    csp = (f"default-src 'none'; script-src 'sha256-{csp_script}'; style-src 'sha256-{csp_style}'; "
           "base-uri 'none'; form-action 'none'")
    values = {"CSP": csp, "STYLE": style, "RECORD": _payload(record), "VERIFIER": script,
              "VERSION": __version__}
    found = set(re.findall(r"\{\{([A-Z]+)\}\}", template))
    if found != set(values):
        raise RecordError("record template placeholders do not match")
    # One pass over the template only: text inside a value is never substituted again.
    return re.sub(r"\{\{([A-Z]+)\}\}", lambda m: values[m.group(1)], template)


@dataclass
class Loaded:
    record: dict[str, Any]
    page: str | None = None  # None for .json; "exact" or a reason the page can't be trusted


def load_record(path: Path) -> Loaded:
    """Read a record. The kind is decided by the file extension, never by the content.

    An .html record is accepted as a page only if it is byte-for-byte the page this pqdocket
    renders for the record inside it: any added script, comment, tag or CSP change shows up.
    """
    suffix = path.suffix.lower()
    if suffix not in (".json", ".html", ".htm"):
        raise RecordError(f"{path}: a record is a .json or .html file")
    if path.stat().st_size > MAX_RECORD_BYTES:
        raise RecordError(f"{path} is too large to be a pqdocket record")
    text = path.read_bytes().decode("utf-8")  # no newline translation: compared byte for byte
    page = None
    if suffix == ".json":
        raw = text
    else:
        # Plain searches, not a regex: many openers with no end would make a regex quadratic.
        start = text.find(RECORD_OPEN)
        end = text.find(RECORD_CLOSE, start + len(RECORD_OPEN)) if start >= 0 else -1
        if end < 0:
            raise RecordError(f"{path} has no pqdocket record in it")
        raw = text[start + len(RECORD_OPEN):end]
    try:
        record = _strict_json(raw)
    except (ValueError, RecordError, RecursionError) as exc:
        raise RecordError(f"{path}: record is not valid JSON ({exc})") from exc
    if not isinstance(record, dict):
        raise RecordError(f"{path}: not a pqdocket record")
    if suffix != ".json":
        try:
            page = "exact" if text == render_html(record) else (
                f"the page is not exactly what pqdocket {__version__} makes for this record "
                "(edited, or made by another version)")
        except (RecordError, TypeError, ValueError):
            page = "the page could not be re-created for comparison"
    return Loaded(record, page)


def is_record_file(path: Path) -> bool:
    """A well-formed record: .json with the exact record layout, or .html that is exactly the page
    pqdocket makes for it. Such a file can hold nothing else, so leaving it out of a scan is safe."""
    try:
        loaded = load_record(path)
        return _shape(loaded.record) is None and loaded.page in (None, "exact")
    except (OSError, UnicodeDecodeError, RecordError):
        return False


def _replaceable(path: Path) -> bool:
    """A file pqdocket may overwrite: a record of the right shape (its page may be older)."""
    try:
        return _shape(load_record(path).record) is None
    except (OSError, UnicodeDecodeError, RecordError):
        return False


def write_record(record: dict[str, Any], html_path: Path) -> Path:
    """Write the page and its .json copy. Never replaces a file that is not a pqdocket record."""
    if html_path.suffix.lower() not in (".html", ".htm"):
        raise RecordError("the record name must end in .html (a .json copy is written next to it)")
    json_path = html_path.with_suffix(".json")
    for target in (html_path, json_path):
        if (target.exists() or target.is_symlink()) and not _replaceable(target):
            raise RecordError(f"{target} exists and is not a pqdocket record; choose another --record name")
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(render_html(record), encoding="utf-8")
    json_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return json_path
