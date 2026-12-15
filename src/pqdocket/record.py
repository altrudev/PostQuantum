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
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from . import __version__
from .models import utc_now

RECORD_FORMAT = "pqdocket-record"
RECORD_VERSION = 1
DOMAIN = b"pqdocket-record-v1\n"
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
RECORD_TAG = re.compile(
    r'<script type="application/json" id="pqdocket-record">(.*?)</script>', re.DOTALL)
VERIFIER_TAG = re.compile(r'<script id="pqdocket-verifier">(.*?)</script>', re.DOTALL)


class RecordError(ValueError):
    pass


# ---------------------------------------------------------------- openssl

def openssl() -> str:
    """Path of an openssl that can do ML-DSA-65, or RecordError explaining what is missing."""
    exe = os.environ.get("PQDOCKET_OPENSSL") or shutil.which("openssl")
    if not exe:
        raise RecordError("openssl not found; signing and verifying need OpenSSL 3.5 or later")
    try:
        out = subprocess.run([exe, "list", "-signature-algorithms"], capture_output=True, text=True,
                             timeout=30, check=True).stdout
        version = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=30,
                                 check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise RecordError(f"could not run {exe}: {exc}") from exc
    if "ML-DSA-65" not in out:
        raise RecordError(f"{version} has no ML-DSA-65; OpenSSL 3.5 or later is needed")
    return exe


def _run(args: list[str], what: str) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(args, capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RecordError(f"{what} failed: {exc}") from exc


# ---------------------------------------------------------------- canonical form

def _no_floats(value: Any, where: str = "bundle") -> None:
    if isinstance(value, float):
        raise RecordError(f"{where} contains a number with a fraction; records allow integers only")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise RecordError(f"{where} has a non-string key")
            _no_floats(v, f"{where}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _no_floats(v, f"{where}[{i}]")


def canonical(value: Any) -> bytes:
    _no_floats(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def message(digest_hex: str) -> bytes:
    return DOMAIN + digest_hex.encode("ascii")


def key_id(ed_spki: bytes, ml_spki: bytes) -> str:
    return hashlib.sha256(KEY_DOMAIN + ed_spki + ml_spki).hexdigest()[:32]


def format_key_id(kid: str) -> str:
    return " ".join(kid[i:i + 4] for i in range(0, len(kid), 4))


def normalize_key_id(text: str) -> str:
    return re.sub(r"[\s:-]", "", text).lower()


# ---------------------------------------------------------------- keys

def default_keys_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "pqdocket" / "keys"


def keygen(keys_dir: Path) -> dict[str, Any]:
    """Make a new hybrid signing key. Refuses to overwrite an existing one."""
    exe = openssl()
    keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in (*KEY_FILES.values(), PUBLIC_FILE):
        if (keys_dir / name).exists():
            raise RecordError(f"{keys_dir / name} already exists; pqdocket never overwrites a key")
    spki = {}
    for alg, name in KEY_FILES.items():
        path = keys_dir / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        done = _run([exe, "genpkey", "-algorithm", OPENSSL_ALG[alg], "-out", str(path)], "key generation")
        if done.returncode != 0:
            path.unlink(missing_ok=True)
            raise RecordError(f"openssl could not make an {OPENSSL_ALG[alg]} key")
        os.chmod(path, 0o600)
        pub = _run([exe, "pkey", "-in", str(path), "-pubout", "-outform", "DER"], "public key export")
        if pub.returncode != 0:
            raise RecordError(f"openssl could not export the {OPENSSL_ALG[alg]} public key")
        spki[alg] = _check_spki(alg, pub.stdout)
    public = {"format": "pqdocket-public-key", "version": 1,
              "key_id": key_id(spki["ed25519"], spki["ml_dsa_65"]),
              "ed25519": base64.b64encode(spki["ed25519"]).decode(),
              "ml_dsa_65": base64.b64encode(spki["ml_dsa_65"]).decode()}
    (keys_dir / PUBLIC_FILE).write_text(json.dumps(public, indent=2) + "\n", encoding="utf-8")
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
        raise RecordError(f"{OPENSSL_ALG[alg]} public key has the wrong form")
    return spki


def _b64(value: Any, what: str) -> bytes:
    if not isinstance(value, str):
        raise RecordError(f"{what} missing")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RecordError(f"{what} is not valid base64") from exc


# ---------------------------------------------------------------- sign

def make_bundle(result: dict[str, Any]) -> dict[str, Any]:
    """Wrap `pqdocket check` verdicts in the bundle that gets hashed and signed."""
    from .rules import RULES
    rules = hashlib.sha256("\n".join(f"{r.rule_id}:{r.pattern.pattern}" for r in RULES).encode())
    result = dict(result)
    result["signed"] = True
    result["signing_note"] = ("Signed by the operator's own key (see the record's signer key ID). "
                              "The pqdocket authors do not sign or vouch for these verdicts.")
    return {"bundle_type": "pqdocket-verdicts", "bundle_version": 1, "created_at": utc_now(),
            "pqdocket": {"version": __version__, "rules_sha256": rules.hexdigest()},
            "verdicts": result}


def sign(bundle: dict[str, Any], keys_dir: Path) -> dict[str, Any]:
    exe = openssl()
    public = load_public(keys_dir)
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
                         "-in", str(mpath), "-out", str(spath)], "signing")
            if done.returncode != 0:
                raise RecordError(f"openssl could not sign with {keys_dir / name}")
            sig = spath.read_bytes()
            if len(sig) != SIG_LENGTH[alg]:
                raise RecordError(f"{OPENSSL_ALG[alg]} signature has the wrong length")
            signatures[alg] = base64.b64encode(sig).decode()
    record = {"format": RECORD_FORMAT, "version": RECORD_VERSION,
              "bundle": base64.b64encode(data).decode(), "sha256": digest,
              "signer": {"key_id": public["key_id"], "ed25519": public["ed25519"],
                         "ml_dsa_65": public["ml_dsa_65"]},
              "signatures": signatures, "stamps": []}
    result = verify(record)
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
    bundle: dict[str, Any] = field(default_factory=dict)
    verifier: str = ""

    def add(self, name: str, passed: bool, detail: str) -> None:
        self.checks.append((name, passed, detail))
        if not passed:
            self.problems.append(f"{name}: {detail}")


def verify(record: dict[str, Any], expected_key_id: str | None = None) -> Verification:
    out = Verification()
    if not isinstance(record, dict) or record.get("format") != RECORD_FORMAT:
        out.add("Format", False, "not a pqdocket record")
        return out
    if record.get("version") != RECORD_VERSION:
        out.add("Format", False, f"record version {record.get('version')!r} is not supported")
        return out
    try:
        data = _b64(record.get("bundle"), "bundle")
        signer = record.get("signer") or {}
        sigs = record.get("signatures") or {}
        spki = {alg: _check_spki(alg, _b64(signer.get(alg), f"{OPENSSL_ALG[alg]} key")) for alg in SPKI_PREFIX}
        sig = {alg: _b64(sigs.get(alg), f"{OPENSSL_ALG[alg]} signature") for alg in SPKI_PREFIX}
    except RecordError as exc:
        out.add("Format", False, str(exc))
        return out

    digest = hashlib.sha256(data).hexdigest()
    out.add("Content hash", digest == record.get("sha256"),
            f"SHA-256 {digest}" if digest == record.get("sha256") else "bundle was changed after signing")
    try:
        bundle = json.loads(data.decode("utf-8"))
        same = canonical(bundle) == data
    except (UnicodeDecodeError, ValueError, RecordError):
        bundle, same = {}, False
    out.add("Canonical form", same, "bundle is in canonical form" if same else "bundle is not canonical JSON")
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

    if expected_key_id:
        out.key_pinned = True
        match = normalize_key_id(expected_key_id) == kid
        out.add("Expected signer", match, "matches the key ID you gave" if match else
                f"signed by {format_key_id(kid)}, not the key you expected")
    out.ok = not out.problems
    return out


# ---------------------------------------------------------------- files

def verifier_script() -> str:
    web = resources.files("pqdocket") / "web"
    return (web / "noble-ml-dsa.js").read_text("utf-8") + "\n" + (web / "verify.js").read_text("utf-8")


def verifier_sha256() -> str:
    return hashlib.sha256(verifier_script().encode("utf-8")).hexdigest()


def render_html(record: dict[str, Any]) -> str:
    web = resources.files("pqdocket") / "web"
    template = (web / "record.html").read_text("utf-8")
    style = (web / "record.css").read_text("utf-8")
    script = verifier_script()
    payload = json.dumps(record, ensure_ascii=True, sort_keys=True).replace("</", "<\\/")
    csp_script = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode()
    csp_style = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest()).decode()
    csp = (f"default-src 'none'; script-src 'sha256-{csp_script}'; style-src 'sha256-{csp_style}'; "
           "base-uri 'none'; form-action 'none'")
    replacements = {"{{CSP}}": csp, "{{STYLE}}": style, "{{RECORD}}": payload,
                    "{{VERIFIER}}": script, "{{VERSION}}": __version__}
    for key, value in replacements.items():
        if key not in template:
            raise RecordError(f"record template lacks {key}")
        template = template.replace(key, value)
    return template


def load_record(path: Path) -> tuple[dict[str, Any], str | None]:
    """Read a .json or .html record. Returns (record, verifier script found in the page or None)."""
    if path.stat().st_size > MAX_RECORD_BYTES:
        raise RecordError(f"{path} is too large to be a pqdocket record")
    text = path.read_text("utf-8")
    script = None
    if text.lstrip().startswith("{"):
        raw = text
    else:
        m = RECORD_TAG.search(text)
        if not m:
            raise RecordError(f"{path} has no pqdocket record in it")
        raw = m.group(1).replace("<\\/", "</")
        v = VERIFIER_TAG.search(text)
        script = v.group(1) if v else ""
    try:
        record = json.loads(raw)
    except ValueError as exc:
        raise RecordError(f"{path}: record is not valid JSON") from exc
    return record, script


def write_record(record: dict[str, Any], html_path: Path) -> Path:
    json_path = html_path.with_suffix(".json")
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(render_html(record), encoding="utf-8")
    json_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return json_path
