# SPDX-License-Identifier: Apache-2.0
"""Open signed records in Chromium, Firefox and WebKit from file:// with networking off, and check
that the page's verdict matches `pqdocket verify` for good and tampered records.

Optional dev check: needs Python Playwright with its browsers installed (not a pqdocket
dependency). Run with a Python that has it, e.g.:
  ~/PWX/spike/.venv/bin/python scripts/browser_check.py
"""
from __future__ import annotations

import base64
import copy
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from playwright.sync_api import sync_playwright

from pqdocket import record as R

SAMPLE = {"schema_version": "1.0.0", "tool": {"name": "pqdocket", "version": "test"},
          "evaluated_at": "2026-12-15T00:00:00+00:00", "target": "/srv/demo-app", "signed": False,
          "signing_note": "", "inputs": {"files_scanned": 3, "files_skipped": 0, "files_not_scanned": 1,
                                         "cbom_sources": [], "cbom_errors": [],
                                         "code": {"fingerprint": "ab" * 32, "files": 4, "git_head": "cd" * 20,
                                                  "left_out": ["r.html"], "exclude": ["tests/**"],
                                                  "dependency_folders": ["vendor"], "too_large": []}},
          "summary": {"verified": 0, "partial": 0, "unknown": 1, "not_compliant": 0},
          "verdicts": [{"statement": "<img src=x onerror=alert(1)> uses no classical key exchange",
                        "verdict": "unknown", "headline": "RSA found at app.py:2",
                        "evidence": ["RSA at app.py:2"], "missing": [{"what": "CBOM", "next_step": "run CBOMkit"}],
                        "disproof": [], "limitations": ["Lexical only."]}]}


def _flip(b64: str, index: int = 10) -> str:
    raw = bytearray(base64.b64decode(b64))
    raw[index] ^= 1
    return base64.b64encode(bytes(raw)).decode()


def cases(keys: Path, other: Path) -> dict[str, tuple[dict[str, Any], str, bool]]:
    """name -> (record, expected page status, CLI valid?)"""
    good = R.sign(R.make_bundle(SAMPLE), keys)
    out: dict[str, tuple[dict[str, Any], str, bool]] = {"good": (good, "ok", True)}
    bad = copy.deepcopy(good)
    data = json.loads(base64.b64decode(bad["bundle"]))
    data["verdicts"]["verdicts"][0]["verdict"] = "verified"
    bad["bundle"] = base64.b64encode(R.canonical(data)).decode()
    out["changed verdict"] = (bad, "bad", False)
    bad2 = copy.deepcopy(bad)
    bad2["sha256"] = __import__("hashlib").sha256(base64.b64decode(bad2["bundle"])).hexdigest()
    out["changed verdict, hash updated"] = (bad2, "bad", False)
    for alg in ("ed25519", "ml_dsa_65"):
        b = copy.deepcopy(good)
        b["signatures"][alg] = _flip(b["signatures"][alg])
        out[f"broken {alg} signature"] = (b, "bad", False)
    b = copy.deepcopy(good)
    b["signer"]["ml_dsa_65"] = R.load_public(other)["ml_dsa_65"]
    out["swapped ML-DSA key"] = (b, "bad", False)
    stranger = R.sign(R.make_bundle(SAMPLE), other)
    out["re-signed by another key"] = (stranger, "ok", True)  # valid; the pin catches it
    # Review findings: page and CLI must agree on these too.
    out["signed duplicate keys"] = (sign_raw(b'{"a":1,"a":2}', keys), "bad", False)
    out["signed unsorted keys"] = (sign_raw(b'{"b":1,"a":2}', keys), "bad", False)
    out["signed unsafe integer"] = (sign_raw(b'{"a":9007199254740993}', keys), "bad", False)
    out["signed lone surrogate"] = (sign_raw(b'{"a":"' + b"\\ud800" + b'"}', keys), "bad", False)
    out["signed deep nesting"] = (sign_raw(b"[" * 5000 + b"]" * 5000, keys), "bad", False)
    out["signed non-verdict bundle"] = (sign_raw(b"[1,2]", keys), "bad", False)
    weak = copy.deepcopy(good)
    weak["signer"]["ed25519"] = base64.b64encode(R.SPKI_PREFIX["ed25519"][0] + bytes([1]) + bytes(31)).decode()
    weak["signatures"]["ed25519"] = base64.b64encode(bytes([1]) + bytes(63)).decode()
    weak["signer"]["key_id"] = R.key_id(base64.b64decode(weak["signer"]["ed25519"]),
                                        base64.b64decode(weak["signer"]["ml_dsa_65"]))
    out["small-order Ed25519 key"] = (weak, "bad", False)
    stamped = copy.deepcopy(good)
    stamped["stamps"] = [{"time": "2024-01-01T00:00:00Z"}]
    out["unchecked time stamp"] = (stamped, "bad", False)
    typed = copy.deepcopy(good)
    typed["version"] = True
    out["version true"] = (typed, "bad", False)
    # Time stamps: real records stamped by FreeTSA and OpenTimestamps on 2026-12-15.
    fix = ROOT / "tests" / "fixtures"
    pending = json.loads((fix / "records" / "stamped.json").read_text())
    done = json.loads((fix / "records" / "stamped-bitcoin.json").read_text())
    out["stamped, Bitcoin pending"] = (pending, "ok", True)
    out["stamped, Bitcoin block"] = (done, "ok", True)
    flipped = copy.deepcopy(done)
    tok = bytearray(base64.b64decode(flipped["stamps"][0]["token"]))
    tok[-300] ^= 1
    flipped["stamps"][0]["token"] = base64.b64encode(bytes(tok)).decode()
    out["changed FreeTSA token"] = (flipped, "bad", False)
    trailing = copy.deepcopy(done)
    trailing["stamps"][0]["token"] = base64.b64encode(base64.b64decode(done["stamps"][0]["token"]) + b"\0\0").decode()
    out["FreeTSA token, trailing bytes"] = (trailing, "bad", False)
    extra = copy.deepcopy(done)
    extra["stamps"][0]["token"] = base64.b64encode(
        with_extra_cert(base64.b64decode(done["stamps"][0]["token"]), (fix / "keys" / "ec-cert.der").read_bytes())).decode()
    out["FreeTSA token, extra certificate"] = (extra, "bad", False)
    twice = copy.deepcopy(done)
    tok = base64.b64decode(done["stamps"][0]["token"])
    root = (ROOT / "src" / "pqdocket" / "data" / "freetsa-root.pem").read_text()
    root_der = base64.b64decode("".join(root.strip().splitlines()[1:-1]))
    twice["stamps"][0]["token"] = base64.b64encode(with_extra_cert(tok, root_der)).decode()
    out["FreeTSA token, root twice"] = (twice, "bad", False)
    elsewhere = copy.deepcopy(done)
    elsewhere["stamps"][1]["proof"] = base64.b64encode((fix / "ots" / "merkle2.txt.ots").read_bytes()).decode()
    out["Bitcoin proof of something else"] = (elsewhere, "bad", False)
    moved = copy.deepcopy(good)
    moved["stamps"] = copy.deepcopy(done["stamps"])
    out["stamps moved to another record"] = (moved, "bad", False)
    return out


def with_extra_cert(token: bytes, cert: bytes) -> bytes:
    """The token with one more certificate in its (unsigned) certificate list."""
    from pqdocket import tsa

    def enc(tag: int, body: bytes) -> bytes:
        n = len(body)
        if n < 0x80:
            return bytes([tag, n]) + body
        size = (n.bit_length() + 7) // 8
        return bytes([tag, 0x80 | size]) + n.to_bytes(size, "big") + body

    def start(t: tuple[int, int, int]) -> int:
        n = t[2] - t[1]
        return t[1] - (2 if n < 0x80 else 2 + (n.bit_length() + 7) // 8)

    _, s, e = tsa._tlv(token, 0, len(token))
    ci = tsa._kids(token, s, e)
    w = tsa._kids(token, ci[1][1], ci[1][2])[0]
    sd = tsa._kids(token, w[1], w[2])
    raw = [token[start(t):t[2]] for t in sd]
    raw[3] = enc(0xA0, token[sd[3][1]:sd[3][2]] + cert)
    return enc(0x30, token[start(ci[0]):ci[0][2]] + enc(0xA0, enc(0x30, b"".join(raw))))


def sign_raw(data: bytes, keys: Path) -> dict[str, Any]:
    """Sign arbitrary bundle bytes with a real key, bypassing canonical()."""
    import hashlib
    import subprocess
    digest = hashlib.sha256(data).hexdigest()
    msg = keys.parent / "msg"
    msg.write_bytes(R.message(digest))
    sigs = {}
    for alg, name in R.KEY_FILES.items():
        out = keys.parent / f"{alg}.sig"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(keys / name), "-rawin", "-in", str(msg),
                        "-out", str(out)], check=True)
        sigs[alg] = base64.b64encode(out.read_bytes()).decode()
    return {"format": R.RECORD_FORMAT, "version": 1, "bundle": base64.b64encode(data).decode(),
            "sha256": digest, "signer": R.load_public(keys), "signatures": sigs, "stamps": []}


def main() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        keys, other = base / "k1", base / "k2"
        R.keygen(keys)
        R.keygen(other)
        expected_id = R.load_public(keys)["key_id"]
        pages = {}
        for name, (rec, status, cli_ok) in cases(keys, other).items():
            path = base / (name.replace(" ", "_").replace(",", "") + ".html")
            path.write_text(R.render_html(rec), encoding="utf-8")
            pages[name] = (path, status)
            got = R.verify(rec).ok
            if got != cli_ok:
                failures += 1
                print(f"CLI  {name}: expected valid={cli_ok}, got {got}")
        with sync_playwright() as p:
            for engine in (p.chromium, p.firefox, p.webkit):
                browser = engine.launch()
                ctx = browser.new_context(offline=True)
                for name, (path, want) in pages.items():
                    page = ctx.new_page()
                    errors: list[str] = []
                    page.on("pageerror", lambda e, errors=errors: errors.append(str(e)))
                    page.on("console", lambda m, errors=errors: errors.append(m.text) if m.type == "error" else None)
                    dialogs: list[str] = []
                    page.on("dialog", lambda d, dialogs=dialogs: (dialogs.append(d.message), d.dismiss()))
                    page.goto(path.as_uri())
                    # A selector wait, not wait_for_function: the page's CSP forbids eval (Firefox enforces it).
                    page.wait_for_selector("#status:not(.checking)", state="attached", timeout=20000)
                    status = page.eval_on_selector("#status", "e => e.className.replace('status ', '')")
                    marks = page.eval_on_selector_all(".checks .mark", "els => els.map(e => e.textContent)")
                    page.fill("#expected", expected_id)
                    pin = page.eval_on_selector("#pin-result", "e => e.className")
                    want_pin = "pass" if name == "good" else None
                    ok = status == want and not dialogs and not errors
                    if name == "re-signed by another key":
                        ok = ok and "fail" in pin
                    if want_pin:
                        ok = ok and want_pin in pin
                    if name == "good":
                        page.set_viewport_size({"width": 360, "height": 800})
                        page.screenshot(path=str(ROOT / f"release-out/record-{engine.name}-360.png"), full_page=True) \
                            if os.environ.get("PQDOCKET_SCREENSHOTS") else None
                    print(f"{'ok  ' if ok else 'FAIL'} {engine.name:8} {name:32} page={status:5} {'/'.join(marks)}"
                          + (f" errors={errors}" if errors else "") + (f" dialogs={dialogs}" if dialogs else ""))
                    failures += not ok
                    page.close()
                # Review finding: a passing time stamp must never stand in for an Ed25519 check the
                # browser couldn't run. Same records, with Ed25519 removed from Web Crypto.
                ctx2 = browser.new_context(offline=True)
                ctx2.add_init_script("""(() => { const s = crypto.subtle, imp = s.importKey.bind(s);
                  s.importKey = (f, k, alg, ...r) => (alg && (alg.name || alg) === "Ed25519")
                    ? Promise.reject(new DOMException("unsupported", "NotSupportedError")) : imp(f, k, alg, ...r); })();""")
                for name in ("good", "stamped, Bitcoin pending", "stamped, Bitcoin block"):
                    path, _ = pages[name]
                    page = ctx2.new_page()
                    page.goto(path.as_uri())
                    page.wait_for_selector("#status:not(.checking)", state="attached", timeout=20000)
                    status = page.eval_on_selector("#status", "e => e.className.replace('status ', '')")
                    text = page.eval_on_selector("#checks", "e => e.innerText")
                    ok = status == "warn" and ("19:27:38" in text or name == "good")
                    print(f"{'ok  ' if ok else 'FAIL'} {engine.name:8} {'no Ed25519: ' + name:32} page={status}")
                    failures += not ok
                    page.close()
                ctx2.close()
                browser.close()
    print("browser check:", "all passed" if not failures else f"{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
