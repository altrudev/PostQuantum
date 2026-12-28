# SPDX-License-Identifier: Apache-2.0
import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .cbom import CbomError, import_cboms, report_to_cbom
from .claims import (
    CLAIMS_FILE,
    LABELS,
    ClaimError,
    evaluate,
    load_claims,
    merge,
    parse_claim,
    plain,
    propose,
    save_claims,
)
from .evidence import code_ok, compare_code, gather
from .record import (
    RecordError,
    add_stamps,
    default_keys_dir,
    format_key_id,
    keygen,
    keys_encrypted,
    load_record,
    make_bundle,
    merge_stamps,
    sign,
    verify,
    write_record,
)
from .release import SIGNATURE_FILE, verify_release
from .scanner import scan_path

MARKS = {"verified": "[ok]", "partial": "[~]", "unknown": "[?]", "not_compliant": "[x]"}


def _say(text: str, err: bool = False) -> None:
    """Print one line. Names come from the checked folder and from other people's records, so anything
    that could start a new line or steer the terminal is shown as an escape."""
    body = text.lstrip("\n")
    shown = "".join(c if c.isprintable() or (err and c == "\n") else c.encode("unicode_escape").decode() for c in body)
    print("\n" * (len(text) - len(body)) + shown, file=sys.stderr if err else sys.stdout)


def _emit(data: dict[str, Any], output: str | None, label: str) -> None:
    rendered = json.dumps(plain(data), indent=2, ensure_ascii=False) + "\n"
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
        print(f"{label} written to {output}")
    else:
        print(rendered, end="")


def _claims_path(target: Path, explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    return (target if target.is_dir() else target.parent) / CLAIMS_FILE


def _print_verdicts(result: dict[str, Any], details: bool, signing: bool = False) -> None:
    rows = result["verdicts"]
    name = Path(result["target"]).name or result["target"]
    _say(f"pqdocket check - {name} - {len(rows)} claim(s)")
    _say("")
    for v in rows:
        _say(f"{MARKS[v['verdict']]} {v['statement']}: {LABELS[v['verdict']]}")
        _say(f"    {v['headline']}")
        for line in v["evidence"][: (None if details else 2)]:
            _say(f"    - {line}")
        for gap in v["missing"][: (None if details else 1)]:
            _say(f"    Missing: {gap['what']}")
            _say(f"    Next: {gap['next_step']}")
        if details:
            for d in v["disproof"]:
                _say(f"    Disproof - {d['check']}: {d['result'].replace('_', ' ')}")
                for f in d["findings"]:
                    _say(f"        {f}")
            for lim in v["limitations"]:
                _say(f"    Limits: {lim}")
        _say("")
    counts = ", ".join(f"{n} {LABELS[k].lower()}" for k, n in result["summary"].items() if n)
    _say(f"Summary: {counts or 'no claims enabled'}")
    if not signing:
        _say(result["signing_note"])
    if result["inputs"]["cbom_errors"]:
        _say("CBOM files skipped: " + "; ".join(result["inputs"]["cbom_errors"]))


STAMP_HELP = ("also get outside time stamps (FreeTSA and Bitcoin via OpenTimestamps): only a hash is sent, "
              "but those services see your IP address")
PRIVACY = ("Time stamps: only a hash is sent; FreeTSA, the OpenTimestamps calendars and (to complete it) "
           "Bitcoin explorers see your IP address and that the request comes from pqdocket.")


def _write_signed(result: dict[str, Any], record_path: str, keys: str | None, stamp: bool = False,
                  checked_now: bool = False) -> None:
    folder = Path(keys).expanduser() if keys else default_keys_dir()
    record = sign(make_bundle(result, checked_now), folder, ask_passphrase(folder))
    html = Path(record_path)
    said = []
    if stamp:
        _say(PRIVACY)
        said = add_stamps(record)
    json_path = write_record(record, html)
    for line in said:
        _say(f"  {line}")
    _say(f"Signed record written to {html} and {json_path}")
    _say(f"Signer key ID: {format_key_id(record['signer']['key_id'])}")


def ask_passphrase(folder: Path) -> str | None:
    """The key's passphrase, asked on the terminal, if the key has one."""
    if not keys_encrypted(folder):
        return None
    import getpass
    return getpass.getpass(f"Passphrase for the key in {folder}: ")


def _stamp_existing(path: Path) -> None:
    loaded = load_record(path)
    bundle_kind = _record_kind(loaded.record)
    if bundle_kind == "release":  # a release signature is a .json file only, no page
        if path.suffix.lower() != ".json":
            raise RecordError("a release signature is a .json file")
        check = verify(loaded.record, kind="release")
        if not check.ok:
            raise RecordError("this signature does not verify, so it won't be stamped: " + "; ".join(check.problems))
        _say(PRIVACY)
        said = add_stamps(loaded.record)
        write_release_signature(loaded.record, path, replace=True)
        for line in said:
            _say(f"  {line}")
        _say(f"Updated {path}")
        return
    is_page = path.suffix.lower() in (".html", ".htm")
    sibling = path.with_suffix(".json") if is_page else path.with_suffix(".html")
    _say(PRIVACY)
    said = merge_stamps(loaded.record, load_record(sibling).record) if sibling.exists() else []
    check = verify(loaded.record)
    if not check.ok:
        raise RecordError("this record does not verify, so it won't be stamped: " + "; ".join(check.problems))
    said += add_stamps(loaded.record)
    html = path if is_page else sibling
    json_path = write_record(loaded.record, html)
    for line in said:
        _say(f"  {line}")
    _say(f"Updated {html} and {json_path}")


def _record_kind(record: dict[str, Any]) -> str:
    """Which kind the signed bundle says it is (only to choose how to check it; verify() then
    requires that kind)."""
    import base64
    try:
        data = json.loads(base64.b64decode(record.get("bundle", ""), validate=True))
    except (ValueError, TypeError):
        return "verdicts"
    return "release" if isinstance(data, dict) and data.get("bundle_type") == "pqdocket-release" else "verdicts"


def write_release_signature(record: dict[str, Any], path: Path, replace: bool = False) -> None:
    if path.exists() and not replace:
        raise RecordError(f"{path} already exists")
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _verify_release(folder: Path, key_id: str | None, online: bool, signature: str | None,
                    version: str | None = None, signed_before: str | None = None,
                    allow_unstamped: bool = False) -> int:
    if key_id is None or not key_id.strip():
        raise RecordError("--key-id is required: the release key ID published in RELEASE-KEY-ID and on altru.dev")
    before = None
    if signed_before:
        from datetime import UTC, datetime
        try:
            before = datetime.fromisoformat(signed_before)
            before = before if before.tzinfo else before.replace(tzinfo=UTC)  # keep a given offset
        except ValueError as exc:
            raise RecordError("--signed-before takes a date like 2027-03-01 or 2027-03-01T12:00") from exc
    if online:
        _say("Checking the Bitcoin stamp online: block heights are sent to public explorers.")
    check = verify_release(folder, key_id, online=online, signature=Path(signature) if signature else None,
                           version=version, signed_before=before, require_stamp=not allow_unstamped)
    for name, passed, detail in check.record.checks:
        _say(f"{'[ok]' if passed else '[x] '} {name}: {detail}")
    for name, detail in check.record.notes:
        _say(f"[--] {name}: {detail}")
    marks = {"ok": "[ok]", "missing": "[--]", "changed": "[x] ", "symlink": "[x] ", "not covered": "[x] "}
    words = {"ok": "matches the signature", "missing": "not in this folder (not checked)",
             "changed": "DIFFERENT from what was signed", "symlink": "is not a plain file (link or folder)",
             "not covered": "NOT covered by the signature: delete it or don't trust it"}
    for name, state in check.files:
        _say(f"{marks[state]} {name}: {words[state]}")
    if check.record.ok:
        rel = check.record.bundle["release"]
        _say(f"\nRelease: {rel['name']} {rel['tag']}, commit {rel['commit']}, signed at "
              f"{check.record.bundle['created_at']} (signer's clock)")
    if check.ok:
        good = sum(1 for _, st in check.files if st == "ok")
        when = "; ".join(f"existed by {t:%Y-%m-%d %H:%M:%S} UTC ({n})" for n, t in check.record.existed_by)
        if check.record.bitcoin:
            when = "; ".join(filter(None, [when, f"in Bitcoin block {check.record.bitcoin.height}"]))
        when = when or "NO TIME STAMP (only allowed for a dry run)"
        _say(f"Valid for {good} of {len(check.record.bundle['release']['artifacts'])} signed files, signed by the "
              f"key ID you gave, {when}.")
        _say("Check this is the version you meant: an older genuine release also checks as valid. The newest is "
              "listed at https://github.com/altrudev/PostQuantum/releases (or pass --version).")
        return 0
    _say("\nNOT VALID: " + "; ".join(check.record.problems + check.problems))
    return 1


def _which_code(verdicts: dict[str, Any], folder: Path | None) -> bool:
    """Say which code a genuine record is about; with --code, whether `folder` is that code."""
    inputs = verdicts.get("inputs")
    code = inputs.get("code") if isinstance(inputs, dict) else None
    if isinstance(code, dict):
        _say(f"\nCode checked: {code.get('files')} files, fingerprint {code.get('fingerprint')}")
        if code.get("git_head"):
            _say(f"  its .git named commit {code['git_head']} (what the folder said, not checked)")
        apart = [f"{title}: {', '.join(map(str, code[k]))}" for k, title in (
            ("exclude", "left out of the check by --exclude"), ("dependency_folders", "dependency folders not read"),
            ("too_large", "too large to read"), ("left_out", "written by the check itself")) if code_ok(code) and code[k]]
        if apart:
            _say("  Not part of the check - " + "; ".join(apart))
    else:
        _say("\nCode checked: not recorded (made by an older pqdocket)")
    if verdicts.get("signed_from") == "file":
        _say("  Signed from a saved verdicts file, which could have been edited after the check.")
    if folder is None:
        if isinstance(code, dict):
            _say("  To check that a folder is this code: add --code <folder>")
        return True
    same, said = compare_code(code, folder)
    _say(f"{'[ok]' if same else '[x] '} Code: {said}")
    return same


def _verify(path: Path, key_id: str | None, online: bool = False, folder: Path | None = None) -> int:
    if key_id is not None and not key_id.strip():
        raise RecordError("--key-id is empty; give the full key ID the signer published")
    loaded = load_record(path)
    if _record_kind(loaded.record) == "release":
        raise RecordError("this is a signed release, not verdicts: use pqdocket verify-release")
    if online and any(isinstance(st, dict) and st.get("type") == "opentimestamps"
                      for st in loaded.record.get("stamps") or []):
        _say("Checking the Bitcoin stamp online: block heights are sent to public explorers.")
    result = verify(loaded.record, key_id, online=online)
    for name, passed, detail in result.checks:
        _say(f"{'[ok]' if passed else '[x] '} {name}: {detail}")
    for name, detail in result.notes:
        _say(f"[--] {name}: {detail}")
    page_ok = loaded.page in (None, "exact")
    if loaded.page is not None:
        _say("[ok] Page: exactly what this pqdocket makes for the signed record" if page_ok
              else f"[x]  Page: {loaded.page}; what it shows can't be trusted")
    if not loaded.record.get("stamps"):
        _say("[--] Outside time stamps: none (the signing time is the signer's own statement)")
    bundle = result.bundle
    verdicts = bundle.get("verdicts", {}) if isinstance(bundle.get("verdicts"), dict) else {}
    if result.ok:
        _say("\nSigned verdicts:")
        for v in verdicts.get("verdicts", []):
            if isinstance(v, dict):
                _say(f"  {LABELS.get(str(v.get('verdict')), v.get('verdict'))}: {v.get('statement')}")
    code_ok = _which_code(verdicts, folder) if result.ok else True
    if result.ok and page_ok and not code_ok:
        _say("\nNOT VALID FOR THIS FOLDER: the record is genuine, but not shown to be about this code.")
        return 1
    if result.ok and page_ok:
        parts = [f"existed by {t:%Y-%m-%d %H:%M:%S} UTC ({n})" for n, t in result.existed_by]
        if result.bitcoin:
            parts.append(f"in Bitcoin block {result.bitcoin.height}, mined around "
                         f"{result.bitcoin.mined:%Y-%m-%d %H:%M} UTC")
        when = "; ".join(parts) if parts else f"signed at {bundle.get('created_at', '?')} (signer's clock)"
        _say(f"\nValid: unchanged since signing, signed by key {format_key_id(result.key_id)}, {when}.")
        if not result.key_pinned:
            _say("Who signed it is not checked: pass --key-id with the ID the signer gave you.")
        return 0
    if result.ok:
        _say("\nNOT VALID AS A PAGE: the first signed record found in the file is genuine (verdicts above), "
              "but the page was changed, so what a browser shows may differ. Use the .json copy or the "
              "verdicts printed here.")
        return 1
    _say("\nNOT VALID: " + "; ".join(result.problems))
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqdocket")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Work out which claims apply, check them, and show the verdicts")
    check.add_argument("target", nargs="?", default=".")
    check.add_argument("--cbom", action="append", default=[], help="CBOM from another tool (repeatable)")
    check.add_argument("--claims", help=f"claims file (default: {CLAIMS_FILE} in the target folder)")
    check.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                       help='leave files out, relative to the target, e.g. "tests/**" (repeatable)')
    check.add_argument("--cbom-covers", action="append", default=[], metavar="GLOB",
                       help='files you know the --cbom tool read, e.g. "src/**" (repeatable); a CBOM lists only '
                            "files where it found something, and your statement is written into the verdict")
    check.add_argument("--no-save", action="store_true", help="do not create or update the claims file")
    check.add_argument("--details", action="store_true", help="show all evidence, disproof checks and limits")
    check.add_argument("--output", help="write the full verdicts as JSON")
    check.add_argument("--sign", action="store_true",
                       help="also write a signed, self-checking record (needs a key: pqdocket keygen)")
    check.add_argument("--record", default="pqdocket-record.html",
                       help="where --sign writes the record (default: pqdocket-record.html, plus .json)")
    check.add_argument("--keys", help="signing key folder (default: ~/.config/pqdocket/keys)")
    check.add_argument("--stamp", action="store_true", help=STAMP_HELP)

    kg = sub.add_parser("keygen", help="Make your own signing key (Ed25519 + ML-DSA-65) for records")
    kg.add_argument("--keys", help="key folder (default: ~/.config/pqdocket/keys)")
    kg.add_argument("--passphrase", action="store_true",
                    help="protect the private keys with a passphrase (asked twice; needed each time you sign)")

    sg = sub.add_parser("sign", help="Sign verdicts saved with check --output as a record")
    sg.add_argument("verdicts", help="verdicts JSON from pqdocket check --output")
    sg.add_argument("--record", default="pqdocket-record.html")
    sg.add_argument("--keys", help="signing key folder (default: ~/.config/pqdocket/keys)")
    sg.add_argument("--stamp", action="store_true", help=STAMP_HELP)

    st = sub.add_parser("stamp", help="Add outside time stamps to a record, or complete its Bitcoin stamp")
    st.add_argument("record", help="the record's .html or .json (both copies are updated)")

    vf = sub.add_parser("verify", help="Check a signed record (.html or .json)")
    vf.add_argument("record")
    vf.add_argument("--key-id", help="the signer key ID you expect (get it from the signer, not the record)")
    vf.add_argument("--code", metavar="FOLDER", help="also check that this folder is the code that was checked")
    vf.add_argument("--online", action="store_true",
                    help="also check the Bitcoin time stamp against block headers from public explorers")

    vr = sub.add_parser("verify-release", help="Check downloaded pqdocket release files against their signature")
    vr.add_argument("folder", nargs="?", default=".", help="folder with the downloaded files (default: here)")
    vr.add_argument("--key-id", help="the release key ID published in SECURITY.md and on altru.dev")
    vr.add_argument("--signature", help=f"signature file (default: {SIGNATURE_FILE} in the folder)")
    vr.add_argument("--online", action="store_true", help="also check the Bitcoin time stamp")
    vr.add_argument("--version", help="fail unless the signature is for this version, e.g. 0.8.0")
    vr.add_argument("--signed-before", metavar="DATE",
                    help="fail unless FreeTSA shows it existed before DATE (UTC), e.g. a retired key's date")

    claim = sub.add_parser("claim", help='Add a claim in plain English, e.g. "api.example.com uses hybrid ML-KEM"')
    claim.add_argument("text")
    claim.add_argument("--target", default=".", help="project folder (default: current folder)")
    claim.add_argument("--claims", help=f"claims file (default: {CLAIMS_FILE} in the project folder)")

    scan = sub.add_parser("scan", help="Scan a local source directory or file")
    scan.add_argument("target")
    scan.add_argument("--format", choices=("json", "cbom"), default="json",
                      help="json: pqdocket report (default); cbom: CycloneDX 1.7 CBOM")
    scan.add_argument("--output")

    imp = sub.add_parser("import", help="Import CycloneDX CBOMs into a normalized inventory")
    imp.add_argument("cboms", nargs="+", help="CycloneDX 1.6 or 1.7 JSON files")
    imp.add_argument("--output")

    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            keys = Path(args.keys).expanduser() if args.keys else default_keys_dir()
            phrase = None
            if args.passphrase:
                import getpass
                phrase = getpass.getpass("Passphrase for the new key: ")
                if len(phrase) < 12 or phrase != getpass.getpass("Same passphrase again: "):
                    raise RecordError("the passphrases differ or are shorter than 12 characters")
            public = keygen(keys, phrase)
            _say(f"Signing key made in {keys} (Ed25519 + ML-DSA-65). Keep the .pem files private.")
            _say(f"Key ID: {format_key_id(public['key_id'])}")
            _say("Publish this key ID where people who check your records can find it.")
        elif args.command == "sign":
            result = json.loads(Path(args.verdicts).read_text("utf-8"))
            if not isinstance(result, dict) or "verdicts" not in result:
                raise RecordError(f"{args.verdicts} is not verdicts from pqdocket check --output")
            _write_signed(result, args.record, args.keys, args.stamp)
        elif args.command == "stamp":
            _stamp_existing(Path(args.record))
        elif args.command == "verify":
            return _verify(Path(args.record), args.key_id, args.online, Path(args.code) if args.code else None)
        elif args.command == "verify-release":
            return _verify_release(Path(args.folder), args.key_id, args.online, args.signature, args.version,
                                   args.signed_before)
        elif args.command == "import":
            _emit(import_cboms(args.cboms).to_dict(), args.output, "Inventory")
        elif args.command == "scan":
            report = scan_path(args.target)
            data = report_to_cbom(report) if args.format == "cbom" else report.to_dict()
            _emit(data, args.output, "CBOM" if args.format == "cbom" else "Report")
        elif args.command == "claim":
            target = Path(args.target).expanduser().resolve()
            path = _claims_path(target, args.claims)
            new = parse_claim(args.text, target.name or str(target))
            claims, added = merge(load_claims(path), [new])
            save_claims(path, claims)
            state = "Added" if added else "Already present"
            _say(f"Understood as: {new.statement}  [{new.template}, {new.scope['kind']}]")
            _say(f"{state} in {path}. Run: pqdocket check")
        else:
            target = Path(args.target).expanduser().resolve()
            path = _claims_path(target, args.claims)
            exclude = {path} | ({Path(args.output)} if args.output else set())
            if args.sign:
                record = Path(args.record)
                exclude |= {record, record.with_suffix(".json")}
            if args.cbom_covers and not args.cbom:
                raise ClaimError("--cbom-covers says what the --cbom tool read, so it needs --cbom")
            out = Path(args.output) if args.output else None
            if out and out.is_symlink() and out.parent.resolve().is_relative_to(target):
                raise ClaimError(f"{out} is a symlink inside the checked folder; choose another --output")
            ctx = gather(target, [Path(p) for p in args.cbom], exclude=exclude, exclude_globs=args.exclude,
                         cbom_covers=args.cbom_covers)
            claims, added = merge(load_claims(path), propose(ctx))
            if not args.no_save and (added or not path.exists()):
                save_claims(path, claims)
                _say(f"Saved {len(added)} new claim(s) to {path}")
                _say("")
            result = evaluate(claims, ctx)
            _print_verdicts(result, args.details, args.sign)
            if args.output:
                Path(args.output).write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                                             encoding="utf-8")
                _say(f"Verdicts written to {args.output}")
            if args.sign:
                _write_signed(result, args.record, args.keys, args.stamp, checked_now=True)
    except BrokenPipeError:  # output piped into e.g. `head`
        return 0
    except RecursionError:
        _say("pqdocket: error: a file is nested too deeply to read", err=True)
        return 2
    except (OSError, ValueError) as exc:  # CbomError, ClaimError and RecordError are ValueErrors
        kind = ("import" if isinstance(exc, CbomError) else "claim" if isinstance(exc, ClaimError)
                else "record" if isinstance(exc, RecordError) else "error")
        _say(f"pqdocket: {kind}: {exc}", err=True)
        return 2
    return 0
