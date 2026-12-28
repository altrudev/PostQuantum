# SPDX-License-Identifier: Apache-2.0
"""Claims: proposal, the claims file, plain-English input, and evaluation."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .evidence import (
    SHOR,
    Context,
    Hit,
    build_files,
    fallback_groups,
    kem_providers,
    key_material,
    record_ke,
    record_location,
    sig_providers,
)
from .models import utc_now

CLAIMS_FILE = "pqdocket-claims.json"
CLAIMS_VERSION = "1.0.0"
MAX_CLAIMS_BYTES = 5_000_000
VERDICTS_VERSION = "1.1.0"
VERDICTS = ("verified", "partial", "unknown", "not_compliant")
LABELS = {"verified": "Verified", "partial": "Partly shown", "unknown": "Unknown",
          "not_compliant": "Not met"}
CBOM_TOOLS = "a language-aware scanner such as CBOMkit or Keylens"


class ClaimError(ValueError):
    """A claim or claims file pqdocket cannot use."""


@dataclass
class Claim:
    id: str
    template: str
    statement: str
    scope: dict[str, str]
    source: str = "auto"       # auto | manual
    enabled: bool = True
    added_at: str = field(default_factory=utc_now)


@dataclass
class Disproof:
    check: str
    result: str                # no_counter_evidence | counter_evidence | not_applicable
    findings: list[str] = field(default_factory=list)


@dataclass
class Verdict:
    claim_id: str
    template: str
    statement: str
    scope: dict[str, str]
    verdict: str
    headline: str
    evidence: list[str] = field(default_factory=list)
    missing: list[dict[str, str]] = field(default_factory=list)   # {what, next_step}
    disproof: list[Disproof] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- templates

TEMPLATES = {
    "no-classical-key-establishment": "{target} has no classical key establishment",
    "uses-ml-kem": "{target} uses ML-KEM",
    "uses-pqc-signatures": "{target} uses post-quantum signatures",
    "negotiates-hybrid-mlkem": "{target} negotiates hybrid ML-KEM",
}
# What each template is about. Never read from the claims file: it decides which checks apply.
TEMPLATE_KIND = {t: "endpoint" if t == "negotiates-hybrid-mlkem" else "folder" for t in TEMPLATES}
KEM_RULES = {"PQC-KEM-001", "PQC-HYB-001"}
SIG_RULES = {"PQC-SIG-004", "PQC-SIG-005", "PQC-SIG-006"}


def make_claim(template: str, target: str, kind: str, source: str = "auto") -> Claim:
    slug = re.sub(r"[^a-z0-9.:-]+", "-", target.lower()).strip("-") or "target"
    return Claim(f"{template}@{slug}", template, TEMPLATES[template].format(target=target),
                 {"kind": kind, "target": target}, source)


def propose(ctx: Context) -> list[Claim]:
    target = ctx.root.name or str(ctx.root)
    claims = [make_claim("no-classical-key-establishment", target, "folder")]
    families = {r.algorithm_family for r in ctx.records}
    if ctx.findings(KEM_RULES | {"PQC-KEM-002"}) or "ML-KEM" in families:
        claims.append(make_claim("uses-ml-kem", target, "folder"))
    if ctx.findings(SIG_RULES | {"PQC-SIG-007"}) or families & {"ML-DSA", "SLH-DSA", "Falcon"}:
        claims.append(make_claim("uses-pqc-signatures", target, "folder"))
    return claims


# ---------------------------------------------------------------- claims file

def load_claims(path: Path) -> list[Claim]:
    if path.is_symlink():
        raise ClaimError(f"{path} is a symlink; pqdocket won't read or write a claims file through one")
    if not path.exists():
        return []
    try:
        if path.stat().st_size > MAX_CLAIMS_BYTES:
            raise ClaimError(f"{path} is too large to be a claims file")
        data = json.loads(path.read_text("utf-8"))
        if set(data) - {"pqdocket_claims_version", "note", "claims"}:
            raise ValueError("it holds something other than claims")
        if not isinstance(data.get("note", ""), str) or not isinstance(data.get("pqdocket_claims_version", ""), str):
            raise TypeError("its note and version must be text")
        claims = [Claim(**c) for c in data["claims"]]
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise ClaimError(f"{path}: not a valid pqdocket claims file ({exc})") from exc
    for c in claims:
        problems = [name for name, ok in (
            ("id", isinstance(c.id, str) and c.id),
            ("template", isinstance(c.template, str) and c.template in TEMPLATES),
            ("statement", isinstance(c.statement, str)), ("source", c.source in ("auto", "manual")),
            ("enabled", isinstance(c.enabled, bool)),
            ("scope", isinstance(c.scope, dict) and c.scope.get("kind") in ("folder", "endpoint")
             and isinstance(c.scope.get("target"), str))) if not ok]
        if problems:
            raise ClaimError(f"{path}: claim {c.id!r} has invalid {', '.join(problems)} "
                             "(enabled must be true or false, without quotes)")
    # The file says which claims to check, not what they mean: wording, ID and kind are always pqdocket's own.
    out: dict[str, Claim] = {}
    for c in claims:
        own = make_claim(c.template, c.scope["target"], TEMPLATE_KIND[c.template], c.source)
        if own.id in out:
            raise ClaimError(f"{path}: {own.statement!r} is listed twice")
        own.enabled, own.added_at = c.enabled, c.added_at
        out[own.id] = own
    return list(out.values())


def save_claims(path: Path, claims: list[Claim]) -> None:
    if path.is_symlink():
        raise ClaimError(f"{path} is a symlink; pqdocket won't read or write a claims file through one")
    data = {"pqdocket_claims_version": CLAIMS_VERSION,
            "note": "Claims pqdocket checks. Set \"enabled\": false to turn one off; it is then listed as not "
                    "checked. The wording is pqdocket's own: changing \"statement\" has no effect.",
            "claims": [asdict(c) for c in claims]}
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def merge(existing: list[Claim], proposed: list[Claim]) -> tuple[list[Claim], list[Claim]]:
    """Keep every existing claim (including disabled and manual); add new proposals."""
    known = {c.id for c in existing}
    added = [c for c in proposed if c.id not in known]
    return existing + added, added


# ---------------------------------------------------------------- plain English

_ENGLISH = [
    (re.compile(r"^\s*(?P<t>[a-z0-9][\w.-]*\.[a-z]{2,}(?::\d+)?)\s+(?:uses|negotiates|supports|offers)\s+"
                r"hybrid\s+(?:ml-?kem|pqc?|post-quantum)(?:\s+tls)?\s*\.?\s*$", re.IGNORECASE),
     "negotiates-hybrid-mlkem", "endpoint"),
    (re.compile(r"^\s*(?:(?P<t>.+?)\s+(?:has|uses)\s+)?no\s+classical\s+key\s+(?:exchange|establishment|agreement)"
                r"\s*\.?\s*$", re.IGNORECASE), "no-classical-key-establishment", "folder"),
    (re.compile(r"^\s*(?:(?P<t>.+?)\s+)?uses?\s+ml-?kem\s*\.?\s*$", re.IGNORECASE), "uses-ml-kem", "folder"),
    (re.compile(r"^\s*(?:(?P<t>.+?)\s+)?(?:uses?|signs?\s+with)\s+(?:pqc|post-quantum|pq|ml-?dsa|slh-?dsa)"
                r"\s+signatures?\s*\.?\s*$", re.IGNORECASE), "uses-pqc-signatures", "folder"),
]


def parse_claim(text: str, default_target: str) -> Claim:
    for pattern, template, kind in _ENGLISH:
        match = pattern.match(text)
        if match:
            target = (match.group("t") or "").strip() or default_target
            if kind == "endpoint" and ":" not in target:
                target += ":443"
            return make_claim(template, target, kind, source="manual")
    examples = "\n".join(f"  - {t.format(target='<target>')}" for t in TEMPLATES.values())
    raise ClaimError(f"Could not understand: {text!r}\nSupported claims:\n{examples}\n"
                     "e.g. pqdocket claim \"api.example.com uses hybrid ML-KEM\"")


# ---------------------------------------------------------------- evaluation

def _unique(hits: list[Hit]) -> list[Hit]:
    """One entry per location; a certain hit wins over a possible one at the same place."""
    best: dict[str, Hit] = {}
    for h in hits:
        if h.location not in best or (h.certain and not best[h.location].certain):
            best[h.location] = h
    return list(best.values())


def _fmt(hits: list[Hit], limit: int = 5) -> list[str]:
    out = [f"{h.detail} at {h.location}" for h in hits[:limit]]
    if len(hits) > limit:
        out.append(f"... and {len(hits) - limit} more")
    return out


def _lexical(ctx: Context, rule_ids: set[str], certain: bool) -> list[Hit]:
    return [Hit(f"{f.evidence.path}:{f.evidence.line_start}", f.algorithm_family, certain)
            for f in ctx.findings(rule_ids)]


def _ke_findings(ctx: Context, certain: bool) -> list[Hit]:
    """Every scan finding, text match or parsed key, that is classical key establishment for certain, or
    possibly (RSA and EC are also used for signatures)."""
    category = "key_establishment" if certain else "public_key"
    return [Hit(f"{f.evidence.path}:{f.evidence.line_start}", f.algorithm_family, certain)
            for f in ctx.report.findings if f.quantum_relevance == SHOR and f.category == category]


def _scope_note(ctx: Context) -> str:
    s = ctx.report.summary
    note = (f"Scope: {s.files_scanned} files read in {ctx.root.name or ctx.root} at evaluation time; "
            "does not cover the internals of dependencies, runtime configuration or deployed services.")
    if ctx.non_code:
        names = ", ".join(ctx.non_code[:200]) + (f" and {len(ctx.non_code) - 200} more" if len(ctx.non_code) > 200 else "")
        note += (f" {len(ctx.non_code)} documentation, image or licence file(s) were searched for PEM and SSH keys but not read "
                 f"for algorithm names: {names}.")
    if ctx.caches:
        note += f" The usual contents of version-control and cache folders were not read: {', '.join(ctx.caches)}."
    if ctx.dependency_dirs:
        note += f" Dependency folders not read: {', '.join(ctx.dependency_dirs)}."
    if ctx.records:
        note += f" CBOM evidence from {ctx.cbom_tools} is taken as given; pqdocket does not re-run that tool."
    if ctx.covers:
        note += f" The operator states that the CBOM tool read: {', '.join(ctx.covers)}."
    left_out = sorted(_rel(ctx.root, p) for p in ctx.excluded if _inside(ctx.root, p))
    if left_out:
        shown = ", ".join(left_out[:200]) + (f" and {len(left_out) - 200} more" if len(left_out) > 200 else "")
        note += f" Not read (claims file, pqdocket's own outputs, --exclude, CBOM inputs): {shown}."
    return note


def _inside(root: Path, path: Path) -> bool:
    try:
        path.relative_to(root if root.is_dir() else root.parent)
        return True
    except ValueError:
        return False


def _rel(root: Path, path: Path) -> str:
    return str(path.relative_to(root if root.is_dir() else root.parent))


def _coverage_gap(ctx: Context) -> dict[str, str] | None:
    if not ctx.coverage_gaps:
        return None
    gaps = ctx.gaps
    examples = "; ".join(gaps[:3]) + (" ..." if len(gaps) > 3 else "")
    return {"what": f"{len(gaps)} item(s) nothing read"
                    f"{f': {examples}' if examples else ''}",
            "next_step": "Cover them with a CBOM from " + CBOM_TOOLS + ", or confirm they hold no cryptography"}


def _cbom_gap(ctx: Context) -> dict[str, str]:
    if ctx.folder_cbom:
        return {"what": "A CBOM you vouch for (the one found in this folder counts only against a claim)",
                "next_step": "If you made that CBOM or trust it, pass it yourself: pqdocket check . --cbom <file>"}
    if ctx.records:  # a CBOM was given, but none of its assets point at files in this folder
        return {"what": "A CBOM describing this folder (the CBOM given points at files that are not here)",
                "next_step": f"Run {CBOM_TOOLS} on this exact folder and re-run: pqdocket check . --cbom <file>"}
    return {"what": "Language-aware evidence (pqdocket's own scan is text matching only)",
            "next_step": f"Run {CBOM_TOOLS} on this folder and re-run: pqdocket check . --cbom <file>"}


def _unspoken_gap(ctx: Context) -> dict[str, str] | None:
    if not ctx.external_cbom or not ctx.unspoken:
        return None
    n = len(ctx.unspoken)
    return {"what": f"{n} code file(s) the CBOM says nothing about: {', '.join(ctx.unspoken[:3])}"
                    + (" ..." if n > 3 else ""),
            "next_step": f"If {ctx.cbom_tools} read them and found no cryptography, say so with --cbom-covers "
                         "\"src/**\"; otherwise add a CBOM from a tool that reads that language"}


def _unclassified_gap(ctx: Context) -> dict[str, str] | None:
    items = ctx.unclassified
    if not items:
        return None
    return {"what": f"{len(items)} CBOM asset(s) of unknown algorithm: {', '.join(r.name for r in items[:3])}"
                    + (" ..." if len(items) > 3 else ""),
            "next_step": "Find out what they are, and name the algorithm in the CBOM"}


def _no_classical_ke(claim: Claim, ctx: Context) -> Verdict:
    v = Verdict(claim.id, claim.template, claim.statement, claim.scope, "unknown", "",
                limitations=[_scope_note(ctx)])
    keys, builds = ctx.cached("keys", key_material), ctx.cached("builds", build_files)
    v.disproof = [
        Disproof("key files (RSA/EC keys, DH parameters, SSH keys)",
                 "counter_evidence" if keys else "no_counter_evidence", _fmt(keys)),
        Disproof("build and deploy files (openssl, ssh-keygen, web server DH/ECDH settings)",
                 "counter_evidence" if builds else "no_counter_evidence", _fmt(builds)),
    ]
    imported = [(r, record_ke(r)) for r in ctx.records]
    certain = _unique(_ke_findings(ctx, True)
               + [Hit(record_location(r), f"{r.name} (CBOM)") for r, ke in imported if ke is True]
               + [h for h in keys + builds + ctx.doc_keys if h.certain])
    taken = {h.location for h in certain}
    possible = _unique([h for h in _ke_findings(ctx, False)
                + [Hit(record_location(r), f"{r.name} (CBOM)", False) for r, ke in imported if ke is False]
                + [h for h in keys + builds + ctx.doc_keys if not h.certain] if h.location not in taken])
    if certain:
        v.verdict = "not_compliant"
        v.headline = f"Classical key establishment found in {len(certain)} place(s)"
        v.evidence = _fmt(certain + possible)
        v.missing = [{"what": "Migration of these uses",
                      "next_step": "Move key exchange to ML-KEM or hybrid X25519MLKEM768, then re-run pqdocket check"}]
        return v
    if possible:
        v.verdict = "unknown"
        v.headline = f"{len(possible)} place(s) may use classical key establishment"
        v.evidence = _fmt(possible)
        step = ("Review these locations: are they key exchange or signatures?" if ctx.external_cbom else
                f"Run {CBOM_TOOLS} to tell key exchange from signatures, then: pqdocket check . --cbom <file>")
        v.missing = [{"what": "Whether these are classical key exchange or signatures", "next_step": step}]
        return v
    gaps = [g for g in (None if ctx.external_cbom else _cbom_gap(ctx), _unspoken_gap(ctx),
                       _unclassified_gap(ctx), _coverage_gap(ctx)) if g]
    v.evidence = [f"No classical key establishment in {ctx.report.summary.files_scanned} scanned files"]
    if ctx.external_cbom:
        v.evidence.append(f"No classical key establishment in {len(ctx.records)} CBOM assets from {ctx.cbom_tools} "
                          f"({len(ctx.usable_records)} point at files in this folder)")
    v.evidence.append("Disproof checks found no counter-evidence")
    if gaps:
        v.verdict, v.missing = "partial", gaps
        v.headline = "No classical key establishment found, but the evidence is incomplete"
    else:
        v.verdict = "verified"
        v.headline = "No classical key establishment, confirmed by scan, CBOM and disproof checks"
        if ctx.left_by_operator:
            v.headline += f", leaving out {ctx.left_by_operator} file(s) by --exclude"
        if ctx.covers:
            v.headline += ", and your statement of what the CBOM tool read"
        if ctx.dependency_dirs:
            v.headline += f"; {len(ctx.dependency_dirs)} dependency folder(s) not read"
    return v


def _uses_pqc(claim: Claim, ctx: Context, *, kind: str) -> Verdict:
    kem = kind == "kem"
    name = "ML-KEM" if kem else "post-quantum signatures"
    rules = KEM_RULES if kem else SIG_RULES
    families = {"ML-KEM"} if kem else {"ML-DSA", "SLH-DSA", "Falcon"}
    pre_rule, pre_name = ("PQC-KEM-002", "Kyber") if kem else ("PQC-SIG-007", "Dilithium")
    v = Verdict(claim.id, claim.template, claim.statement, claim.scope, "unknown", "",
                limitations=[_scope_note(ctx)])

    lexical = _lexical(ctx, rules, False)
    cbom = [Hit(record_location(r), f"{r.name} (CBOM)") for r in ctx.usable_records
            if r.algorithm_family in families]
    providers = ctx.cached("kem_providers" if kem else "sig_providers",
                           kem_providers if kem else sig_providers)
    pre = _lexical(ctx, {pre_rule}, True)
    v.disproof = [Disproof(f"pre-standard {pre_name} names (not interoperable with the final standard)",
                           "counter_evidence" if pre else "no_counter_evidence", _fmt(pre))]
    fallback: list[Hit] = []
    if kem:
        fallback = ctx.cached("fallback", fallback_groups)
        v.disproof.append(Disproof("TLS group lists offering only classical groups",
                                   "counter_evidence" if fallback else "no_counter_evidence", _fmt(fallback)))
    cbom_families = {r.algorithm_family for r in ctx.usable_records}
    has_draft = bool(ctx.findings({"PQC-SIG-006"})) or "Falcon" in cbom_families
    has_final = bool(ctx.findings({"PQC-SIG-004", "PQC-SIG-005"})) or bool(cbom_families & {"ML-DSA", "SLH-DSA"})
    draft_only = not kem and has_draft and not has_final

    if not lexical and not cbom:
        v.verdict = "not_compliant" if pre else "unknown"
        v.headline = (f"Only pre-standard {pre_name} found, not {name}" if pre
                      else f"No evidence of {name}")
        v.evidence = _fmt(pre)
        v.missing = [{"what": f"Use of {name}",
                      "next_step": f"Migrate to the final standard ({'FIPS 203' if kem else 'FIPS 204/205'})"}]
        return v
    v.evidence = _fmt(cbom + lexical) + _fmt(providers, 3)
    gaps = []
    if not cbom:
        gaps.append(_cbom_gap(ctx))
    if not providers:
        gaps.append({"what": f"A {name} provider in the dependency files",
                     "next_step": "Add or pin the library that implements it (e.g. liboqs, BouncyCastle, "
                                  "@noble/post-quantum, Go 1.24+ crypto/mlkem)"})
    if draft_only:
        gaps.append({"what": "A final standard: FN-DSA (FIPS 206) is still a draft",
                     "next_step": "Track FIPS 206, or add ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"})
    if pre or fallback:
        gaps.append({"what": "Counter-evidence from disproof checks (see below)",
                     "next_step": "Remove pre-standard names and classical-only fallbacks, or document why they remain"})
    if gaps:
        v.verdict, v.missing = "partial", gaps
        v.headline = f"{name} referenced, not yet fully shown"
    else:
        v.verdict = "verified"
        v.headline = f"{name} in use, confirmed by CBOM, provider and disproof checks"
    return v


def _hybrid_endpoint(claim: Claim, ctx: Context) -> Verdict:
    host = claim.scope.get("target", "<host:443>")
    return Verdict(
        claim.id, claim.template, claim.statement, claim.scope, "unknown",
        "Needs an observed TLS handshake; pqdocket can't collect one yet",
        missing=[{"what": f"A TLS handshake with {host} showing X25519MLKEM768 negotiated",
                  "next_step": f"pqdocket collect tls {host} (planned, R5). Until then: "
                               f"openssl s_client -connect {host} -groups X25519MLKEM768 "
                               "(OpenSSL 3.5+) shows the negotiated group"}],
        disproof=[Disproof("classical-only fallback on the endpoint", "not_applicable",
                           ["Runs with the TLS collector (R5)"])],
        limitations=["Scope: one endpoint on one date; says nothing about other endpoints or signatures."])


EVALUATORS = {
    "no-classical-key-establishment": _no_classical_ke,
    "uses-ml-kem": lambda c, ctx: _uses_pqc(c, ctx, kind="kem"),
    "uses-pqc-signatures": lambda c, ctx: _uses_pqc(c, ctx, kind="sig"),
    "negotiates-hybrid-mlkem": _hybrid_endpoint,
}


def evaluate(claims: list[Claim], ctx: Context) -> dict[str, Any]:
    verdicts = []
    for claim in claims:
        if not claim.enabled:
            verdicts.append(Verdict(
                claim.id, claim.template, claim.statement, claim.scope, "unknown",
                "Not checked: this claim is turned off in the claims file",
                missing=[{"what": "A check of this claim", "next_step": "Set \"enabled\": true in the claims file"}],
                limitations=["Not evaluated: turned off by whoever wrote the claims file."]))
            continue
        if claim.template not in EVALUATORS:
            raise ClaimError(f"Unknown claim template {claim.template!r} in claim {claim.id}")
        here = ctx.root.name or str(ctx.root)
        if claim.scope.get("kind") == "folder" and claim.scope.get("target") != here:
            verdicts.append(Verdict(
                claim.id, claim.template, claim.statement, claim.scope, "unknown",
                f"This claim is about {claim.scope.get('target')!r}, but the folder checked is {here!r}",
                missing=[{"what": f"Evidence from {claim.scope.get('target')!r} itself",
                          "next_step": f"Run pqdocket check in the {claim.scope.get('target')!r} project folder, "
                                       "or remove this claim from the claims file"}],
                limitations=["Not evaluated: claim target and checked folder differ."]))
            continue
        verdicts.append(EVALUATORS[claim.template](claim, ctx))
    if ctx.changed_since_start():
        raise ClaimError("files changed while they were being checked; run the check again")
    s = ctx.report.summary
    counts = {k: sum(v.verdict == k for v in verdicts) for k in VERDICTS}
    out: dict[str, Any] = plain({
        "schema_version": VERDICTS_VERSION,
        "tool": {"name": "pqdocket", "version": __version__},
        "evaluated_at": utc_now(),
        "target": str(ctx.root),
        "signed": False,
        "signing_note": "Unsigned. To sign with your own key: pqdocket keygen, then pqdocket check --sign.",
        "inputs": {
            "scan_schema_version": ctx.report.schema_version,
            "files_scanned": s.files_scanned, "files_skipped": s.files_skipped,
            "files_not_scanned": s.files_not_scanned,
            "cbom_sources": [{"path": src.path, "sha256": src.sha256, "tools": list(src.tools)}
                             for src in ctx.cbom_sources],
            "cbom_errors": ctx.cbom_errors,
            "code": ctx.code,
        },
        "summary": counts,
        "verdicts": [asdict(v) for v in verdicts],
    })
    return out


def plain(value: Any) -> Any:
    """File names that aren't valid text would stop the verdicts from being saved or signed: spell them out."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    return [plain(v) for v in value] if isinstance(value, (list, tuple)) else value
