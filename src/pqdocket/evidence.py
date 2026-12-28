# SPDX-License-Identifier: Apache-2.0
"""Evidence gathering for claims: scan, imported CBOMs, and disproof checks.

One walk of the target records every file and everything left out (symlinks, unreadable
folders, dependency folders, pqdocket's own outputs), so nothing drops out silently.
Disproof checks look where the main scan is weakest: key files, build and deploy files,
TLS group lists and dependency manifests.
"""
from __future__ import annotations

import base64
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .cbom import CbomError, load_cbom
from .codeprint import fingerprint, git_head, snapshot
from .inventory import InventoryRecord, SourceDocument
from .keymaterial import der_file_facts, der_unread, pem_facts, unread_keys
from .models import Finding, ScanReport
from .record import is_record_file
from .scanner import BUILD_FILE, EXTENSIONS, KEY_FILE_NAMES, KEY_FILE_SUFFIXES, scan_path

MAX_TEXT_BYTES = 2_000_000
MAX_IMAGE_BYTES = 50_000_000
MAX_MARKER_BYTES = 5_000_000
CBOM_NAME = re.compile(r"(cbom|\.cdx|bom)[^/]*\.json$", re.IGNORECASE)

# Folders never read: version control and tool caches (not project content).
IGNORED_DIRS = {".git", ".hg", ".svn", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
# Folders holding third-party dependencies: out of scope, but always named in the limits.
DEPENDENCY_DIRS = {"node_modules", ".venv", "venv", "vendor", "site-packages"}

# Programming languages: text matching alone can't clear these, so for Verified a CBOM must speak for each file.
CODE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".java", ".kt", ".go",
                 ".rs", ".c", ".h", ".cpp", ".hpp", ".cs", ".php", ".rb", ".swift", ".sh"}
KE_PRIMITIVES = {"key-agree", "kem", "pke"}
KE_FAMILIES = {"RSAES-OAEP", "RSAES-PKCS1", "ECDH", "FFDH", "ECIES", "MQV", "X3DH", "ElGamal"}
SHOR = "vulnerable_to_large_scale_shor"
UNKNOWN = "unknown"

NON_CODE_SUFFIXES = {".md", ".rst", ".txt", ".adoc", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                     ".webp", ".pdf", ".csv", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".wav"}
NON_CODE_NAMES = re.compile(r"^(?:LICEN[CS]E|NOTICE|COPYING|AUTHORS|CHANGELOG|CONTRIBUTORS|\.gitignore|"
                            r"\.gitattributes|\.editorconfig)(?:[-.](?:mit|apache|apache-2\.0|bsd|gpl|lgpl|mpl|isc))?"
                            r"(?:\.(?:md|txt|rst|adoc))?$", re.IGNORECASE)
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf", ".woff", ".woff2", ".ttf", ".otf",
                  ".mp3", ".mp4", ".wav"}
SVG_SCRIPT = re.compile(r"(?i)<(?:[\w.-]{1,40}:)?script|<foreignObject|javascript:|\son[a-z]{3,20}\s*=")
OTHER_LANGUAGES = {"." + x for x in ["scala", "sc", "pl", "pm", "ex", "exs", "dart", "lua", "groovy", "kts", "clj", "hs", "ml", "fs", "vb", "r", "jl", "nim", "zig", "vue", "svelte", "cc", "cxx", "hh", "m", "mm", "bat", "ps1", "bash", "zsh", "asm", "s", "sql", "sol", "erl"]}
# What version-control and tool-cache folders normally hold, by file suffix. Anything else is a gap.
USUAL = {".git": {"", ".sample", ".lock", ".pack", ".idx", ".rev", ".graph", ".bitmap", ".mtimes", ".keep", ".worktree"},
         ".hg": {"", ".i", ".d", ".n", ".nd", ".cache", ".lock"}, ".svn": {"", ".db", ".svn-base", ".tmp"},
         "__pycache__": {".pyc", ".pyo"}, ".pytest_cache": {"", ".md", ".tag"},
         ".mypy_cache": {"", ".json", ".db", ".tag"}, ".ruff_cache": {"", ".tag"}}
MAX_CACHE_LOOK = 200_000
IMAGE_KEY = re.compile(rb"-----BEGIN |(?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d{3}) AAAA")
MANIFEST = re.compile(r"^(?:requirements.*\.txt|pyproject\.toml|setup\.cfg|Pipfile|package\.json|"
                      r"go\.mod|Cargo\.toml|pom\.xml|build\.gradle(?:\.kts)?|.*\.csproj|Gemfile|"
                      r"composer\.json)$", re.IGNORECASE)


@dataclass(frozen=True)
class Hit:
    """One piece of evidence: where, what, and whether it is certain."""
    location: str
    detail: str
    certain: bool = True


@dataclass
class Context:
    root: Path
    report: ScanReport
    cbom_sources: list[SourceDocument]
    records: list[InventoryRecord]            # all assets from other tools' CBOMs
    usable_records: list[InventoryRecord]     # those the operator gave that point at files here
    cbom_errors: list[str]
    files: list[Path]                         # every file considered (after exclusions)
    uncovered: list[str]                      # things nothing read: unknown types, symlinks, ...
    dependency_dirs: list[str]
    non_code: list[str]                       # documentation, images and licences: only searched for keys
    excluded: frozenset[Path] = frozenset()
    left_by_operator: int = 0                 # files the operator's --exclude left out
    unspoken: list[str] = field(default_factory=list)  # code files no CBOM and no --cbom-covers speaks for
    covers: list[str] = field(default_factory=list)    # the operator's --cbom-covers patterns
    code: dict[str, Any] = field(default_factory=dict)  # which code this is about (see codeprint)
    seen: dict[Path, tuple[int, ...] | None] = field(default_factory=dict)  # to notice changes during the check
    caches: list[str] = field(default_factory=list)  # version-control and cache folders
    doc_keys: list[Hit] = field(default_factory=list)  # keys found in documentation files
    folder_cbom: bool = False                 # a CBOM was found in the folder but not given with --cbom
    unread: set[str] = field(default_factory=set)      # files a check could not read
    _cache: dict[str, list[Hit]] = field(default_factory=dict)

    @property
    def external_cbom(self) -> bool:
        """True only if a CBOM the operator gave, from another tool, describes files in this folder.

        A CBOM merely found in the folder comes from what is being checked: it can count against a
        claim, never for it."""
        return bool(self.usable_records)

    @property
    def cbom_tools(self) -> str:
        names = sorted({t for s in self.cbom_sources for t in s.tools if not t.startswith("pqdocket")})
        return ", ".join(names) or "an unidentified tool"

    @property
    def gaps(self) -> list[str]:
        return sorted(set(self.uncovered) | self.unread | set(self.report.skipped))

    @property
    def coverage_gaps(self) -> int:
        return len(self.gaps)

    @property
    def unclassified(self) -> list[InventoryRecord]:
        """CBOM assets whose algorithm is unknown and that aren't signatures, hashes or MACs."""
        return [r for r in self.records if r.quantum_relevance == UNKNOWN
                and r.primitive not in {"signature", "hash", "mac"} | KE_PRIMITIVES]

    def findings(self, rule_ids: set[str]) -> list[Finding]:
        return [f for f in self.report.findings if f.rule_id in rule_ids]

    @property
    def base(self) -> Path:
        return self.root if self.root.is_dir() else self.root.parent

    def changed_since_start(self) -> bool:
        return snapshot(self.seen) != self.seen

    def rel(self, path: Path) -> str:
        return str(path.relative_to(self.root)) if self.root.is_dir() else path.name

    def read(self, path: Path) -> str:
        """File text for a check; files too big or unreadable become coverage gaps."""
        try:
            if path.stat().st_size <= MAX_TEXT_BYTES:
                return path.read_text("utf-8", errors="replace")
        except OSError:
            pass
        self.unread.add(f"{self.rel(path)} (not readable or larger than {MAX_TEXT_BYTES // 1_000_000} MB)")
        return ""

    def read_quietly(self, path: Path) -> str:
        """Text for a second look at a file the scan already read, or already counted as skipped."""
        try:
            return path.read_text("utf-8", errors="replace") if path.stat().st_size <= MAX_TEXT_BYTES else ""
        except OSError:
            return ""

    def cached(self, key: str, fn: Callable[[Context], list[Hit]]) -> list[Hit]:
        if key not in self._cache:
            self._cache[key] = fn(self)
        return self._cache[key]


# ---------------------------------------------------------------- gathering

def _is_own_output(path: Path) -> bool:
    """pqdocket's own JSON outputs, recognised by content, never by file name alone."""
    try:
        if path.stat().st_size > MAX_MARKER_BYTES:
            return False
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    for key in ("tool", "scanner", "generator"):
        if isinstance(data.get(key), dict) and data[key].get("name") == "pqdocket":
            return True
    if "pqdocket_claims_version" in data or data.get("record_type") == "pqdocket-release-evidence":
        return True
    meta = data.get("metadata")
    tools = meta.get("tools") if isinstance(meta, dict) else None
    comps = tools.get("components") if isinstance(tools, dict) else None
    return isinstance(comps, list) and any(isinstance(c, dict) and c.get("name") == "pqdocket" for c in comps)


@dataclass
class Walk:
    """Everything under a folder, each entry in exactly one place."""
    files: list[Path] = field(default_factory=list)
    links: list[Path] = field(default_factory=list)      # symlinks, sockets, pipes: never followed or opened
    odd: list[Path] = field(default_factory=list)        # unexpected files in cache or version-control folders
    unreadable: list[str] = field(default_factory=list)  # folders
    deps: list[str] = field(default_factory=list)
    caches: list[str] = field(default_factory=list)      # version-control and cache folders, always named


def _walk(root: Path) -> Walk:
    out = Walk()
    if root.is_file():
        out.files.append(root)
        return out

    def rel(path: Path) -> str:
        return str(path.relative_to(root))

    def unreadable(err: OSError) -> None:
        out.unreadable.append(rel(Path(str(err.filename))))

    for current, dirs, names in os.walk(root, onerror=unreadable):
        here = Path(current)
        keep = []
        for d in sorted(dirs):
            full = here / d
            if full.is_symlink():
                out.links.append(full)
            elif d in IGNORED_DIRS:
                out.caches.append(rel(full))
                _look_in_cache(full, out, unreadable)
            elif d in DEPENDENCY_DIRS:
                out.deps.append(rel(full))
            else:
                keep.append(d)
        dirs[:] = keep
        for n in sorted(names):
            full = here / n
            if n == ".git" and _is_git_pointer(full):
                out.caches.append(rel(full))
                continue
            (out.files if full.is_file() and not full.is_symlink() else out.links).append(full)
    return out


def _is_git_pointer(path: Path) -> bool:
    """A worktree or submodule has a small .git file that says where its real one is."""
    try:
        return not path.is_symlink() and path.is_file() and path.stat().st_size < 5000 and \
            re.fullmatch(rb"gitdir: [^\r\n]+\s*", path.read_bytes()) is not None
    except OSError:
        return False


def _look_in_cache(folder: Path, out: Walk, unreadable: Callable[[OSError], None]) -> None:
    """Find what doesn't belong in a version-control or cache folder. The rest is not read, and the
    folder is named in every verdict and comparison."""
    usual = USUAL[folder.name]
    git = folder.name == ".git"
    for current, dirs, names in os.walk(folder, onerror=unreadable):
        here = Path(current)
        inside = here.relative_to(folder).parts
        out.links += [here / d for d in dirs if (here / d).is_symlink()]
        if git and "logs" in dirs and (not inside or "modules" in inside):
            dirs.remove("logs")  # named after branches, and only text about them
        store = git and "objects" in inside
        refs = git and "refs" in inside
        for n in names:
            path = here / n
            if path.is_symlink() or not path.is_file():
                out.links.append(path)
                continue
            plain = Path(n).suffix == ""
            if refs:  # named after branches, so judged by size: a ref is one line
                odd = path.stat().st_size > 300
            elif git and inside[-1:] == ("hooks",):
                odd = not n.endswith(".sample")
            else:
                odd = Path(n).suffix.lower() not in usual or (plain and not store and _looks_live(path))
            if odd:
                out.odd.append(path)


def _looks_live(path: Path) -> bool:
    """A key or a script under a plain name."""
    try:
        if path.stat().st_size > MAX_CACHE_LOOK:
            return False
        data = path.read_bytes()
    except OSError:
        return True
    return data.startswith(b"#!") or b"-----BEGIN " in data


def _pattern(text: str) -> re.Pattern[str]:
    """A glob over paths with "/": * and ? stay inside one name, ** is any number of folders, and a
    pattern that names a folder means everything under it."""
    parts = [p for p in text.replace("\\", "/").split("/") if p not in ("", ".")]
    if text.startswith("/") or ".." in parts or not parts:
        raise ValueError(f"pattern {text!r} must be relative to the folder, e.g. \"src/**\"")
    out = ""
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        if part == "**":
            if last:
                return re.compile(out + ".*", re.DOTALL)
            if parts[i + 1] != "**":
                out += "(?:.*/)?"
            continue
        for piece in re.split(r"(\*+|\?|\[!?[^\]/]+\])", part):
            out += ("[^/]*" if piece.startswith("*") else "[^/]" if piece == "?" else
                    ("[^" + re.escape(piece[2:-1]).replace(r"\-", "-") + "]" if piece[1] == "!" else
                     "[" + re.escape(piece[1:-1]).replace(r"\-", "-") + "]")
                    if piece.startswith("[") and piece.endswith("]") and len(piece) > 2 else re.escape(piece))
        out += "(?:/.*)?" if last else "/"
    try:
        return re.compile(out, re.DOTALL)
    except re.error as exc:
        raise ValueError(f"pattern {text!r} is not valid ({exc})") from exc


def _matches(base: Path, files: list[Path], patterns: list[str]) -> set[Path]:
    """Files the patterns name, out of those the walk found, so never one behind a symlink."""
    compiled = [_pattern(p) for p in patterns]
    return {f for f in files if compiled and any(c.fullmatch(f.relative_to(base).as_posix()) for c in compiled)}


def _entry(path: Path) -> Path:
    """The path itself, with its folder resolved but not the last name: a link there stays a link."""
    path = Path(os.path.abspath(path.expanduser()))
    return path.parent.resolve() / path.name


def gather(root: Path, extra_cboms: list[Path], exclude: set[Path],
           exclude_globs: list[str] | None = None, cbom_covers: list[str] | None = None) -> Context:
    """Scan `root`, import CBOMs found in its top folder and the operator's own (`extra_cboms`).

    `exclude`: exact paths left out (claims file, output file). `exclude_globs`: patterns relative
    to `root` (e.g. "tests/**") left out of every check. `cbom_covers`: patterns for the files the
    operator says the CBOM tool read, since a CBOM lists only files where it found something.
    """
    root = root.expanduser().resolve()
    base = root if root.is_dir() else root.parent
    walk = _walk(root)
    files, deps = walk.files, walk.deps
    everything = [*walk.files, *walk.odd]
    by_operator = _matches(base, everything, exclude_globs or []) if root.is_dir() else set()

    def rel(path: Path) -> str:
        return path.relative_to(base).as_posix()

    left_out = [f"{rel(p)} (a symlink or special file, not followed)" for p in walk.links]
    left_out += [f"{name} (folder not readable)" for name in walk.unreadable]
    left_out += [f"{rel(p)} (unexpected in a version-control or cache folder, not read)" for p in walk.odd if p not in by_operator]
    outputs = {_entry(p) for p in exclude}  # what this run writes: named by the operator
    seen = snapshot(p for p in files if p not in outputs)
    mark = fingerprint(base, [p for p in [*files, *walk.odd] if p not in outputs], walk.links)
    left_out += [f"{name} (not readable)" for name in mark.unreadable]
    left_out += [f"{name} (too large to read)" for name in mark.too_large]
    code_id = {"fingerprint": mark.fingerprint, "files": len(files) + len(walk.odd) - len(outputs & set(files)),
               "git_head": git_head(root), "left_out": sorted(rel(p) for p in outputs if p.is_relative_to(base)),
               "exclude": list(exclude_globs or []), "dependency_folders": deps, "too_large": mark.too_large}
    excluded = set(outputs)
    excluded |= by_operator

    sources, records, given, errors = [], [], list[InventoryRecord](), []
    operator = {p.resolve() for p in extra_cboms}
    candidates = [p for p in files if p.parent == root and CBOM_NAME.search(p.name)
                  and p.resolve() not in operator and p not in by_operator] if root.is_dir() else []
    for path in [*candidates, *extra_cboms]:
        try:
            source, recs = load_cbom(path)
        except CbomError as exc:
            if path in extra_cboms:
                raise
            errors.append(str(exc))
            left_out.append(f"{path.name} (looks like a CBOM but can't be read as one)")
            continue
        excluded.add(path.resolve())
        if path.resolve() not in operator:
            left_out.append(f"{path.name} (a CBOM you didn't give: pass it with --cbom, or --exclude it)")
        if any(t.startswith("pqdocket") for t in source.tools):
            continue  # pqdocket's own CBOM repeats the lexical scan: not independent evidence
        sources.append(source)
        records.extend(recs)
        if path.resolve() in operator:
            given.extend(recs)

    # Files that look like pqdocket's own output or saved records are not scanned (they repeat old
    # findings), but anything can look like that, so each one the operator didn't name is a gap.
    own = {p for p in files if p not in excluded and (
        (p.suffix.lower() == ".json" and _is_own_output(p))
        or (p.suffix.lower() in (".json", ".html", ".htm") and is_record_file(p)))}
    left_out += [f"{rel(p)} (says it is pqdocket output, not read; delete it or --exclude it)" for p in sorted(own)]
    excluded |= own
    files = [p for p in files if p not in excluded]

    # Build files, manifests and key files get the full crypto rules too, not just their own patterns.
    include = frozenset(p.resolve() for p in files if p.suffix.lower() not in EXTENSIONS and (
        BUILD_FILE.match(p.name) or MANIFEST.match(p.name) or p.name in KEY_FILE_NAMES))
    report = scan_path(root, exclude=frozenset(excluded), include=include,
                       skip_dirs=IGNORED_DIRS | DEPENDENCY_DIRS)

    uncovered = list(left_out)
    non_code, doc_keys = list[str](), list[Hit]()
    for p in files:
        suffix = p.suffix.lower()
        if suffix in EXTENSIONS or p.resolve() in include or suffix in KEY_FILE_SUFFIXES:
            continue
        if (suffix in NON_CODE_SUFFIXES or NON_CODE_NAMES.match(p.name)) and \
                Path(p.stem).suffix.lower() not in EXTENSIONS | OTHER_LANGUAGES:
            non_code.append(rel(p))
            hits, gaps = _document(p, rel(p))
            doc_keys += hits
            uncovered += gaps
        else:
            uncovered.append(f"{rel(p)} (a kind of file pqdocket doesn't read)")

    code = {p.resolve() for p in files if p.suffix.lower() in CODE_SUFFIXES}
    known = {p.resolve() for p in files if p.suffix.lower() not in NON_CODE_SUFFIXES}
    usable, spoken = [], set[Path]()
    for r in given:
        here = _files_named(base, r) & known
        if here:
            usable.append(r)
            spoken |= here
    if root.is_dir():
        spoken |= _matches(base, everything, cbom_covers or [])
    ctx = Context(root, report, sources, records, usable, errors, files, uncovered, deps, non_code,
                  frozenset(excluded), left_by_operator=sum(p.is_relative_to(base) for p in by_operator),
                  unspoken=sorted(str(p.relative_to(base)) for p in code - spoken),
                  covers=list(cbom_covers or []), code=code_id, seen=seen, doc_keys=doc_keys, caches=walk.caches,
                  folder_cbom=len(records) > len(given))
    for p in files:
        if p.resolve() in include or p.suffix.lower() in EXTENSIONS | KEY_FILE_SUFFIXES:
            uncovered += [f"{ctx.rel(p)}:{n} (a key or certificate that can't be read)"
                          for n in unread_keys(ctx.read_quietly(p))]
        if p.suffix.lower() in KEY_FILE_SUFFIXES and _unread_der(p):
            uncovered.append(f"{ctx.rel(p)} (a key or certificate that can't be read in full)")
    return ctx


def _document(path: Path, name: str) -> tuple[list[Hit], list[str]]:
    """Documentation and images are not read for algorithm names (they talk about them), but a key in
    one is still a key, and an image can carry a script."""
    image = path.suffix.lower() in IMAGE_SUFFIXES
    try:
        if path.stat().st_size > (MAX_IMAGE_BYTES if image else MAX_TEXT_BYTES):
            return [], [f"{name} (too large to search for keys)"]
        raw = path.read_bytes()
    except OSError:
        return [], []  # already named as not readable
    if image and len(raw) > MAX_TEXT_BYTES:
        return [], [f"{name} (an image with a key marker in it)"] if IMAGE_KEY.search(raw) else []
    text = raw.decode("utf-8", errors="replace")
    facts = pem_facts(text)[0] + der_file_facts(raw)
    bare = "".join(text.split()) if len(text) < 20_000 else ""
    if re.fullmatch(r"[A-Za-z0-9+/]{40,}={0,2}", bare) and len(bare) % 4 == 0:
        facts += der_file_facts(base64.b64decode(bare))
    hits = [Hit(f"{name}:{f.line}", f.family, f.category == "key_establishment") for f in facts
            if f.relevance == SHOR and f.category in ("key_establishment", "public_key")]
    gaps = [f"{name}:{n} (a key or certificate that can't be read)" for n in unread_keys(text)]
    if path.suffix.lower() == ".svg" and SVG_SCRIPT.search(text):
        gaps.append(f"{name} (an image with a script in it)")
    if not image and "\0" in text:
        gaps.append(f"{name} (not plain text)")
    return hits, gaps


def _unread_der(path: Path) -> bool:
    try:
        return path.stat().st_size <= MAX_TEXT_BYTES and der_unread(path.read_bytes())
    except OSError:
        return False


CODE_LISTS = ("left_out", "exclude", "dependency_folders", "too_large")


def code_ok(code: Any) -> bool:
    return isinstance(code, dict) and isinstance(code.get("fingerprint"), str) and all(
        isinstance(code.get(k), list) and all(isinstance(x, str) for x in code[k]) for k in CODE_LISTS)


def _spelled(name: str) -> str:
    """A name the way a saved record spells it when it isn't valid text."""
    return name.encode("utf-8", "backslashreplace").decode("utf-8")


def compare_code(code: Any, folder: Path) -> tuple[bool, str]:
    """Is `folder` the code a signed verdict is about? Links and files left out with --exclude count too.

    Only what the check itself wrote (`left_out`) is skipped, and dependency folders are not opened;
    both are always named in the answer. A new dependency folder, or anything unreadable, is no match."""
    if not code_ok(code):
        return False, "this record doesn't say which code it is about (made by an older pqdocket)"
    root = folder.expanduser().resolve()
    if not root.exists():
        return False, f"{folder} does not exist"
    base = root if root.is_dir() else root.parent
    walk = _walk(root)
    skip = set(code["left_out"])
    files = [p for p in [*walk.files, *walk.odd] if _spelled(p.relative_to(base).as_posix()) not in skip]
    mark = fingerprint(base, files, walk.links)
    if walk.unreadable or mark.unreadable:
        return False, f"{folder} has parts that can't be read: {', '.join([*walk.unreadable, *mark.unreadable][:3])}"
    new = sorted({_spelled(d) for d in walk.deps} - set(code["dependency_folders"]))
    if new:
        return False, f"{folder} has dependency folders that weren't there when it was checked: {', '.join(new[:3])}"
    if mark.fingerprint != code["fingerprint"]:
        return False, f"{folder} is not the code that was checked ({len(files)} files here, {code.get('files')} then)"
    said = f"the {len(files)} files compared in {folder} are the ones that were checked."
    apart = [*walk.deps, *(f"the usual contents of {n}" for n in walk.caches), *(n for n in code["left_out"] if (base / n).exists()),
             *(f"{n} (size only)" for n in mark.too_large)]
    return True, said + (f" Not compared: {', '.join(apart)}." if apart else "")


def _files_named(base: Path, record: InventoryRecord) -> set[Path]:
    """Files under `base` that the record's occurrences point at."""
    out = set()
    for o in record.occurrences:
        location = Path(o.location)
        candidate = location if location.is_absolute() else (base / location).resolve()
        try:
            candidate.relative_to(base)
        except ValueError:
            continue
        if candidate.is_file():
            out.add(candidate.resolve())
    return out


def _grep(ctx: Context, files: list[Path], patterns: list[tuple[re.Pattern[str], str, bool]]) -> list[Hit]:
    hits = []
    for path in files:
        for number, line in enumerate(ctx.read(path).splitlines(), 1):
            for pattern, label, certain in patterns:
                if pattern.search(line):
                    hits.append(Hit(f"{ctx.rel(path)}:{number}", label, certain))
    return hits


# ---------------------------------------------------------------- disproof checks

KEY_PATTERNS = [
    (re.compile(r"-----BEGIN (?:X9\.42 )?DH PARAMETERS-----"), "Diffie-Hellman parameters", True),
    (re.compile(r"-----BEGIN RSA (?:PRIVATE|PUBLIC) KEY-----"), "RSA key", False),
    (re.compile(r"-----BEGIN EC (?:PRIVATE KEY|PARAMETERS)-----"), "EC key", False),
    (re.compile(r"-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----"), "private key (algorithm not shown)", False),
    (re.compile(r"-----BEGIN PUBLIC KEY-----"), "public key (algorithm not shown)", False),
    (re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"), "OpenSSH private key (type not shown)", False),
    (re.compile(r"\bssh-rsa AAAA"), "SSH RSA key", False),
    (re.compile(r"\becdsa-sha2-nistp\d+ AAAA"), "SSH ECDSA key", False),
]


def key_material(ctx: Context) -> list[Hit]:
    files = [p for p in ctx.files if p.suffix.lower() in KEY_FILE_SUFFIXES or p.name in KEY_FILE_NAMES
             or (p.suffix == "" and not BUILD_FILE.match(p.name))]
    hits = _grep(ctx, files, KEY_PATTERNS)
    found = {h.location.rsplit(":", 1)[0] for h in hits}
    # A conventionally named key file is evidence even if its format isn't recognised.
    hits += [Hit(ctx.rel(p), "key file (format not recognised)", False)
             for p in ctx.files if p.name in KEY_FILE_NAMES and ctx.rel(p) not in found]
    return hits


# Gaps between command words are bounded (.{0,512}): an unbounded .* made a long hostile line quadratic.
BUILD_PATTERNS = [
    (re.compile(r"\bopenssl\s+dhparam\b"), "openssl dhparam (DH parameters)", True),
    (re.compile(r"\bssl_dhparam\b"), "web server DH parameters (ssl_dhparam)", True),
    (re.compile(r"\bssl_ecdh_curve\b"), "web server ECDH curve setting (ssl_ecdh_curve)", True),
    (re.compile(r"\bopenssl\s+ecparam\b"), "openssl ecparam (EC key generation)", False),
    (re.compile(r"\bgenpkey\b.{0,512}-algorithm\s+(?:DH|DHX|X25519|X448)\b", re.IGNORECASE),
     "openssl genpkey DH/X25519", True),
    (re.compile(r"\bopenssl\s+genrsa\b|\bgenpkey\b.{0,512}-algorithm\s+RSA\b", re.IGNORECASE),
     "RSA key generation", False),
    (re.compile(r"\bssh-keygen\b.{0,512}-t\s*(?:rsa|ecdsa|dsa)\b", re.IGNORECASE), "ssh-keygen RSA/ECDSA/DSA key", False),
    (re.compile(r"\bopenssl\s+req\b.{0,512}-newkey\s+(?:rsa|ec)\b", re.IGNORECASE),
     "certificate request with RSA/EC key", False),
]


def build_files(ctx: Context) -> list[Hit]:
    return _grep(ctx, [p for p in ctx.files if BUILD_FILE.match(p.name)], BUILD_PATTERNS)


GROUP_LINE = re.compile(r"(?i)(groups|curves|ecdh_curve|curvepreferences|supported_groups)")
CLASSICAL_GROUP = re.compile(r"(?i)\b(x25519|x448|p-?256|p-?384|p-?521|secp(?:256|384|521)r1|prime256v1|"
                             r"curvep(?:256|384|521))\b")
HYBRID_GROUP = re.compile(r"(?i)mlkem|kyber")
GROUP_FILES = {".conf", ".cnf", ".yaml", ".yml", ".toml", ".ini", ".json", ".go", ".py", ".js", ".ts",
               ".java", ".rs", ".c", ".h"}


def fallback_groups(ctx: Context) -> list[Hit]:
    """Group lists that offer classical groups without a hybrid ML-KEM group on the same line."""
    hits = []
    for path in ctx.files:
        if path.suffix.lower() not in GROUP_FILES:
            continue
        for number, line in enumerate(ctx.read(path).splitlines(), 1):
            if GROUP_LINE.search(line) and CLASSICAL_GROUP.search(line) and not HYBRID_GROUP.search(line):
                hits.append(Hit(f"{ctx.rel(path)}:{number}", "classical-only group list", True))
    return hits


KEM_PROVIDERS = re.compile(r"(?i)(liboqs|oqs-python|\boqs\b|pqcrypto|kyber-py|@noble/post-quantum|"
                           r"\bml-?kem\b|crystals-kyber|pqc_kyber|bcprov|bouncycastle|cloudflare/circl)")
SIG_PROVIDERS = re.compile(r"(?i)(liboqs|oqs-python|\boqs\b|pqcrypto|dilithium-py|@noble/post-quantum|"
                           r"\bml-?dsa\b|\bslh-?dsa\b|bcprov|bouncycastle|cloudflare/circl)")
GO_WITH_MLKEM = re.compile(r"^go\s+1\.(2[4-9]|[3-9]\d)\b", re.MULTILINE)


def _providers(ctx: Context, pattern: re.Pattern[str]) -> list[Hit]:
    hits = []
    for path in ctx.files:
        if not MANIFEST.match(path.name):
            continue
        text = ctx.read(path)
        for number, line in enumerate(text.splitlines(), 1):
            match = pattern.search(line)
            if match:
                hits.append(Hit(f"{ctx.rel(path)}:{number}", f"dependency {match.group(1)}", False))
        if pattern is KEM_PROVIDERS and path.name == "go.mod" and GO_WITH_MLKEM.search(text):
            hits.append(Hit(ctx.rel(path), "Go 1.24+ (standard library crypto/mlkem)", False))
    return hits


def kem_providers(ctx: Context) -> list[Hit]:
    return _providers(ctx, KEM_PROVIDERS)


def sig_providers(ctx: Context) -> list[Hit]:
    return _providers(ctx, SIG_PROVIDERS)


# ---------------------------------------------------------------- record helpers

def record_ke(record: InventoryRecord) -> bool | None:
    """True: certainly classical key establishment; False: possibly; None: not KE evidence."""
    if record.quantum_relevance == UNKNOWN and record.primitive in KE_PRIMITIVES:
        return False  # it is key establishment, of a kind nobody has named
    if record.quantum_relevance != SHOR or record.asset_type == "certificate":
        return None
    if record.primitive in KE_PRIMITIVES or record.algorithm_family in KE_FAMILIES:
        return True
    if record.primitive in {"signature", "hash", "mac"}:
        return None
    return False


def record_location(record: InventoryRecord) -> str:
    if record.occurrences:
        o = record.occurrences[0]
        return f"{o.location}:{o.line}" if o.line else o.location
    return f"{Path(record.provenance.source_file).name} ({record.name})"
