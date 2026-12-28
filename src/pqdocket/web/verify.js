// SPDX-License-Identifier: Apache-2.0
// Checks a pqdocket record inside its own page, offline: content hash, Ed25519 (WebCrypto) and
// ML-DSA-65 (noble, bundled above) signatures over b"pqdocket-record-v1\n" + hex SHA-256.
// Everything is shown with textContent; nothing from the record is ever parsed as HTML.
(() => {
  "use strict";
  const DOMAIN = "pqdocket-record-v1\n";
  const KEY_DOMAIN = "pqdocket-key-v1\n";
  const SPKI = {
    ed25519: ["302a300506032b6570032100", 32],
    ml_dsa_65: ["308207b2300b0609608648016503040312038207a100", 1952],
  };
  const SIG_LENGTH = { ed25519: 64, ml_dsa_65: 3309 };
  const LABELS = { verified: "Verified", partial: "Partly shown", unknown: "Unknown", not_compliant: "Not met" };
  const enc = new TextEncoder();
  const $ = (id) => document.getElementById(id);

  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = String(text);
    return node;
  };
  const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
  const b64 = (s) => {
    if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4) throw new Error("not base64");
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };
  const concat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let i = 0;
    for (const p of parts) { out.set(p, i); i += p.length; }
    return out;
  };
  const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  const keysAre = (o, names) => o && typeof o === "object" && !Array.isArray(o) &&
    Object.keys(o).sort().join(",") === [...names].sort().join(",");

  // Same rules as pqdocket's canonical(): sorted ASCII keys, no spaces, integers only.
  const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
  const canon = (v, depth = 0) => {
    if (depth > 64) throw new Error("nested too deep");
    if (Array.isArray(v)) return "[" + v.map((x) => canon(x, depth + 1)).join(",") + "]";
    if (v && typeof v === "object") {
      return "{" + Object.keys(v).sort().map((k) => {
        if (!/^[\x00-\x7f]*$/.test(k)) throw new Error("non-ASCII key");
        return JSON.stringify(k) + ":" + canon(v[k], depth + 1);
      }).join(",") + "}";
    }
    if (typeof v === "number" && !Number.isSafeInteger(v)) throw new Error("not an exact integer");
    if (typeof v === "string" && LONE_SURROGATE.test(v)) throw new Error("broken text");
    return JSON.stringify(v);
  };

  // Ed25519 keys of small order verify any signature; refuse them (and y >= p) like pqdocket does.
  const P = (1n << 255n) - 19n;
  const leInt = (bytes) => bytes.reduceRight((n, b) => (n << 8n) | BigInt(b), 0n);
  const SMALL_Y = new Set([0n, 1n, P - 1n,
    leInt(unhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")),
    leInt(unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))]);
  const weakEd25519 = (raw) => {
    const y = Uint8Array.from(raw);
    y[31] &= 0x7f;
    const n = leInt(y);
    return n >= P || SMALL_Y.has(n);
  };
  const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  const groupId = (id) => id.replace(/(.{4})(?=.)/g, "$1 ");
  const normId = (s) => s.replace(/[\s:-]/g, "").toLowerCase();

  const results = [];
  const byName = new Map();
  const check = (name, state, detail) => {
    results.push(state);
    byName.set(name, state);
    const li = el("li");
    li.append(el("span", "mark " + state, { pass: "Pass", fail: "Fail", skip: "Not run", info: "Note" }[state]));
    const body = el("div");
    body.append(el("h3", "", name), el("div", "detail", detail));
    li.append(body);
    $("checks").append(li);
  };

  const setStatus = (cls, title, text) => {
    $("status").className = "status " + cls;
    $("status-title").textContent = title;
    $("status-text").textContent = text;
  };

  const renderBundle = (bundle) => {
    const v = bundle.verdicts || {};
    const meta = $("meta");
    const row = (k, val) => { meta.append(el("dt", "", k), el("dd", "", val)); };
    row("Project", String(v.target || "").split("/").filter(Boolean).pop() || v.target || "?");
    row("Folder checked", v.target || "?");
    row("Signed at (stated by signer)", bundle.created_at || "?");
    row("Checked with", "pqdocket " + ((bundle.pqdocket || {}).version || "?"));
    const inputs = v.inputs || {};
    row("Files read", `${inputs.files_scanned ?? "?"} read, ${inputs.files_skipped ?? "?"} skipped, ${inputs.files_not_scanned ?? "?"} not readable by pqdocket`);
    const code = inputs.code && typeof inputs.code === "object" ? inputs.code : null;
    row("Code fingerprint", code ? `${code.fingerprint} (${code.files} files)` : "not recorded (older pqdocket)");
    if (code && code.git_head) row("Git commit", `${code.git_head} (what the folder said, not checked)`);
    const listed = (k) => (code && Array.isArray(code[k]) ? code[k].map(String).join(", ") : "");
    if (listed("exclude")) row("Left out by --exclude", listed("exclude"));
    if (listed("dependency_folders")) row("Dependency folders not read", listed("dependency_folders"));
    if (listed("too_large")) row("Too large to read", listed("too_large"));
    if (v.signed_from === "file") row("Signed from", "a saved verdicts file, which could have been edited after the check");
    const box = $("verdicts");
    const list = Array.isArray(v.verdicts) ? v.verdicts : [];
    if (!list.length) box.append(el("p", "sub", "No claims were checked."));
    for (const item of list) {
      const div = el("div", "verdict");
      const state = String(item.verdict || "unknown");
      div.append(el("span", "label " + state.replace(/[^a-z_]/g, ""), LABELS[state] || state));
      div.append(el("h3", "", item.statement || "(no statement)"));
      if (item.headline) div.append(el("p", "", item.headline));
      const section = (title, items, fmt) => {
        if (!Array.isArray(items) || !items.length) return;
        div.append(el("p", "sub", title));
        const ul = el("ul");
        for (const x of items) ul.append(el("li", "", fmt(x)));
        div.append(ul);
      };
      section("Evidence", item.evidence, (x) => x);
      section("Missing evidence and next steps", item.missing, (x) => `${x.what || ""} - next: ${x.next_step || ""}`);
      section("Attempts to disprove it", item.disproof,
        (x) => `${x.check || ""}: ${String(x.result || "").replace(/_/g, " ")}`);
      section("Limits", item.limitations, (x) => x);
      box.append(div);
    }
  };

  const run = async () => {
    let record;
    try {
      record = JSON.parse($("pqdocket-record").textContent);
    } catch {
      check("Format", "fail", "the record in this page is not valid JSON");
      return finish();
    }
    if (!keysAre(record, ["format", "version", "bundle", "sha256", "signer", "signatures", "stamps"]) ||
        record.format !== "pqdocket-record" || record.version !== 1 ||
        !keysAre(record.signer, ["key_id", "ed25519", "ml_dsa_65"]) ||
        !keysAre(record.signatures, ["ed25519", "ml_dsa_65"]) ||
        !/^[0-9a-f]{64}$/.test(String(record.sha256)) || !/^[0-9a-f]{64}$/.test(String(record.signer.key_id))) {
      check("Format", "fail", "not a well-formed version 1 pqdocket record");
      return finish();
    }
    const STAMP_FIELDS = { rfc3161: ["type", "authority", "token"], opentimestamps: ["type", "proof"] };
    const kinds = new Set();
    const stampsOk = Array.isArray(record.stamps) && record.stamps.length <= 2 && record.stamps.every((st) => {
      const kind = st && st.type;
      if (!Object.hasOwn(STAMP_FIELDS, kind) || kinds.has(kind) || !keysAre(st, STAMP_FIELDS[kind])) return false;
      kinds.add(kind);
      return Object.values(st).every((v) => typeof v === "string") && (kind !== "rfc3161" || st.authority === "freetsa.org");
    });
    if (!stampsOk) {
      check("Format", "fail", "the time stamps are not in the expected form");
      return finish();
    }
    let data, keys = {}, sigs = {};
    try {
      data = b64(record.bundle);
      for (const alg of Object.keys(SPKI)) {
        const spki = b64((record.signer || {})[alg]);
        const [prefix, size] = SPKI[alg];
        if (spki.length !== prefix.length / 2 + size || !same(spki.subarray(0, prefix.length / 2), unhex(prefix))) {
          throw new Error(`${alg} public key has the wrong form`);
        }
        if (alg === "ed25519" && weakEd25519(spki.subarray(spki.length - 32))) {
          throw new Error("Ed25519 public key is a weak (small-order or non-canonical) point");
        }
        keys[alg] = spki;
        sigs[alg] = b64((record.signatures || {})[alg]);
      }
    } catch (e) {
      check("Format", "fail", e.message);
      return finish();
    }

    let bundle = {}, canonOk = false;
    try {
      bundle = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(data));
      const again = enc.encode(canon(bundle));
      canonOk = same(again, data);  // duplicate keys, spacing or key order would change the bytes
    } catch { /* reported below */ }
    const kindOk = canonOk && bundle && typeof bundle === "object" && !Array.isArray(bundle) &&
      bundle.bundle_type === "pqdocket-verdicts" && bundle.bundle_version === 1 &&
      bundle.verdicts && typeof bundle.verdicts === "object" && !Array.isArray(bundle.verdicts);
    renderBundle(kindOk ? bundle : {});

    if (!globalThis.crypto || !crypto.subtle) {
      check("Content hash", "skip", "this browser offers no Web Crypto here");
      return finish();
    }
    const digest = hex(await sha256(data));
    const hashOk = digest === record.sha256;
    check("Content hash", hashOk ? "pass" : "fail", hashOk ? "SHA-256 " + digest : "the verdicts were changed after signing");

    check("Canonical form", canonOk ? "pass" : "fail", canonOk ? "verdicts are in canonical form"
      : "verdicts are not in canonical form, so what is shown might not be what was signed");
    check("Contents", kindOk ? "pass" : "fail", kindOk ? "pqdocket verdicts, bundle version 1" : "not pqdocket verdicts");

    const kid = hex(await sha256(concat(enc.encode(KEY_DOMAIN), keys.ed25519, keys.ml_dsa_65)));
    const kidOk = record.signer.key_id === kid;
    check("Signer key ID", kidOk ? "pass" : "fail", kidOk ? groupId(kid) : "the stated key ID does not match the keys");

    const msg = enc.encode(DOMAIN + digest);
    try {
      const key = await crypto.subtle.importKey("spki", keys.ed25519, { name: "Ed25519" }, false, ["verify"]);
      const good = sigs.ed25519.length === SIG_LENGTH.ed25519 &&
        await crypto.subtle.verify({ name: "Ed25519" }, key, sigs.ed25519, msg);
      check("Ed25519 signature", good ? "pass" : "fail", good ? "valid" : "does not verify");
    } catch {
      check("Ed25519 signature", "skip", "this browser can't check Ed25519; use pqdocket verify");
    }
    try {
      const raw = keys.ml_dsa_65.subarray(keys.ml_dsa_65.length - SPKI.ml_dsa_65[1]);
      const good = sigs.ml_dsa_65.length === SIG_LENGTH.ml_dsa_65 &&
        pqdocketNoble.ml_dsa65.verify(sigs.ml_dsa_65, msg, raw);
      check("ML-DSA-65 signature", good ? "pass" : "fail", good ? "valid (post-quantum)" : "does not verify");
    } catch {
      check("ML-DSA-65 signature", "fail", "does not verify");
    }
    if (!record.stamps.length) {
      check("Outside time stamps", "skip", "none: the signing time is the signer's own statement");
    } else {
      await checkStamps(record, sigs, digest);
    }

    const input = $("expected");
    const pin = () => {
      const want = normId(input.value);
      const out = $("pin-result");
      if (!want) {
        out.className = "pin-result";
        out.textContent = "Without it, this page proves the record is unchanged, not who signed it.";
      } else if (want === kid && kidOk) {
        out.className = "pin-result pass";
        out.textContent = "Matches: signed by the key you expected.";
      } else {
        out.className = "pin-result fail";
        out.textContent = `Doesn't match: this record was signed by ${groupId(kid)}.`;
      }
    };
    input.addEventListener("input", pin);
    finish(groupId(kid));
  };

  const existedBy = [];
  const utc = (ms) => new Date(ms).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
  const MIN_TIME = Date.UTC(2025, 0, 1);  // no pqdocket record is older; an older time means a retired key
  // The latest time a FreeTSA token vouches for: genTime (with its fraction) plus its accuracy,
  // rounded up to the second. Read from the signed TSTInfo, the same way pqdocket does.
  const tokenBound = (tstInfo) => {
    const S = pqdocketStamps;
    const f = S.kids(S.readAll(tstInfo));
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$/.exec(new TextDecoder().decode(S.content(f[4])));
    if (!m) throw new Error("the token's time is not valid");
    const whole = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
    let slack = m[7] ? Number("0." + m[7]) : 0;
    if (f.length > 5 && f[5].tag === 0x30) {
      for (const a of S.kids(f[5])) {
        const c = S.content(a);
        if (c.length === 0 || c.length > 4 || c[0] & 0x80) throw new Error("the token's accuracy is not valid");
        slack += ({ 0x02: 1, 0x80: 0.001, 0x81: 0.000001 }[a.tag] || 0) * c.reduce((n, b) => n * 256 + b, 0);
      }
    }
    if (slack > 3600) throw new Error("the token's accuracy is too loose to date anything");
    return { gen: whole, bound: whole + Math.ceil(slack) * 1000 };
  };
  // The only certificates a token may carry (SHA-256 of DER), as pqdocket's tsa.ALLOWED_CERTS.
  const ALLOWED_CERTS = new Set(["32e841a95cc1164101ffde41298ef2fc75c1c4372ef095e88a6bbd47dfb191fc",
    "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc"]);
  const checkCerts = async (token) => {
    const S = pqdocketStamps;
    const ci = S.kids(S.readAll(token));
    const sd = S.kids(S.kids(ci[1])[0]);
    const seen = new Set();
    for (const part of sd.slice(3, -1)) {
      if (part.tag !== 0xa0) continue;
      for (const cert of S.kids(part)) {
        const h = hex(await sha256(S.raw(cert)));
        if (!ALLOWED_CERTS.has(h)) throw new Error("the token carries a certificate that is not FreeTSA's");
        if (seen.has(h)) throw new Error("a certificate appears twice in the token");
        seen.add(h);
      }
    }
  };
  // The stamps cover the signed hash and both signatures (same text as pqdocket's stamp_digest).
  const checkStamps = async (record, sigs, digest) => {
    const text = `${digest}\n${hex(await sha256(sigs.ed25519))}\n${hex(await sha256(sigs.ml_dsa_65))}\n`;
    const stamped = await sha256(enc.encode("pqdocket-stamp-v1\n" + text));
    const hasBitcoin = record.stamps.some((st) => st.type === "opentimestamps");
    for (const st of record.stamps) {
      if (st.type === "rfc3161") {
        try {
          const token = b64(st.token);
          await checkCerts(token);
          const got = await pqdocketStamps.verifyToken(token, stamped);
          const { gen, bound } = tokenBound(got.tstInfo);
          if (gen < MIN_TIME) throw new Error("the token's time is before 2025, which no pqdocket record can be");
          existedBy.push(bound);
          check("FreeTSA time stamp", "pass", `existed by ${utc(bound)} (FreeTSA's signature is classical` +
            (hasBitcoin ? "; the Bitcoin stamp does not depend on it)" : ")"));
        } catch (e) {
          check("FreeTSA time stamp", "fail", String(e.message || e).replace(/^tsa: /, ""));
        }
        continue;
      }
      let parsed;
      try {
        parsed = await pqdocketStamps.parseFile(b64(st.proof));
      } catch (e) {
        check("Bitcoin time stamp", "fail", "the proof can't be read");
        continue;
      }
      if (!same(parsed.digest, stamped)) {
        check("Bitcoin time stamp", "fail", "the proof is for something else, not this record");
        continue;
      }
      const atts = pqdocketStamps.attestations(parsed.node);
      const heights = atts.filter((a) => a.kind === "bitcoin").map((a) => a.height).sort((x, y) => x - y);
      const usable = atts.filter((a) => a.kind === "pending" && pqdocketStamps.allowedCalendar(a.uri)).length;
      check("Bitcoin time stamp", "info", heights.length
        ? `the proof claims Bitcoin block ${heights[0]}; a page can't fetch Bitcoin, so check it with pqdocket verify --online`
        : usable ? "not in a Bitcoin block yet; the signer completes it later with pqdocket stamp"
          : "not in a Bitcoin block, and no known calendar can complete it");
    }
  };

  // Green only when each of these passed by name; time stamps never stand in for a signature.
  const REQUIRED = ["Content hash", "Canonical form", "Contents", "Signer key ID", "Ed25519 signature",
    "ML-DSA-65 signature"];
  const finish = (kid) => {
    if (results.includes("fail")) {
      const warn = el("p", "untrusted", "These verdicts failed the checks above. Don't rely on them.");
      $("verdicts").before(warn);
      setStatus("bad", "Don't trust this record", "It was changed after signing, or the signatures are not genuine. See the failed checks below.");
    } else if (REQUIRED.every((name) => byName.get(name) === "pass")) {
      const when = existedBy.length ? ` FreeTSA vouches it existed by ${utc(Math.min(...existedBy))}.` : "";
      setStatus("ok", "Unchanged since signing", `Both signatures (Ed25519 and post-quantum ML-DSA-65) are valid for signer key ${kid}.${when} Check that key ID with the operator.`);
    } else {
      setStatus("warn", "Couldn't fully check this record here", "Some checks can't run in this browser. Run pqdocket verify on this file instead.");
    }
  };

  run().catch(() => { check("Checks", "fail", "the checks stopped with an error"); finish(); });
})();
