# Verifying a pqdocket record

A record comes as two files with the same content: `pqdocket-record.html` (a page that checks
itself) and `pqdocket-record.json`. The command line is the check to trust when it matters: a web
page can be replaced as a whole, checks included, and only the command line can tell.

## 1. pqdocket (the one to trust)
```bash
pqdocket verify pqdocket-record.html --key-id "<the signer's full key ID>"
```
Exit code 0 means valid. It checks the hash, the canonical form, both signatures and the key ID,
prints the signed verdicts, and for an `.html` file requires the page to be exactly what this
pqdocket version makes for the signed record. Any added script, comment, tag or change to the
page's security policy makes it fail, even if the signed data inside is genuine. A page made by a
different pqdocket version also fails that comparison; check its `.json` copy instead.

Add `--code FOLDER` to check that a folder is the code the verdicts are about. It recomputes the code
fingerprint in the signed verdicts: SHA-256 of `pqdocket-code-v1\n` and then one row per entry, sorted
by path: the path, a zero byte, a value and `\n`. The value is a file's SHA-256 in hex, `link ` plus the
SHA-256 of a symlink's target, `size ` plus the size for files over 1 GB (or past 4 GB in all), or
`special`. Files left out of the check with `--exclude` are part of it.

Not part of it, and named every time: files the check itself wrote (`left_out`) and the insides of
dependency folders. A dependency folder that wasn't there at the check, or anything unreadable, is no
match. The usual contents of `.git` and tool caches are not compared, which the answer says; anything that doesn't belong there is, hooks included. So check, and
compare, clean checkouts: hooks that Git LFS or a project's tools install in `.git` are not in a fresh clone. Line
endings count, so compare checkouts made the same way. The Git commit shown is only what the folder's own
`.git` said.

Get the key ID from the operator (their website, a signed email), never from the record itself:
without it you know the record is unchanged, not who signed it.

## 2. Open the page
Open `pqdocket-record.html` in a current Chrome, Edge, Firefox or Safari. It checks itself offline
(nothing is sent anywhere) and turns green only when the hash, canonical form and both signatures
pass. Type the operator's key ID into the box to check who signed it. A page someone else sent you
could have been rewritten to show green regardless, so for anything that matters use step 1.

## 3. OpenSSL only (no pqdocket)
Needs OpenSSL 3.5 or later (for ML-DSA) and Python 3 for unpacking the JSON. Use the `.json`
copy of the record. The Python part applies the same format checks as `pqdocket verify`.

```bash
R=pqdocket-record.json
python3 - "$R" <<'PY'
import base64, hashlib, json, sys

def strict(pairs):
    keys = [k for k, _ in pairs]
    assert len(keys) == len(set(keys)), "duplicate key"
    return dict(pairs)

r = json.load(open(sys.argv[1]), object_pairs_hook=strict)
assert set(r) == {"format", "version", "bundle", "sha256", "signer", "signatures", "stamps"}
assert r["format"] == "pqdocket-record" and type(r["version"]) is int and r["version"] == 1
assert isinstance(r["stamps"], list) and len(r["stamps"]) <= 2
b64 = lambda s: base64.b64decode(s, validate=True)
bundle = b64(r["bundle"])
digest = hashlib.sha256(bundle).hexdigest()
assert digest == r["sha256"], "bundle changed after signing"
data = json.loads(bundle, object_pairs_hook=strict)
assert data.get("bundle_type") == "pqdocket-verdicts", "not signed verdicts (a release signature? see below)"
canon = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
assert canon.encode() == bundle, "bundle is not canonical"
prefix = {"ed25519": "302a300506032b6570032100",
          "ml_dsa_65": "308207b2300b0609608648016503040312038207a100"}
for alg in ("ed25519", "ml_dsa_65"):
    key = b64(r["signer"][alg])
    assert key.hex().startswith(prefix[alg]) and len(key) == len(prefix[alg]) // 2 + (32 if alg == "ed25519" else 1952)
    open(alg + ".der", "wb").write(key)
    open(alg + ".sig", "wb").write(b64(r["signatures"][alg]))
p = 2**255 - 19
y = int.from_bytes(open("ed25519.der", "rb").read()[-32:], "little") & ((1 << 255) - 1)
weak = {0, 1, p - 1,
        int.from_bytes(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little"),
        int.from_bytes(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), "little")}
assert y < p and y not in weak, "weak Ed25519 key"
kid = hashlib.sha256(b"pqdocket-key-v1\n" + open("ed25519.der", "rb").read()
                     + open("ml_dsa_65.der", "rb").read()).hexdigest()
assert kid == r["signer"]["key_id"], "stated key ID does not match the keys"
open("bundle.json", "wb").write(bundle)
open("message", "wb").write(b"pqdocket-record-v1\n" + digest.encode())
print("signer key ID:", " ".join(kid[i:i + 4] for i in range(0, 64, 4)))
# What the time stamps cover: the signed hash and both signatures.
sig = {a: hashlib.sha256(open(a + ".sig", "rb").read()).hexdigest() for a in ("ed25519", "ml_dsa_65")}
stamped = hashlib.sha256(f"pqdocket-stamp-v1\n{digest}\n{sig['ed25519']}\n{sig['ml_dsa_65']}\n".encode())
open("stamped.hex", "w").write(stamped.hexdigest())
for st in r["stamps"]:
    if st["type"] == "rfc3161":
        open("freetsa.tst", "wb").write(b64(st["token"]))
    elif st["type"] == "opentimestamps":
        open("record.ots", "wb").write(b64(st["proof"]))
PY
for alg in ed25519 ml_dsa_65; do
  openssl pkeyutl -verify -pubin -keyform DER -inkey $alg.der -rawin -in message -sigfile $alg.sig
done
```
The Python part must finish without an `AssertionError`, both `openssl` lines must print
`Signature Verified Successfully`, and the printed key ID must match the one the operator gave
you. `bundle.json` holds the signed verdicts.

### Time stamps (if the record has them)
FreeTSA, with its root certificate from https://freetsa.org/files/cacert.pem (SHA-256 of the DER
form: `a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc`):
```bash
openssl ts -reply -token_in -in freetsa.tst -text | grep -E "Time stamp|Accuracy"
openssl ts -verify -token_in -in freetsa.tst -digest $(cat stamped.hex) -CAfile cacert.pem
```
pqdocket accepts tokens carrying only FreeTSA's current time-stamping certificate (SHA-256
`32e841a95cc1164101ffde41298ef2fc75c1c4372ef095e88a6bbd47dfb191fc`, valid until 2040) and its
root, each at most once. If FreeTSA renews its certificate early, `pqdocket stamp` reports "not
stamped (... not FreeTSA's)" until pqdocket is updated with the new one; the Bitcoin stamp still
works meanwhile.

After FreeTSA's certificate expires (2040), add `-attime <stamp time as Unix seconds>` to the
`-verify` line. pqdocket also refuses tokens that are not strict DER, carry CRLs or unsigned
attributes, use another hash than SHA-256, or date from before 2025; plain openssl doesn't.

Bitcoin, with the OpenTimestamps client (`pip install opentimestamps-client`), which checks the
proof against your own Bitcoin node or, with `--no-bitcoin`, shows the block it claims:
```bash
ots verify -d $(cat stamped.hex) record.ots
```

## Time stamps
`pqdocket check --sign --stamp` (or `pqdocket stamp` on an existing record) adds two outside time
stamps over the signed hash and both signatures. Only that hash (and, to complete or check the
Bitcoin stamp, block heights) is sent. FreeTSA, the OpenTimestamps calendars and the Bitcoin
explorers see your IP address and that the request comes from pqdocket; requests go through
`HTTPS_PROXY` if it is set.
- **FreeTSA** (RFC 3161) answers at once. Its signature is classical, so a large quantum computer
  could one day forge such tokens.
- **Bitcoin, through OpenTimestamps**: a proof made only of hashes, so quantum computers don't
  break it. It is complete a few hours later: run `pqdocket stamp` on the record again. No key is
  needed, because stamps date the record and are not part of what is signed.

A stamp shows the record existed **no later than** its time:
- FreeTSA: the token's time plus its stated accuracy, rounded up to the second.
- Bitcoin: the block it is in. A block's own time stamp is approximate (miners can set it an hour
  or two off), so pqdocket says "mined around" that time; it is a quantum-safe bound, FreeTSA is
  the precise one.

`pqdocket verify` checks FreeTSA offline; `pqdocket verify --online` also checks the Bitcoin proof
against block headers from public explorers: at least two of mempool.space, blockstream.info and
mempool.emzy.de must return the same header (the first and last run the same software), and the
header must carry real proof of work. When `pqdocket stamp` completes a Bitcoin stamp, it keeps a
calendar's answer only after the block header confirms it. The page checks FreeTSA itself and shows which Bitcoin block
the proof claims; a page can't fetch Bitcoin headers. A stamp that fails its check makes the whole
record invalid.

## Checking a pqdocket release without pqdocket
`release-signature.json` is a record too. Run the steps in section 3 on it, with the
`bundle_type` line changed to expect `"pqdocket-release"`, and check the key ID against
`RELEASE-KEY-ID` in the repository and the copy on altru.dev. Then compare the files:
```bash
python3 - <<'PY'
import hashlib, json, os
rel = json.load(open("bundle.json"))["release"]
print("release:", rel["name"], rel["tag"], "commit", rel["commit"])
listed = {a["name"]: a for a in rel["artifacts"]}
for name in sorted(os.listdir(".")):
    if name in listed:
        data = open(name, "rb").read()
        ok = len(data) == listed[name]["bytes"] and hashlib.sha256(data).hexdigest() == listed[name]["sha256"]
        print(("ok " if ok else "DIFFERENT ") + name)
    elif name.endswith((".whl", ".tar.gz")):
        print("NOT SIGNED " + name)
PY
```
Every package you install must say `ok`. A release signature also needs its FreeTSA stamp to
check out (section "Time stamps"); `pqdocket verify-release` refuses one without it.

## What a valid record means
- The verdicts are exactly what the holder of that key signed. Ed25519 and ML-DSA-65 both signed
  them, so forging a record needs breaking both (ML-DSA-65 resists quantum computers).
- Without time stamps, the signing time inside is the signer's own clock. With them, the record
  existed no later than the FreeTSA time and, once checked online, the Bitcoin block's time.
- They are about the code with the stated fingerprint. A record made with `pqdocket sign` from a saved
  file says so, because that file could have been edited after the check.
- It does not mean the verdicts are right: they say what pqdocket found in the files it read.

## Format (version 1)
- Record JSON: exactly the fields `format`, `version`, `bundle`, `sha256`, `signer` (`key_id`,
  `ed25519`, `ml_dsa_65`), `signatures` (`ed25519`, `ml_dsa_65`), `stamps`. Unknown or duplicate fields are
  refused.
- Stamps: at most one `{"type": "rfc3161", "authority": "freetsa.org", "token": <base64 TimeStampToken>}`
  and one `{"type": "opentimestamps", "proof": <base64 detached .ots file>}`, both over
  SHA-256(`pqdocket-stamp-v1\n` + bundle hash hex + `\n` + SHA-256 hex of the Ed25519 signature +
  `\n` + SHA-256 hex of the ML-DSA-65 signature + `\n`).
- Canonical bundle: JSON with sorted ASCII keys, no spaces, UTF-8, integers only (at most 2^53-1),
  no duplicate keys.
- Signed message: `pqdocket-record-v1\n` followed by the lowercase hex SHA-256 of the bundle bytes.
- Key ID: SHA-256 (all 64 hex characters) of `pqdocket-key-v1\n` + Ed25519 SPKI DER + ML-DSA-65
  SPKI DER.
- Keys: Ed25519 keys of small order or with a non-canonical y-coordinate are refused.
- Signatures: Ed25519 (RFC 8032, 64 bytes) and ML-DSA-65 (FIPS 204, pure mode, empty context,
  3309 bytes), as made by `openssl pkeyutl -sign -rawin`.
