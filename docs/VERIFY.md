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
assert r["stamps"] == [], "time stamps are not checked by this recipe"
b64 = lambda s: base64.b64decode(s, validate=True)
bundle = b64(r["bundle"])
digest = hashlib.sha256(bundle).hexdigest()
assert digest == r["sha256"], "bundle changed after signing"
data = json.loads(bundle, object_pairs_hook=strict)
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
PY
for alg in ed25519 ml_dsa_65; do
  openssl pkeyutl -verify -pubin -keyform DER -inkey $alg.der -rawin -in message -sigfile $alg.sig
done
```
The Python part must finish without an `AssertionError`, both `openssl` lines must print
`Signature Verified Successfully`, and the printed key ID must match the one the operator gave
you. `bundle.json` holds the signed verdicts.

## What a valid record means
- The verdicts are exactly what the holder of that key signed. Ed25519 and ML-DSA-65 both signed
  them, so forging a record needs breaking both (ML-DSA-65 resists quantum computers).
- The signing time inside is the signer's own clock. Records do not carry outside time stamps yet;
  one that does is refused rather than shown unchecked.
- It does not mean the verdicts are right: they say what pqdocket found in the files it read.

## Format (version 1)
- Record JSON: exactly the fields `format`, `version`, `bundle`, `sha256`, `signer` (`key_id`,
  `ed25519`, `ml_dsa_65`), `signatures` (`ed25519`, `ml_dsa_65`), `stamps` (empty). Unknown or
  duplicate fields are refused.
- Canonical bundle: JSON with sorted ASCII keys, no spaces, UTF-8, integers only (at most 2^53-1),
  no duplicate keys.
- Signed message: `pqdocket-record-v1\n` followed by the lowercase hex SHA-256 of the bundle bytes.
- Key ID: SHA-256 (all 64 hex characters) of `pqdocket-key-v1\n` + Ed25519 SPKI DER + ML-DSA-65
  SPKI DER.
- Keys: Ed25519 keys of small order or with a non-canonical y-coordinate are refused.
- Signatures: Ed25519 (RFC 8032, 64 bytes) and ML-DSA-65 (FIPS 204, pure mode, empty context,
  3309 bytes), as made by `openssl pkeyutl -sign -rawin`.
