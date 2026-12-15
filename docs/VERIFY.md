# Verifying a pqdocket record

A record is checked three ways. All three must agree; the command line is the one to trust when
it matters, because a web page can be replaced as a whole, checks included.

## 1. Open the page
Open `pqdocket-record.html` in a current Chrome, Edge, Firefox or Safari. It checks itself offline
(nothing is sent anywhere) and turns green only when the content hash and both signatures pass.
Type the signer key ID you got from the operator into the box: the page then also tells you
whether that key signed it.

## 2. pqdocket
```bash
pqdocket verify pqdocket-record.html --key-id "0eb5 1150 ac71 0296 78ad 398d e2c4 327a"
```
Exit code 0 means valid. For an HTML record it also says whether the page's own checker is the
same code as your pqdocket's, so an edited checker is caught.

## 3. OpenSSL only (no pqdocket)
Needs OpenSSL 3.5 or later (for ML-DSA) and Python 3 for unpacking the JSON. Use the `.json`
copy of the record (the same data as in the page).

```bash
R=pqdocket-record.json
python3 - "$R" <<'PY'
import base64, hashlib, json, sys
r = json.load(open(sys.argv[1]))
bundle = base64.b64decode(r["bundle"])
digest = hashlib.sha256(bundle).hexdigest()
assert digest == r["sha256"], "bundle changed after signing"
open("bundle.json", "wb").write(bundle)
open("message", "wb").write(b"pqdocket-record-v1\n" + digest.encode())
for alg in ("ed25519", "ml_dsa_65"):
    open(alg + ".der", "wb").write(base64.b64decode(r["signer"][alg]))
    open(alg + ".sig", "wb").write(base64.b64decode(r["signatures"][alg]))
kid = hashlib.sha256(b"pqdocket-key-v1\n" + open("ed25519.der", "rb").read()
                     + open("ml_dsa_65.der", "rb").read()).hexdigest()[:32]
print("signer key ID:", " ".join(kid[i:i + 4] for i in range(0, 32, 4)))
PY
for alg in ed25519 ml_dsa_65; do
  openssl pkeyutl -verify -pubin -keyform DER -inkey $alg.der -rawin -in message -sigfile $alg.sig
done
```
Both `openssl` lines must print `Signature Verified Successfully`, and the printed key ID must
match the one the operator gave you. `bundle.json` holds the signed verdicts.

The key files (`*.der`) are standard SubjectPublicKeyInfo: `openssl pkey -pubin -inform DER -in
ml_dsa_65.der -text` shows them.

## What a valid record means
- The verdicts are exactly what the holder of that key signed. Ed25519 and ML-DSA-65 both signed
  them, so forging one needs breaking both (ML-DSA-65 resists quantum computers).
- The signing time inside is the signer's own clock until outside time stamps are added.
- It does not mean the verdicts are right: they say what pqdocket found in the files it read.

## Format
- Canonical bundle: JSON with sorted keys, no spaces, UTF-8, integers only.
- Signed message: `pqdocket-record-v1\n` followed by the lowercase hex SHA-256 of the bundle bytes.
- Key ID: first 32 hex characters of SHA-256(`pqdocket-key-v1\n` + Ed25519 SPKI DER + ML-DSA-65 SPKI DER).
- Signatures: Ed25519 (RFC 8032, 64 bytes) and ML-DSA-65 (FIPS 204, pure mode, empty context,
  3309 bytes), as made by `openssl pkeyutl -sign -rawin`.
