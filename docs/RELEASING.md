# Releasing pqdocket (maintainer)

Releases are built, signed and published from the maintainer's own machine (prometheus). The
release key lives on a USB stick that is plugged in only while releasing, never on the VPS and
never in a folder an AI agent's shell can read.

## Once: make the release key
1. Use an encrypted USB stick (Ubuntu's Disks app: format it with "Password protect volume
   (LUKS)", ext4). Make a second one as a backup and keep it somewhere else: a lost key means a
   new key ID that everyone has to be told about.
2. Plug it in; it appears under `/media/$USER/<label>`.
3. In a terminal you type in yourself (not through an agent):
   ```bash
   pqdocket keygen --keys /media/$USER/<label>/pqdocket-release
   cp -r /media/$USER/<label>/pqdocket-release /media/$USER/<backup>/   # the backup stick
   ```
   It prints the key ID. `public-key.json` in that folder holds it too.
4. Publish the full 64-character key ID in two places:
   - `RELEASE-KEY-ID` at the top of this repository (one line, the hex without spaces), committed;
   - on altru.dev, on the pqdocket page.
5. Unmount and unplug the stick.

## Each release
1. Merge everything to `main` on GitHub; on prometheus: `git checkout main && git pull`.
2. Plug in the stick, then:
   ```bash
   scripts/release.sh                                   # dry run: checks, build, evidence
   PQDOCKET_RELEASE_KEYS=/media/$USER/<label>/pqdocket-release scripts/release.sh --publish
   ```
   The release is signed (Ed25519 + ML-DSA-65), stamped by FreeTSA and sent to OpenTimestamps,
   checked against `RELEASE-KEY-ID`, then published with `release-signature.json`.
3. Unmount and unplug the stick.
4. A few hours later (no key needed), complete the Bitcoin stamp and upload it again:
   ```bash
   pqdocket stamp release-out/release-signature.json
   gh release upload v<version> release-out/release-signature.json --clobber
   ```

## If the key is lost or exposed
Make a new key (above), replace `RELEASE-KEY-ID` and the altru.dev copy, and say in the next
release's notes and in SECURITY.md which key ID is retired and from when. Signatures made before
the exposure stay checkable: their time stamps show when they existed.
