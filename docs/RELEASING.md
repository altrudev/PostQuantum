# Releasing pqdocket (maintainer)

Releases are built, signed and published from the maintainer's own machine (prometheus). The
release key lives on an encrypted USB stick, protected by a passphrase too, and is plugged in only
for the signing step, never on the VPS.

Be clear about the limit: while the stick is unlocked, any program running as you on that machine
(an AI agent's shell included) could read the key files, and the passphrase is the remaining guard.
So agent sessions on prometheus must be stopped before signing, and the stick stays unplugged the
rest of the time. release.sh enforces this: before it asks for the stick, and again right before
signing, it refuses while any known agent or remote-shell program is running on the machine
(altru-remote-agent, the Lullwire shell, Frequency-Commander's mcp_bridge, claude, codex, ...; add
your own with PQDOCKET_AGENT_PATTERNS=name1:name2). Stop them first, for example
`sudo systemctl stop altru-remote-agent` and quit the Lullwire app, and run the release from a
terminal you type in yourself. Start them again after the stick is unplugged.

It also refuses a release key that isn't passphrase-protected (both key files).

## Once: make the release key
1. Use an encrypted USB stick (Ubuntu's Disks app: format it with "Password protect volume
   (LUKS)", ext4). Make a second one as a backup and keep it somewhere else: a lost key means a
   new key ID that everyone has to be told about.
2. Plug it in; it appears under `/media/$USER/<label>`.
3. In a terminal you type in yourself (not through an agent):
   ```bash
   pqdocket keygen --passphrase --keys /media/$USER/<label>/pqdocket-release
   cp -r /media/$USER/<label>/pqdocket-release /media/$USER/<backup>/   # the backup stick
   ```
   It prints the key ID. `public-key.json` in that folder holds it too.
4. Publish the full 64-character key ID in two places:
   - `RELEASE-KEY-ID` at the top of this repository (one line, the hex without spaces), committed;
   - on altru.dev, on the pqdocket page.
5. Unmount and unplug the stick.

## Each release
1. Merge everything to `main` on GitHub; on prometheus: `git checkout main && git pull`. The folder
   must be clean, untracked files included (release.sh refuses otherwise). The packages are built
   from a clean `git archive` export of that exact commit, and that commit is the one signed and
   tagged; if HEAD moves during the release, nothing is signed or published.
2. With the stick unplugged:
   ```bash
   scripts/release.sh                                   # dry run: checks, build, evidence
   PQDOCKET_RELEASE_KEYS=/media/$USER/<label>/pqdocket-release scripts/release.sh --publish
   ```
   (With `PQDOCKET_RELEASE_KEYS` set, the dry run also asks for the stick and passphrase and signs
   without contacting the time-stamp services, so the whole flow is tried before you publish.)
   It runs every check and builds everything first, prints the hashes, then asks you to stop agent
   sessions, checks that they are stopped, and only then asks for the stick. It re-checks that exactly the built files are there and unchanged, makes sure the key is the one in
   `RELEASE-KEY-ID`, asks for the passphrase, signs (Ed25519 + ML-DSA-65), gets the FreeTSA stamp,
   sends the hash to OpenTimestamps, and asks you to unplug the stick before it publishes.
3. Check what was published from a fresh download:
   `pqdocket verify-release <folder> --version <version> --key-id <RELEASE-KEY-ID>`.
4. A few hours later (no key needed), complete the Bitcoin stamp and upload it again:
   ```bash
   pqdocket stamp release-out/release-signature.json
   gh release upload v<version> release-out/release-signature.json --clobber
   ```

## If the key is lost or exposed
Make a new key (above), replace `RELEASE-KEY-ID` and the altru.dev copy, and say in the next
release's notes and in SECURITY.md which key ID is retired and from when. Every release signature
carries a FreeTSA stamp (verify-release refuses one without), so releases signed before the
exposure stay checkable: `pqdocket verify-release ... --key-id <old ID> --signed-before <date>`.
