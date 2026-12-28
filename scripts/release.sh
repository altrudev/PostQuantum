#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build and publish a release from this machine (replaces the GitHub Actions release workflow).
#   scripts/release.sh            dry run: checks, build, evidence; publishes nothing
#   scripts/release.sh --publish  also tags v<version>, pushes the tag and creates the GitHub release
# Refuses on a dirty tree (untracked files included), a branch other than main, failed checks, or an
# existing tag. The packages are built from a clean export of the exact commit, and that commit is
# the one signed and tagged.
# Signing: set PQDOCKET_RELEASE_KEYS to the release key folder. --publish refuses to publish an
# unsigned release unless --unsigned is also given.
set -euo pipefail
cd "$(dirname "$0")/.."
publish=false unsigned=false
for arg in "$@"; do
  case "$arg" in
    --publish) publish=true ;;
    --unsigned) unsigned=true ;;
    *) echo "unknown option $arg"; exit 2 ;;
  esac
done
if $publish && [ -z "${PQDOCKET_RELEASE_KEYS:-}" ] && ! $unsigned; then
  echo "PQDOCKET_RELEASE_KEYS is not set: refusing to publish an unsigned release (add --unsigned to do it anyway)."
  exit 1
fi
keyid=""
if [ -n "${PQDOCKET_RELEASE_KEYS:-}" ]; then
  keyid=$(tr -d ' \n' < RELEASE-KEY-ID 2>/dev/null || true)
  [[ "$keyid" =~ ^[0-9a-f]{64}$ ]] || { echo "RELEASE-KEY-ID is missing or not a 64-character key ID."; exit 1; }
fi

[ -z "$(git status --porcelain --untracked-files=all)" ] || {
  echo "Uncommitted changes or untracked files (they could end up in the package): commit, stash or delete them first."
  git status --short --untracked-files=all | head -n 10; exit 1; }
branch=$(git rev-parse --abbrev-ref HEAD)
[ "$branch" = "main" ] || { echo "Releases are cut from main (on $branch)."; exit 1; }
git fetch -q origin main
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || { echo "main is not the same as origin/main."; exit 1; }
commit=$(git rev-parse HEAD)   # the one commit this release is built from, signed and tagged

scripts/check.sh
py=$(ls -d .venv-3.1[1-4] | tail -n 1)/bin/python
version=$($py -c "import pqdocket; print(pqdocket.__version__)")
tag="v$version"
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null || git ls-remote --exit-code --tags origin "$tag" >/dev/null; then
  echo "Tag $tag already exists: bump __version__ in src/pqdocket/__init__.py first."; exit 1
fi

out=release-out work=release-work
rm -rf "$out" "$work" && mkdir -p "$out" "$work"
"$(dirname "$py")/pytest" --junitxml="$work/junit.xml" | tail -n 1
# Build from a clean export of $commit, not the working folder, so nothing outside the commit ships.
mkdir -p "$work/tree" && git archive "$commit" | tar -x -C "$work/tree"
rm -rf dist && $py -m build -q "$work/tree" --outdir "$PWD/dist" >/dev/null
$py scripts/release_evidence.py --dist dist --junit "$work/junit.xml" --out "$out/release-evidence.json"
cp dist/* "$out/"
(cd "$out" && sha256sum ./*.whl ./*.tar.gz release-evidence.json > SHA256SUMS)
built_sums=$(cat "$out/SHA256SUMS")   # kept here, not trusted from the folder later
echo "== Release $tag built in $out/ (only these files will be signed and published):"
echo "$built_sums"
assets=("$out"/*.whl "$out"/*.tar.gz "$out/release-evidence.json" "$out/SHA256SUMS")
if [ -n "${PQDOCKET_RELEASE_KEYS:-}" ]; then
  # Everything is built and checked before the key is needed: plug the stick in only now.
  echo
  echo "Stop AI agent and remote-shell sessions on this machine (altru-remote-agent, Lullwire shell, ...)."
  read -r -p "Press Enter when they are stopped... " _
  $py scripts/sign_release.py --preflight --commit "$commit" || exit 1
  echo "Ready to sign. Plug in and unlock the release key stick."
  read -r -p "Press Enter when $PQDOCKET_RELEASE_KEYS is there... " _
  [ "$(cat "$out/SHA256SUMS")" = "$built_sums" ] && (cd "$out" && sha256sum --quiet -c SHA256SUMS) \
    || { echo "Files changed since they were built; not signing."; exit 1; }
  stamp=""
  if ! $publish; then stamp="--no-stamp"; fi  # a dry run contacts no stamp service
  # sign_release signs exactly the files named in SHA256SUMS (and SHA256SUMS), and refuses any other file.
  $py scripts/sign_release.py --dir "$out" --keys "$PQDOCKET_RELEASE_KEYS" --expect-key-id "$keyid" --commit "$commit" $stamp
  echo "Signed. Unmount and unplug the key stick now."
  read -r -p "Press Enter when it is unplugged... " _
  if $publish; then check_cmd=("$(dirname "$py")/pqdocket" verify-release); else check_cmd=("$py" scripts/verify_dry_run.py); fi
  if ! check_out=$("${check_cmd[@]}" "$out" --key-id "$keyid" --version "$version"); then
    echo "$check_out"
    echo "The new release signature does not verify (see above); nothing published."
    exit 1
  fi
  assets+=("$out/release-signature.json")
fi
echo "== Release $tag ready in $out/"

if ! $publish; then echo "Dry run: nothing published. Re-run with --publish to tag and release."; exit 0; fi
[ "$(git rev-parse HEAD)" = "$commit" ] && [ -z "$(git status --porcelain --untracked-files=all)" ] \
  || { echo "The repository changed during the release (now $(git rev-parse HEAD)); nothing published."; exit 1; }
git tag -a "$tag" "$commit" -m "pqdocket $tag"
git push -q origin "$tag"
notes="Built and checked on the maintainer's machine with scripts/release.sh. release-evidence.json is this release's own evidence record."
if [ -n "${PQDOCKET_RELEASE_KEYS:-}" ]; then
  notes="$notes Check the downloads with the release signature (Ed25519 + ML-DSA-65, time-stamped): put them in one folder and run: pqdocket verify-release . --version $version --key-id $keyid (compare that key ID with RELEASE-KEY-ID in the repository and the copy on altru.dev). SHA256SUMS only catches damaged downloads, not replaced ones."
else
  notes="$notes Not signed. SHA256SUMS only catches damaged downloads: sha256sum -c SHA256SUMS"
fi
gh release create "$tag" "${assets[@]}" --title "pqdocket $tag" --notes "$notes"
echo "Published $tag"
