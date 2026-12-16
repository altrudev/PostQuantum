#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build and publish a release from this machine (replaces the GitHub Actions release workflow).
#   scripts/release.sh            dry run: checks, build, evidence; publishes nothing
#   scripts/release.sh --publish  also tags v<version>, pushes the tag and creates the GitHub release
# Refuses on a dirty tree, a branch other than main, failed checks, or an existing tag.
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

[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "Uncommitted changes: commit or stash first."; exit 1; }
branch=$(git rev-parse --abbrev-ref HEAD)
[ "$branch" = "main" ] || { echo "Releases are cut from main (on $branch)."; exit 1; }
git fetch -q origin main
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || { echo "main is not the same as origin/main."; exit 1; }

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
rm -rf dist && $py -m build -q >/dev/null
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
  echo "Ready to sign. Stop any AI agent sessions on this machine, then plug in and unlock the release key stick."
  read -r -p "Press Enter when $PQDOCKET_RELEASE_KEYS is there... " _
  [ "$(cat "$out/SHA256SUMS")" = "$built_sums" ] && (cd "$out" && sha256sum --quiet -c SHA256SUMS) \
    || { echo "Files changed since they were built; not signing."; exit 1; }
  stamp="" verify_opts=""
  if ! $publish; then stamp="--no-stamp"; verify_opts="--allow-unstamped"; fi  # a dry run contacts no stamp service
  # sign_release signs exactly the files named in SHA256SUMS (and SHA256SUMS), and refuses any other file.
  $py scripts/sign_release.py --dir "$out" --keys "$PQDOCKET_RELEASE_KEYS" --expect-key-id "$keyid" $stamp
  echo "Signed. Unmount and unplug the key stick now."
  read -r -p "Press Enter when it is unplugged... " _
  if ! check_out=$("$(dirname "$py")/pqdocket" verify-release "$out" --key-id "$keyid" --version "$version" $verify_opts); then
    echo "$check_out"
    echo "The new release signature does not verify (see above); nothing published."
    exit 1
  fi
  assets+=("$out/release-signature.json")
fi
echo "== Release $tag ready in $out/"

if ! $publish; then echo "Dry run: nothing published. Re-run with --publish to tag and release."; exit 0; fi
git tag -a "$tag" -m "pqdocket $tag"
git push -q origin "$tag"
notes="Built and checked on the maintainer's machine with scripts/release.sh. release-evidence.json is this release's own evidence record."
if [ -n "${PQDOCKET_RELEASE_KEYS:-}" ]; then
  notes="$notes Check the downloads with the release signature (Ed25519 + ML-DSA-65, time-stamped): put them in one folder and run: pqdocket verify-release . --version $version --key-id $keyid (compare that key ID with RELEASE-KEY-ID in the repository and the copy on altru.dev). SHA256SUMS only catches damaged downloads, not replaced ones."
else
  notes="$notes Not signed. SHA256SUMS only catches damaged downloads: sha256sum -c SHA256SUMS"
fi
gh release create "$tag" "${assets[@]}" --title "pqdocket $tag" --notes "$notes"
echo "Published $tag"
