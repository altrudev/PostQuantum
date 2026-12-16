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

out=release-out && rm -rf "$out" && mkdir -p "$out"
"$(dirname "$py")/pytest" --junitxml="$out/junit.xml" | tail -n 1
rm -rf dist && $py -m build -q >/dev/null
$py scripts/release_evidence.py --dist dist --junit "$out/junit.xml" --out "$out/release-evidence.json"
cp dist/* "$out/"
(cd "$out" && sha256sum ./*.whl ./*.tar.gz release-evidence.json > SHA256SUMS)
assets=("$out"/*.whl "$out"/*.tar.gz "$out/release-evidence.json" "$out/SHA256SUMS")
if [ -n "${PQDOCKET_RELEASE_KEYS:-}" ]; then
  stamp=""
  $publish || stamp="--no-stamp"   # a dry run doesn't contact the time-stamp services
  $py scripts/sign_release.py --dir "$out" --keys "$PQDOCKET_RELEASE_KEYS" $stamp
  "$(dirname "$py")/pqdocket" verify-release "$out" --key-id "$(cat RELEASE-KEY-ID 2>/dev/null || echo missing)" >/dev/null \
    || { echo "The new release signature does not verify against RELEASE-KEY-ID."; exit 1; }
  assets+=("$out/release-signature.json")
fi
echo "== Release $tag ready in $out/"
cat "$out/SHA256SUMS"

if ! $publish; then echo "Dry run: nothing published. Re-run with --publish to tag and release."; exit 0; fi
git tag -a "$tag" -m "pqdocket $tag"
git push -q origin "$tag"
notes="Built and checked on the maintainer's machine with scripts/release.sh. release-evidence.json is this release's own evidence record. Check downloads with: sha256sum -c SHA256SUMS"
if [ -n "${PQDOCKET_RELEASE_KEYS:-}" ]; then
  notes="$notes. Signed with the release key (Ed25519 + ML-DSA-65) and time-stamped: pqdocket verify-release . --key-id \"$(cat RELEASE-KEY-ID)\" (key ID also in SECURITY.md and on altru.dev)."
fi
gh release create "$tag" "${assets[@]}" --title "pqdocket $tag" --notes "$notes"
echo "Published $tag"
