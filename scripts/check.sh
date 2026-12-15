#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Local checks that replace GitHub Actions CI. Run before every merge and by release.sh.
#   scripts/check.sh            every installed Python from 3.11 to 3.14
#   scripts/check.sh 3.14       one version
# Each Python gets its own virtualenv in .venv-<version>; nothing is installed system-wide.
set -euo pipefail
cd "$(dirname "$0")/.."

versions=("$@")
[ ${#versions[@]} -eq 0 ] && versions=(3.11 3.12 3.13 3.14)
ran=() missing=()

for v in "${versions[@]}"; do
  py=$(command -v "python$v" || true)
  if [ -z "$py" ]; then missing+=("$v"); continue; fi
  venv=".venv-$v"
  [ -x "$venv/bin/python" ] || "$py" -m venv "$venv"
  "$venv/bin/python" -m pip install -q -e ".[dev]" build
  echo "== Python $v"
  "$venv/bin/ruff" check .
  "$venv/bin/mypy" src | tail -n 1
  "$venv/bin/pytest" | tail -n 1
  ran+=("$v")
done

[ ${#ran[@]} -eq 0 ] && { echo "No Python from ${versions[*]} is installed."; exit 1; }
last=".venv-${ran[-1]}"

echo "== Build and version check"
rm -rf dist && "$last/bin/python" -m build >/tmp/pqdocket-build.log 2>&1 || { tail -n 20 /tmp/pqdocket-build.log; exit 1; }
version=$("$last/bin/python" -c "import pqdocket; print(pqdocket.__version__)")
for f in dist/*; do
  case "$f" in *"-$version"*) ;; *) echo "$f does not carry version $version"; exit 1;; esac
done

echo "== Self-scan, report checked against the schema"
"$last/bin/pqdocket" scan . --output /tmp/pqdocket-self.json >/dev/null
"$last/bin/python" -c "import json, jsonschema; jsonschema.validate(json.load(open('/tmp/pqdocket-self.json')), json.load(open('schemas/scan-report.schema.json'))); print('report valid')"

echo "== Noble bundle matches the audited sources"
"$last/bin/python" scripts/bundle_noble.py --check

# Record pages in real browsers: optional, needs a Python with Playwright and its browsers.
bpy="${PQDOCKET_BROWSER_PYTHON:-}"
[ -z "$bpy" ] && [ -x "$HOME/PWX/spike/.venv/bin/python" ] && bpy="$HOME/PWX/spike/.venv/bin/python"
if [ -n "$bpy" ] && "$bpy" -c "import playwright" 2>/dev/null; then
  echo "== Record pages in Chromium, Firefox, WebKit (offline)"
  "$bpy" scripts/browser_check.py | tail -n 1
else
  echo "Browser check skipped: set PQDOCKET_BROWSER_PYTHON to a Python with Playwright"
fi

echo "OK: pqdocket $version checked on Python ${ran[*]}"
[ ${#missing[@]} -gt 0 ] && echo "Not installed here, so not checked: Python ${missing[*]}"
exit 0
