#!/usr/bin/env bash
# End-to-end test: commit a fake secret, scan it through scan-list.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

REPO="$TMP/target"
mkdir -p "$REPO"
git -C "$REPO" init -q
git -C "$REPO" config user.email test@example.com
git -C "$REPO" config user.name test

KEY="AKIA$(python3 -c 'import secrets, string; print("".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16)))')"
printf 'aws_access_key_id = "%s"\n' "$KEY" > "$REPO/secrets.txt"

git -C "$REPO" add secrets.txt
git -C "$REPO" commit -qm "add fake secret"

printf 'file://%s\n' "$REPO" > "$TMP/repos.txt"

bash "$ROOT/bin/scan-list.sh" "$TMP/repos.txt" "$TMP/out" > "$TMP/batch.log" 2>&1

grep -q "| OK |" "$TMP/out/summary.md"
REPORT_FILE=$(find "$TMP/out" -name report.md -print -quit)
[ -n "$REPORT_FILE" ]
grep -q "gitleaks" "$REPORT_FILE"
grep -qE '\| OK \| [0-9]+ \| [1-9][0-9]* \|' "$TMP/out/summary.md"
if grep -q '/tmp/' "$REPORT_FILE"; then
  echo "report leaks temporary clone path"
  exit 1
fi

echo "integration ok"
