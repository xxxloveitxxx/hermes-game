#!/usr/bin/env bash
# Run the scanner suite against a target and build the report.
# Usage: bash bin/scan.sh [target] [outdir]
set -uo pipefail

export PATH="$HOME/.local/bin:$PATH"

TARGET="${1:-.}"
OUT="${2:-out}"
NAME="$TARGET"
[ "$TARGET" = "." ] && NAME="$(basename "$PWD")"
mkdir -p "$OUT"

echo "[*] semgrep -> $OUT/semgrep.json"
semgrep scan --config p/default --quiet --json --output "$OUT/semgrep.json" \
  --exclude .git --exclude out --exclude node_modules "$TARGET" || true

echo "[*] trivy -> $OUT/trivy.json"
trivy fs --scanners vuln,secret,misconfig --format json --output "$OUT/trivy.json" --quiet \
  --skip-dirs .git --skip-dirs out --skip-dirs node_modules "$TARGET" || true

echo "[*] gitleaks -> $OUT/gitleaks.json"
if gitleaks dir --help >/dev/null 2>&1; then
  gitleaks dir "$TARGET" --redact --max-target-megabytes 10 \
    --report-format json --report-path "$OUT/gitleaks.json" --exit-code 0 || true
else
  gitleaks detect --source "$TARGET" --no-git --redact \
    --report-format json --report-path "$OUT/gitleaks.json" --exit-code 0 || true
fi

echo "[*] syft -> $OUT/sbom.json"
syft "$TARGET" -o json > "$OUT/sbom.json" 2>/dev/null || true

{
  echo "semgrep:  $(semgrep --version 2>/dev/null || echo n/a)"
  echo "trivy:    $(trivy --version 2>/dev/null | head -n1 || echo n/a)"
  echo "gitleaks: $(gitleaks version 2>/dev/null || echo n/a)"
  echo "syft:     $(syft version 2>/dev/null | head -n1 || echo n/a)"
} > "$OUT/versions.txt"

python3 bin/report.py --out "$OUT" --target "$NAME" --top 5
