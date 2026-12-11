#!/usr/bin/env bash
# Run the scanner suite against a target and build the report.
# Usage: bash bin/scan.sh [--global-scanignore FILE] [target] [outdir]
# Set FAIL_ON=critical|high|medium|low to exit non-zero on findings (default: none).
# Set FREE=1 to write the gated preview report (top 5, no fix guidance).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$HOME/.local/bin:$PATH"

GLOBAL_SCANIGNORE="${GLOBAL_SCANIGNORE:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --global-scanignore)
      if [ $# -lt 2 ]; then
        echo "ERROR: --global-scanignore needs a path." >&2
        exit 1
      fi
      GLOBAL_SCANIGNORE="$2"
      shift 2
      ;;
    --) shift; break ;;
    *) break ;;
  esac
done

TARGET="${1:-.}"
OUT="${2:-out}"
NAME="$(basename "$TARGET")"
[ "$TARGET" = "." ] && NAME="$(basename "$PWD")"
FAIL_ON="${FAIL_ON:-none}"
FREE="${FREE:-0}"
mkdir -p "$OUT"
TARGET_ABS="$(cd "$TARGET" 2>/dev/null && pwd || true)"

require() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: '$1' is not installed or not on PATH." >&2
    echo "       Run .devcontainer/install-tools.sh or install it manually." >&2
    exit 1
  fi
}

run_scan() {
  local label="$1"
  shift
  if "$@"; then
    return 0
  fi
  echo "[!] WARNING: $label failed; its output may be missing or incomplete." >&2
  return 0
}

require semgrep
require trivy
require gitleaks
require python3
command -v syft >/dev/null 2>&1 || echo "[!] WARNING: syft not found; skipping SBOM." >&2

echo "[*] semgrep -> $OUT/semgrep.json"
run_scan semgrep semgrep scan --config p/default --quiet --json \
  --output "$OUT/semgrep.json" \
  --exclude .git --exclude out --exclude node_modules "$TARGET"

echo "[*] trivy -> $OUT/trivy.json"
run_scan trivy trivy fs --scanners vuln,misconfig --format json \
  --output "$OUT/trivy.json" --quiet \
  --skip-dirs .git --skip-dirs out --skip-dirs node_modules "$TARGET"

echo "[*] gitleaks (files) -> $OUT/gitleaks-dir.json"
if gitleaks dir --help >/dev/null 2>&1; then
  run_scan "gitleaks (files)" gitleaks dir "$TARGET" --redact --max-target-megabytes 10 \
    --report-format json --report-path "$OUT/gitleaks-dir.json" --exit-code 0
else
  run_scan "gitleaks (files)" gitleaks detect --source "$TARGET" --no-git --redact \
    --report-format json --report-path "$OUT/gitleaks-dir.json" --exit-code 0
fi

if [ -d "$TARGET/.git" ]; then
  echo "[*] gitleaks (history) -> $OUT/gitleaks-git.json"
  if gitleaks git --help >/dev/null 2>&1; then
    run_scan "gitleaks (history)" gitleaks git "$TARGET" --redact \
      --report-format json --report-path "$OUT/gitleaks-git.json" --exit-code 0
  else
    run_scan "gitleaks (history)" gitleaks detect --source "$TARGET" --redact \
      --report-format json --report-path "$OUT/gitleaks-git.json" --exit-code 0
  fi
fi

python3 - "$OUT/gitleaks-dir.json" "$OUT/gitleaks-git.json" "$OUT/gitleaks.json" <<'PY'
import json
import sys


def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


merged = load(sys.argv[1]) + load(sys.argv[2])
with open(sys.argv[3], "w", encoding="utf-8") as handle:
    json.dump(merged, handle)
PY

echo "[*] syft -> $OUT/sbom.json"
if command -v syft >/dev/null 2>&1; then
  if ! syft "$TARGET" -o json > "$OUT/sbom.json" 2>/dev/null; then
    echo "[!] WARNING: syft failed; SBOM may be missing." >&2
  fi
fi

{
  echo "semgrep:  $(semgrep --version 2>/dev/null || echo n/a)"
  echo "trivy:    $(trivy --version 2>/dev/null | head -n1 || echo n/a)"
  echo "gitleaks: $(gitleaks version 2>/dev/null || echo n/a)"
  echo "syft:     $(syft version 2>/dev/null | head -n1 || echo n/a)"
} > "$OUT/versions.txt"

ARGS=(--out "$OUT" --target "$NAME" --top 5 --fail-on "$FAIL_ON" --strip-prefix "$TARGET_ABS" --scan-root "$TARGET_ABS" --global-scanignore "$GLOBAL_SCANIGNORE")
[ "$FREE" = "1" ] && ARGS+=(--free)
python3 "$SCRIPT_DIR/report.py" "${ARGS[@]}"
