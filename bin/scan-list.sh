#!/usr/bin/env bash
# Batch scan a list of remote git repositories.
# Usage: bash bin/scan-list.sh [--keep] <repos.txt> [output_dir]
# Set GLOBAL_SCANIGNORE=path to apply global rules to every repo.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export GLOBAL_SCANIGNORE="${GLOBAL_SCANIGNORE:-}"

KEEP=false
DRY_RUN=false
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP=true; shift ;;
    --dry-run) DRY_RUN=true; shift ;;
    --) shift; break ;;
    -*) echo "ERROR: unknown option '$1'" >&2; exit 2 ;;
    *) break ;;
  esac
done

REPO_LIST="${1:-repos.txt}"
OUT_BASE="${2:-out-batch}"
TOKEN="${GITHUB_TOKEN:-}"

if [ ! -f "$REPO_LIST" ]; then
  echo "ERROR: repository list '$REPO_LIST' not found." >&2
  exit 1
fi

REPO_COUNT=$(grep -cvE '^[[:space:]]*(#|$)' "$REPO_LIST" || true)
echo "Starting batch scan of $REPO_COUNT repositories..."
echo "WARNING: only scan repositories you own or are authorized to test." >&2
echo "WARNING: batch cloning can hit rate limits; use a read-only token for private repos." >&2

parse_repo() {
  local repo_url="$1"
  clean_url=$(printf '%s' "$repo_url" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/\.git$//; s#/$##')
  if [[ "$clean_url" =~ github\.com[:/]([^/]+)/([^/]+) ]]; then
    safe_name="${BASH_REMATCH[1]}_${BASH_REMATCH[2]}"
  else
    safe_name=$(printf '%s' "$clean_url" | sed -E 's#^[a-zA-Z]+://##; s#[^a-zA-Z0-9]+#_#g; s#^_+##; s#_+$##')
  fi
  [ -n "$safe_name" ] || safe_name="repo_$RANDOM"
}

if [ "$DRY_RUN" = true ]; then
  echo "Dry run: $REPO_COUNT repositories"
  while IFS= read -r repo_url || [ -n "$repo_url" ]; do
    [[ -z "$repo_url" || "$repo_url" =~ ^[[:space:]]*# ]] && continue
    parse_repo "$repo_url"
    printf '%s -> %s\n' "$clean_url" "$safe_name"
  done < "$REPO_LIST"
  exit 0
fi

mkdir -p "$OUT_BASE"
TEMP_ROOT="$(mktemp -d)"

if [ "$KEEP" = false ]; then
  trap 'echo "Cleaning up temporary clones..."; rm -rf "$TEMP_ROOT"' EXIT
else
  echo "Keeping clones in $TEMP_ROOT"
fi

SUMMARY_FILE="$OUT_BASE/summary.md"
{
  echo "# Batch Security Scan Summary"
  echo ""
  echo "| Repository | Status | Critical | High | Report |"
  echo "|---|---|---|---|---|"
} > "$SUMMARY_FILE"

export GIT_TERMINAL_PROMPT=0

B64_TOKEN=""
if [ -n "$TOKEN" ]; then
  B64_TOKEN=$(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\n')
fi

# Auth goes through the environment, not argv, so the token never appears in ps.
clone_repo() {
  local url="$1" dest="$2"
  if [ -n "$B64_TOKEN" ]; then
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0=http.extraheader \
    GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $B64_TOKEN" \
      git clone --no-tags "$url" "$dest"
  else
    git clone --no-tags "$url" "$dest"
  fi
}

while IFS= read -r repo_url || [ -n "$repo_url" ]; do
  [[ -z "$repo_url" || "$repo_url" =~ ^[[:space:]]*# ]] && continue

  parse_repo "$repo_url"

  temp_dir="$TEMP_ROOT/$safe_name"
  repo_out="$OUT_BASE/$safe_name"
  mkdir -p "$repo_out"

  echo "------------------------------------------------------------"
  echo "Scanning: $clean_url"

  # Full clone: gitleaks' go-git cannot lazy-fetch blobs from a partial clone.
  if ! clone_repo "$clean_url" "$temp_dir" >"$repo_out/clone.log" 2>&1; then
    echo "WARNING: failed to clone $clean_url (see $repo_out/clone.log); skipping." >&2
    echo "| \`$safe_name\` | Clone failed | - | - | - |" >> "$SUMMARY_FILE"
    continue
  fi

  if bash "$SCRIPT_DIR/scan.sh" "$temp_dir" "$repo_out" >"$repo_out/scan.log" 2>&1; then
    report_file="$repo_out/report.md"
    crit=$(awk -F'|' '/^\| *Critical *\|/{gsub(/[^0-9]/,"",$3); print $3; exit}' "$report_file" 2>/dev/null)
    high=$(awk -F'|' '/^\| *High *\|/{gsub(/[^0-9]/,"",$3); print $3; exit}' "$report_file" 2>/dev/null)
    crit=${crit:-0}
    high=${high:-0}
    echo "| \`$safe_name\` | OK | $crit | $high | [\`report.md\`]($safe_name/report.md) |" >> "$SUMMARY_FILE"
    echo "Finished: $safe_name (critical=$crit, high=$high)"
  else
    echo "WARNING: scan failed for $safe_name (see $repo_out/scan.log)." >&2
    echo "| \`$safe_name\` | Scan failed | - | - | - |" >> "$SUMMARY_FILE"
  fi
done < "$REPO_LIST"

echo "------------------------------------------------------------"
echo "Batch scan complete. Summary: $SUMMARY_FILE"
