#!/usr/bin/env bash
# Install the scanner suite used by bin/scan.sh.
# Pulls the latest official GitHub release for each tool (no curl | bash).
set -euo pipefail

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)
    TRIVY_ARCH="64bit"; GL_ARCH="x64"; SYFT_ARCH="amd64"; GRYPE_ARCH="amd64" ;;
  aarch64|arm64)
    TRIVY_ARCH="ARM64"; GL_ARCH="arm64"; SYFT_ARCH="arm64"; GRYPE_ARCH="arm64" ;;
  *)
    echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac

latest_tag() {
  local auth=()
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    auth=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
  fi
  curl -fsSL "${auth[@]+"${auth[@]}"}" "https://api.github.com/repos/$1/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1
}

echo "[*] semgrep"
python3 -m pip install --user --quiet semgrep
export PATH="$HOME/.local/bin:$PATH"
grep -q '.local/bin' "$HOME/.bashrc" 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"

echo "[*] trivy"
V="$(latest_tag aquasecurity/trivy)"; V="${V#v}"
curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${V}/trivy_${V}_Linux-${TRIVY_ARCH}.deb" -o /tmp/trivy.deb
sudo dpkg -i /tmp/trivy.deb

echo "[*] gitleaks"
V="$(latest_tag gitleaks/gitleaks)"; V="${V#v}"
curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${V}/gitleaks_${V}_linux_${GL_ARCH}.tar.gz" -o /tmp/gitleaks.tgz
tar -xzf /tmp/gitleaks.tgz -C /tmp gitleaks
sudo install -m 0755 /tmp/gitleaks /usr/local/bin/gitleaks

echo "[*] syft"
V="$(latest_tag anchore/syft)"; V="${V#v}"
curl -fsSL "https://github.com/anchore/syft/releases/download/v${V}/syft_${V}_linux_${SYFT_ARCH}.tar.gz" -o /tmp/syft.tgz
tar -xzf /tmp/syft.tgz -C /tmp syft
sudo install -m 0755 /tmp/syft /usr/local/bin/syft

echo "[*] grype"
V="$(latest_tag anchore/grype)"; V="${V#v}"
curl -fsSL "https://github.com/anchore/grype/releases/download/v${V}/grype_${V}_linux_${GRYPE_ARCH}.tar.gz" -o /tmp/grype.tgz
tar -xzf /tmp/grype.tgz -C /tmp grype
sudo install -m 0755 /tmp/grype /usr/local/bin/grype

echo "[*] installed:"
semgrep --version || true
trivy --version | head -n1 || true
gitleaks version || true
syft version | head -n1 || true
grype version | head -n1 || true
