#!/usr/bin/env bash
# Install the pinned scanner suite used by bin/scan.sh.
# Override versions with SEMGREP_VERSION, TRIVY_VERSION, GITLEAKS_VERSION,
# SYFT_VERSION, or GRYPE_VERSION.
set -euo pipefail

SEMGREP_VERSION="${SEMGREP_VERSION:-1.189.0}"
TRIVY_VERSION="${TRIVY_VERSION:-0.77.0}"
GITLEAKS_VERSION="${GITLEAKS_VERSION:-8.30.1}"
SYFT_VERSION="${SYFT_VERSION:-1.57.2}"
GRYPE_VERSION="${GRYPE_VERSION:-0.122.1}"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)
    TRIVY_ARCH="64bit"; GL_ARCH="x64"; SYFT_ARCH="amd64"; GRYPE_ARCH="amd64" ;;
  aarch64|arm64)
    TRIVY_ARCH="ARM64"; GL_ARCH="arm64"; SYFT_ARCH="arm64"; GRYPE_ARCH="arm64" ;;
  *)
    echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac

sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c -
  else
    shasum -a 256 -c -
  fi
}

verify() {
  local file="$1" checksums="$2" name="$3" expected
  expected=$(awk -v n="$name" '$2 == n {print $1; exit}' "$checksums")
  if [ -z "$expected" ]; then
    echo "ERROR: no checksum for $name in $checksums" >&2
    exit 1
  fi
  printf '%s  %s\n' "$expected" "$file" | sha256_check >/dev/null
  echo "    verified $name"
}

echo "[*] semgrep $SEMGREP_VERSION"
python3 -m pip install --user --quiet "semgrep==${SEMGREP_VERSION}"
export PATH="$HOME/.local/bin:$PATH"
grep -q '.local/bin' "$HOME/.bashrc" 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"

echo "[*] trivy $TRIVY_VERSION"
TRIVY_BASE="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"
TRIVY_DEB="trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.deb"
curl -fsSL "$TRIVY_BASE/trivy_${TRIVY_VERSION}_checksums.txt" -o /tmp/trivy_checksums.txt
curl -fsSL "$TRIVY_BASE/$TRIVY_DEB" -o /tmp/trivy.deb
verify /tmp/trivy.deb /tmp/trivy_checksums.txt "$TRIVY_DEB"
sudo dpkg -i /tmp/trivy.deb

echo "[*] gitleaks $GITLEAKS_VERSION"
GL_BASE="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
GL_TGZ="gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz"
curl -fsSL "$GL_BASE/gitleaks_${GITLEAKS_VERSION}_checksums.txt" -o /tmp/gitleaks_checksums.txt
curl -fsSL "$GL_BASE/$GL_TGZ" -o /tmp/gitleaks.tgz
verify /tmp/gitleaks.tgz /tmp/gitleaks_checksums.txt "$GL_TGZ"
tar -xzf /tmp/gitleaks.tgz -C /tmp gitleaks
sudo install -m 0755 /tmp/gitleaks /usr/local/bin/gitleaks

echo "[*] syft $SYFT_VERSION"
SYFT_BASE="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}"
SYFT_TGZ="syft_${SYFT_VERSION}_linux_${SYFT_ARCH}.tar.gz"
curl -fsSL "$SYFT_BASE/syft_${SYFT_VERSION}_checksums.txt" -o /tmp/syft_checksums.txt
curl -fsSL "$SYFT_BASE/$SYFT_TGZ" -o /tmp/syft.tgz
verify /tmp/syft.tgz /tmp/syft_checksums.txt "$SYFT_TGZ"
tar -xzf /tmp/syft.tgz -C /tmp syft
sudo install -m 0755 /tmp/syft /usr/local/bin/syft

echo "[*] grype $GRYPE_VERSION"
GRYPE_BASE="https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}"
GRYPE_TGZ="grype_${GRYPE_VERSION}_linux_${GRYPE_ARCH}.tar.gz"
curl -fsSL "$GRYPE_BASE/grype_${GRYPE_VERSION}_checksums.txt" -o /tmp/grype_checksums.txt
curl -fsSL "$GRYPE_BASE/$GRYPE_TGZ" -o /tmp/grype.tgz
verify /tmp/grype.tgz /tmp/grype_checksums.txt "$GRYPE_TGZ"
tar -xzf /tmp/grype.tgz -C /tmp grype
sudo install -m 0755 /tmp/grype /usr/local/bin/grype

echo "[*] installed:"
semgrep --version || true
trivy --version | head -n1 || true
gitleaks version || true
syft version | head -n1 || true
grype version | head -n1 || true
