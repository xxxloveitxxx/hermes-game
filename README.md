# hermes-game
A game built with Hermes Agent and OpenHands

> The game source is not currently in this repository. What is here is the
> security-audit kit that was scaffolded alongside it.

## Security scan

This repo includes a small security-audit kit: Semgrep (SAST), Trivy
(dependencies/misconfig), Gitleaks (secrets, files + git history) and Syft
(SBOM).

Open the repo in a Codespace (the devcontainer installs the tools), then:

```bash
make scan
```

The ranked report is written to `out/report.md`; raw results are in `out/`.
Scan only code you own or are explicitly authorized to test.

### Prerequisites (outside the devcontainer)

```bash
python3 -m pip install --user semgrep
brew install trivy gitleaks syft        # macOS
# or run .devcontainer/install-tools.sh on Linux
```

### Scan another repo

```bash
bash bin/scan.sh /path/to/repo out
```

### Fail the build on serious findings

```bash
FAIL_ON=critical bash bin/scan.sh . out
```

### CI and pre-commit

- `.github/workflows/security-scan.yml` runs the scan on push and pull requests,
  publishes the report to the job summary, and uploads it as an artifact.
- `.pre-commit-config.yaml` runs Gitleaks and Semgrep before each commit:

```bash
pre-commit install
```
