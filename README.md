# hermes-game
A game built with Hermes Agent and OpenHands

## Security scan

This repo includes a small security-audit kit: Semgrep (SAST), Trivy
(dependencies/secrets/misconfig), Gitleaks (secrets) and Syft (SBOM).

Open the repo in a Codespace (the devcontainer installs the tools), then:

```bash
make scan
```

The ranked report is written to `out/report.md`; raw results are in `out/`.
Scan only code you own or are explicitly authorized to test.
