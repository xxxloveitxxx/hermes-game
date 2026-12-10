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
python3 -m pip install --user "semgrep==1.189.0"
brew install trivy gitleaks syft        # macOS
# or run .devcontainer/install-tools.sh on Linux
```

`install-tools.sh` pins Semgrep, Trivy, Gitleaks, Syft and Grype to known
versions and verifies the SHA-256 checksum of every download. Override a
version with `SEMGREP_VERSION`, `TRIVY_VERSION`, `GITLEAKS_VERSION`,
`SYFT_VERSION`, or `GRYPE_VERSION`.

### Scan another repo

```bash
bash bin/scan.sh /path/to/repo out
```

### Fail the build on serious findings

```bash
FAIL_ON=critical bash bin/scan.sh . out
```

### Tests

```bash
make test              # unit tests; no external tools needed
make test-integration  # full scan of a temp repo containing a fake secret
```

### Scan a list of remote repositories

`bin/scan-list.sh` clones each repo in a list (full history, so secret scanning
sees every commit), scans it, and writes one report per repo plus an index.

1. Add URLs to `repos.txt`, one per line (`#` comments are ignored).
2. For private repos, export a fine-grained, read-only token:

```bash
export GITHUB_TOKEN="github_pat_..."
```

3. Run it:

```bash
bash bin/scan-list.sh repos.txt
```

4. Read `out-batch/summary.md` and `out-batch/<owner_repo>/report.md`.
   Add `--keep` as the first argument to keep the clones for inspection.

Only scan repositories you own or are explicitly authorized to test. The
script uses full clones because Gitleaks cannot lazy-fetch blobs from a
partial clone.

### CI and pre-commit

- `.github/workflows/security-scan.yml` runs the scan on push and pull requests,
  publishes the report to the job summary, and uploads it as an artifact.
- `.pre-commit-config.yaml` runs Gitleaks and Semgrep before each commit:

```bash
pre-commit install
```
