# Hermes Security Audit Kit

A hardened, batch-capable security scanner for GitHub repositories. Combines
Semgrep, Trivy, Gitleaks, and Syft to surface historical secrets, dependency
risks, and misconfigurations — with full commit history scanning and pinned
tool versions.

## Who this is for

- Founders and engineering leads who need a straight answer on "are we exposed?"
- Teams preparing for due diligence, a customer security review, or an investor ask.
- Teams with years of history, many contributors, or repos that have never been scanned.
- Anyone who wants the scan wired into CI instead of run once and forgotten.

## Free vs. paid

**Free (this repo):** run the scanner yourself and get a ranked preview: the top
5 findings, the severity mix, and the file/line for each. No fix instructions,
no retest, no sign-off.

```bash
FREE=1 bash bin/scan.sh . out   # gated preview: top 5, no fix guidance
```

Send `out/report.md` only. The raw JSON in `out/` contains the full finding list
and is not part of the free preview.

**Paid engagement:**

- Full finding list, deduplicated and manually verified.
- Business-impact prioritization: what to fix before the demo, the fundraise,
  or the customer review, and what can wait.
- A concrete remediation plan, or remediation done with your team.
- Re-test after fixes, with before/after evidence.
- A signed report you can hand to a customer, investor, or auditor.
- Optional: CI/pre-commit wiring and a monthly re-scan retainer.

**What this is not:** a penetration test, a compliance certification, or legal
advice. It finds exposed secrets, vulnerable dependencies, and risky
configuration. It does not prove the absence of other issues.

## Responsible use

Only scan repositories you own or are explicitly authorized to test. If you
find a live credential, do not use it: rotate it and disclose it privately.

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
