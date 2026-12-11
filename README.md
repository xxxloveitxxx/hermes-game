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

## Triage workflow

1. Scan: `make scan` writes `out/report.md` and `out/report.json`.
2. Create labels: `python3 bin/init_triage.py out/report.json <repo>` writes `eval/<repo>/triage.json`.
3. Fill verdicts using [`docs/triage-checklist.md`](docs/triage-checklist.md).
4. Validate: `python3 bin/validate_triage.py eval/<repo>/triage.json`.

`report.json` contains pipeline facts only. `triage.json` adds judgment. Labels live in `eval/` so they are version-controlled. The schema is in [`triage.schema.json`](triage.schema.json). Never put raw secrets in either file.

## Triage and `.scanignore`

Every finding is labeled by path context: `unknown`, `likely_test`,
`likely_vendor`, `likely_docs`, or `suppressed: <reason>`. Classification never
removes a finding; the full report always contains it.

To suppress a finding explicitly, add a `.scanignore` to the scanned repo:

```json
[
  {"path": "src/config.py", "reason": "Intentional placeholder, rotated weekly"},
  {"path": "docs/*.md", "reason": "Documentation examples"},
  {"tool": "gitleaks", "rule": "generic api key", "path": "testdata/", "reason": "Fake fixtures"}
]
```

Rules match by `path` (exact, directory prefix, or glob), and optionally by
`tool` and `rule` (case-insensitive substring of the finding title). A rule with
no selector is ignored. Suppressed findings stay in `report.md` with their
reason and are logged to `out/suppressed.json`.

The free preview (`FREE=1`) shows only `unknown` findings and reports how many
were classified or suppressed.

### Global suppressions for third-party scans

For repos you don't control, pass a global rules file:

```bash
GLOBAL_SCANIGNORE=kit-scanignore.example.json bash bin/scan-list.sh
bash bin/scan.sh --global-scanignore kit-scanignore.example.json /path/to/repo out
```

Target `.scanignore` rules are checked first, so a repo can override the global
baseline. `kit-scanignore.example.json` is a conservative starting point and is
not applied automatically.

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
