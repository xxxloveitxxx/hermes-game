# Manual triage checklist

Use this for every `unknown` or `needs_human` finding. Timebox: 60 seconds per finding.

## 1. Context

- [ ] Does the path fit a real secret, or is it a test/vendor/doc fixture?
- [ ] Is the finding in the current HEAD, or only in git history (`present_in_head`)?
- [ ] Is the repository public or private? A live key in a public repo is an emergency.

## 2. Snippet

- [ ] Read the matched line and 2–3 surrounding lines.
- [ ] Is it a hardcoded string, a variable assignment, or a comment?
- [ ] Does the value match a provider format (`AKIA...`, `sk_live_...`, `ghp_...`)?
- [ ] Is it a placeholder (`YOUR_`, `example`, `dummy`, `changeme`, `xxx`)?
- [ ] Is it a hash, UUID, or base64 blob rather than a credential?

## 3. Verdict

- `likely_real` — looks like an active credential or exploitable issue.
- `false_positive` — the scanner is wrong; not an issue.
- `accepted_risk` — real, but the client accepts it; requires sign-off.
- `needs_human` — cannot decide from the snippet.

## 4. Evidence and action

- [ ] Write a one-sentence reason.
- [ ] State the business impact or blast radius.
- [ ] State the suggested action.
- [ ] Set `reportable` only when the finding is verified and safe to show the client.

## Safety rules

- Static review only. Never run the target's code.
- Never test the credential against the provider. That can be unauthorized access.
- Never paste raw secrets into `triage.json`, chat, or the report.
- Use `masked_value` and `masked_snippet` only.
- Apply a two-person rule for `likely_real`.
- If real, notify the client privately and recommend rotation.

## Workflow

```bash
make scan
python3 bin/init_triage.py out/report.json <repo>
# Fill eval/<repo>/triage.json using this checklist.
python3 bin/validate_triage.py eval/<repo>/triage.json
```

`out/report.json` contains pipeline facts. `eval/<repo>/triage.json` adds judgment.
Labels live in `eval/` so they are version-controlled. Never put raw secrets in either file.
