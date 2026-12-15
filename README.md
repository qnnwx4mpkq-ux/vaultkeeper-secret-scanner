# VaultKeeper

> **Secret Exposure Scanner** — catch credentials *before* they land in your git history.

A zero-dependency CLI that scans source trees for accidentally committed secrets. It combines two detectors:

- **Signature rules** for well-known credential formats (AWS keys, GitHub tokens, private key blocks, Slack tokens, generic password assignments).
- **Shannon-entropy heuristic** that flags high-randomness values assigned to keys — the usual shape of a hand-rolled secret that no signature knows about.

Findings are always **redacted** in reports, so the tool never re-leaks what it finds.

## The problem it solves

Secrets get committed every day: an AWS key pasted into a config during debugging, a `.env` that was never gitignored, a token in a test fixture. Once pushed, the secret is in history and must be rotated. Manual review does not scale, and heavyweight scanners are awkward to drop into every repo. VaultKeeper is one file you can run anywhere Python runs, including CI, with no install-time dependencies.

## Install

```bash
pip install -e .
```

Requires Python 3.9+. No runtime dependencies.

## Usage

```bash
# Human-readable report
vaultkeeper scan .

# Machine-readable, redacted JSON
vaultkeeper scan . --format json

# CI gate: exit 1 if anything is found
vaultkeeper scan . --fail-on-found

# Tune the entropy threshold (default 3.5)
vaultkeeper scan src --min-entropy 4.0
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | Scan completed, no findings (or gate not enabled) |
| `1` | Findings present **and** `--fail-on-found` was set |
| `2` | Usage error / path not found |

## What it detects

| Code | Severity | Pattern |
|---|---|---|
| `AWS_ACCESS_KEY_ID` | critical | `AKIA`/`ASIA` + 16 uppercase alphanumerics |
| `GITHUB_TOKEN` | critical | `ghp_`/`gho_`/`ghs_`/... + 36+ chars |
| `PRIVATE_KEY_BLOCK` | critical | PEM private key header |
| `SLACK_TOKEN` | high | `xoxb-`/`xoxp-`/... tokens |
| `GENERIC_API_KEY` | high | `api_key = "..."` style assignments |
| `HIGH_ENTROPY_VALUE` | medium | Random-looking value with entropy ≥ threshold |

Obvious placeholders (`changeme`, `your_*`, `${VAR}`, `<...>`) are suppressed to keep signal high.

## Design notes

- Skips binary files, `.git/`, dependency folders, and files larger than 2 MB.
- De-duplicates findings when multiple rules match the same location.
- The CI workflow scans the codebase itself — a self-check that the repo stays clean.

## Roadmap

- [ ] Git-history scanning (`git log -p`) for already-committed secrets
- [ ] Config file to allow-list approved findings with justification
- [ ] SARIF reporter for GitHub code-scanning integration

## License

MIT — see [LICENSE](LICENSE).
