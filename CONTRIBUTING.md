# Contributing

Before your first commit:

```
pip install pre-commit
pre-commit install
```

The hooks (ruff lint and format for the Python helpers, a 5 MB file limit, gitleaks) run on every commit and again in CI (`.github/workflows/security-baseline.yml`). PowerShell is checked by PSScriptAnalyzer and Pester in CI; run `Invoke-Pester ./tests` locally before opening a pull request.

Edit `src/*.ps1`, never the generated `payloads/`, and update `SHA256SUMS` in the same commit when a listed file changes.

Test payloads only on machines you own. Output from a real target, including the `BADUSBMSC` volume's contents, never goes into this repository.

## Evidence handling

This is forensic tooling. The rule below applies to every issue, pull request, commit, comment, attachment and CI log.

**Never put any of these in this repository or on its GitHub pages:**

- **Case data:** anything from a real examination, including extracted files, databases, messages, photos, reports, logs, screenshots, names, phone numbers, serial numbers or case numbers.
- **Device images:** full or partial dumps, chip-off reads, partitions, backups or memory captures, compressed or not, from any device that is not your own test device.
- **Key material:** BitLocker recovery keys, encryption keys, keystores, passwords, PINs, tokens or private keys, from any device or account.

Tests and examples use **synthetic data you generated yourself**, or a public reference data set named in `VALIDATION.md`. If a test needs a sample from a real lab device you own, keep it outside the repository and record its SHA-256 and where it came from instead.

If something sensitive does get committed, do not just delete it in a new commit, because it stays in the history. Tell the maintainer privately right away so the history can be rewritten and anything exposed can be rotated.

The `pre-commit` hooks and CI block files over 5 MB and scan for secrets, but they cannot recognise case data. That part is on you.
