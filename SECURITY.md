# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

- If this repository is public, use **Security → Report a vulnerability** on GitHub (private vulnerability reporting).
- Otherwise, contact the maintainer, [@SamuelBLong](https://github.com/SamuelBLong), privately through GitHub.

Include the version or commit, what you did, what happened, and what you expected. You should get a reply within 7 days.

**Never include case data, device images, extracted user content or key material in a report**, even as an example. Describe the problem, or reproduce it with synthetic data you made yourself. See [CONTRIBUTING.md](CONTRIBUTING.md#evidence-handling).

## Supported versions

Only the latest release gets security fixes. Fixes are listed in the release notes.

## What counts

Anything that could change, lose or leak evidence, or make the tool's output untrustworthy. For example: a parsing bug that hides or alters data, a hash or audit-log check that can be bypassed, a crafted input file that runs code, a dependency with a known vulnerability, or a secret committed to the repository.

## How this repository is protected

- Dependabot alerts and security updates are on, and `.github/dependabot.yml` opens weekly update PRs.
- `pre-commit` and CI (`security-baseline.yml`) run gitleaks over every commit, block files over 5 MB, and lint with ruff.
- Third-party GitHub Actions are pinned to commit SHAs, and workflows default to read-only tokens.
