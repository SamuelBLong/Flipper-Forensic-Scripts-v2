# Tests

Pester (v5) tests for the PowerShell sources.

- `common.Tests.ps1` — `src/common.ps1`: `Save-Text` (UTF-8, no BOM),
  `Save-Cmd` (text output, `commands.log`, exception capture, 4,000,000-char
  truncation), `Get-BadusbMscLetter` volume resolution, `Resolve-EvidenceRoot`,
  `New-SessionDir` output-folder naming, and **fail-closed `exit 2`** when the
  `BADUSBMSC` volume is missing.
- `collectors.Tests.ps1` — the `collect_*.ps1` functions, with `Save-Cmd`
  mocked: each module's exact output-file manifest and that every file is
  written into the session directory it was given.

All Windows-only commands are mocked, so no real collection runs.

## Run locally

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -Force -SkipPublisherCheck
Invoke-Pester -Path tests
```

CI runs these on `windows-latest` (see `.github/workflows/pester.yml`).
