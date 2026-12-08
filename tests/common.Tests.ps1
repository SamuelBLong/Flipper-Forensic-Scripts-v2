#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

# Pester tests for src/common.ps1.
# All Windows-only / environment-dependent commands are mocked, so these run
# anywhere PowerShell + Pester are installed (CI uses windows-latest for
# faithful path and $env:COMPUTERNAME semantics).

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'src/common.ps1')
}

Describe 'Save-Text' {
    It 'writes UTF-8 with no BOM and the exact content' {
        $tmp = Join-Path $TestDrive 'a.txt'
        Save-Text $tmp 'hello world'
        $bytes = [System.IO.File]::ReadAllBytes($tmp)
        # No UTF-8 BOM (EF BB BF) at the start.
        ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) |
            Should -BeFalse
        [System.IO.File]::ReadAllText($tmp) | Should -Be 'hello world'
    }
}

Describe 'Save-Cmd' {
    It 'writes the command output as a text file' {
        $dir = Join-Path $TestDrive 'mod1'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Save-Cmd $dir 'out.txt' { 'line-one' }
        Test-Path (Join-Path $dir 'out.txt') | Should -BeTrue
        (Get-Content (Join-Path $dir 'out.txt') -Raw) | Should -Match 'line-one'
    }

    It 'records a tab-delimited commands.log entry (timestamp, file, command)' {
        $dir = Join-Path $TestDrive 'mod2'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Save-Cmd $dir 'thing.txt' { 'abc' }
        $log = Get-Content (Join-Path $dir 'commands.log') -Raw
        $log | Should -Match "`tthing.txt`t"   # file name, tab-delimited
        $log | Should -Match "'abc'"            # captured command text
        # Leading ISO-8601 timestamp.
        $log | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}'
    }

    It 'captures an exception instead of throwing' {
        $dir = Join-Path $TestDrive 'mod3'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        { Save-Cmd $dir 'err.txt' { throw 'kaboom' } } | Should -Not -Throw
        (Get-Content (Join-Path $dir 'err.txt') -Raw) | Should -Match 'kaboom'
    }

    It 'truncates output larger than 4,000,000 chars with the volume marker' {
        $dir = Join-Path $TestDrive 'mod4'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Save-Cmd $dir 'big.txt' { 'x' * 4000001 }
        $raw = Get-Content (Join-Path $dir 'big.txt') -Raw
        $raw | Should -Match '\[truncated for 64 MiB BADUSBMSC volume\]'
    }
}

Describe 'Get-BadusbMscLetter' {
    It 'returns the drive letter when a BADUSBMSC volume has one' {
        Mock Get-Volume { [pscustomobject]@{ DriveLetter = 'E' } } `
            -ParameterFilter { $FileSystemLabel -eq 'BADUSBMSC' }
        Get-BadusbMscLetter | Should -Be 'E:'
    }

    It 'falls back to the WMI VolumeName match and returns its DeviceID' {
        Mock Get-Volume { @() }
        Mock Get-CimInstance { [pscustomobject]@{ DeviceID = 'F:'; VolumeName = 'BADUSBMSC' } } `
            -ParameterFilter { $ClassName -eq 'Win32_LogicalDisk' }
        Get-BadusbMscLetter | Should -Be 'F:'
    }

    It 'returns $null when no BADUSBMSC volume is present' {
        Mock Get-Volume { @() }
        Mock Get-CimInstance { @([pscustomobject]@{ DeviceID = 'C:'; VolumeName = 'OS' }) } `
            -ParameterFilter { $ClassName -eq 'Win32_LogicalDisk' }
        Mock Get-WmiObject { @() }
        Get-BadusbMscLetter | Should -BeNullOrEmpty
    }
}

Describe 'Resolve-EvidenceRoot' {
    It 'returns an explicitly provided $EvidenceRoot' {
        $EvidenceRoot = 'Z:\Evidence'
        Resolve-EvidenceRoot | Should -Be 'Z:\Evidence'
    }

    It 'uses Get-EvidenceRoot when no explicit root is set' {
        $EvidenceRoot = $null
        Mock Get-EvidenceRoot { 'E:\Evidence' }
        Resolve-EvidenceRoot | Should -Be 'E:\Evidence'
    }
}

Describe 'New-SessionDir' {
    It 'creates <root>\<COMPUTERNAME>_<timestamp>\<module> and returns it' {
        $root = Join-Path $TestDrive 'Evidence'
        Mock Resolve-EvidenceRoot { $root }
        Mock Start-Transcript { }
        $global:__transcript = $null
        $env:COMPUTERNAME = 'TESTHOST'

        $dir = New-SessionDir 'sysmod'

        $pattern = [regex]::Escape($root) +
            '[\\/]TESTHOST_\d{2}-\d{2}-\d{4}_\d{2}-\d{2}-\d{2}[\\/]sysmod'
        $dir | Should -Match $pattern
        Test-Path $dir | Should -BeTrue
    }

    It 'fails closed (exit 2) and writes nothing when no evidence volume is found' {
        # Run in a child process because New-SessionDir calls `exit 2`.
        $common = (Join-Path $script:RepoRoot 'src/common.ps1')
        $child = Join-Path $TestDrive 'failclosed.ps1'
        $probe = Join-Path $TestDrive 'should-not-exist'
        @"
. '$common'
# Force the "no volume" path and neutralise the sleeps.
function Resolve-EvidenceRoot { `$null }
function Start-Sleep { param([int]`$Seconds) }
New-SessionDir 'x' | Out-Null
# Unreachable if fail-closed worked:
New-Item -ItemType Directory -Force -Path '$probe' | Out-Null
"@ | Set-Content -Path $child -Encoding UTF8

        pwsh -NoProfile -File $child | Out-Null
        $LASTEXITCODE | Should -Be 2
        Test-Path $probe | Should -BeFalse
    }
}

Describe 'Write-RunManifest' {
    It 'writes manifest.json with host, UTC times, script hash and a SHA256 per output file' {
        $dir = Join-Path $TestDrive 'mf1'
        New-Item -ItemType Directory -Force -Path (Join-Path $dir 'sub') | Out-Null
        Save-Text (Join-Path $dir 'a.txt') 'alpha'
        Save-Text (Join-Path $dir 'sub/b.txt') 'bravo'
        $env:COMPUTERNAME = 'TESTHOST'

        Write-RunManifest $dir

        $raw = Get-Content (Join-Path $dir 'manifest.json') -Raw
        # Check the timestamps in the raw text: PowerShell 7's ConvertFrom-Json
        # turns ISO strings into [datetime] and reformats them.
        $raw | Should -Match '"started_utc":\s*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"'
        $raw | Should -Match '"finished_utc":\s*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"'
        $m = $raw | ConvertFrom-Json
        $m.manifest_version | Should -Be 1
        $m.suite_version | Should -Not -BeNullOrEmpty
        $m.host | Should -Be 'TESTHOST'
        $m.script.sha256 | Should -Match '^[0-9a-f]{64}$'

        $m.files.Count | Should -Be 2
        $a = $m.files | Where-Object { $_.path -eq 'a.txt' }
        $b = $m.files | Where-Object { $_.path -eq 'sub/b.txt' }
        # SHA256("alpha") / SHA256("bravo"), UTF-8 without BOM.
        $a.sha256 | Should -Be '8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8'
        $b.sha256 | Should -Be 'f144a6907dc4284d1f9fe6a7d9b9ff53c02c1d07ba68f24d413d7ff7f757a782'
        $a.bytes | Should -Be 5
    }

    It 'does not list manifest.json in its own file list on a re-run' {
        $dir = Join-Path $TestDrive 'mf2'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Save-Text (Join-Path $dir 'x.txt') 'x'
        Write-RunManifest $dir
        Write-RunManifest $dir
        $m = Get-Content (Join-Path $dir 'manifest.json') -Raw | ConvertFrom-Json
        @($m.files | ForEach-Object { $_.path }) | Should -Be @('x.txt')
    }

    It 'never throws; leaves manifest_error.txt when it cannot build the manifest' {
        $dir = Join-Path $TestDrive 'mf3'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Mock ConvertTo-Json { throw 'boom' }
        { Write-RunManifest $dir } | Should -Not -Throw
        Test-Path (Join-Path $dir 'manifest.json') | Should -BeFalse
        (Get-Content (Join-Path $dir 'manifest_error.txt') -Raw) | Should -Match 'boom'
    }
}

Describe 'Write-Done' {
    It 'writes DONE.txt and a manifest that includes it' {
        $dir = Join-Path $TestDrive 'done1'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Mock Start-Sleep { }
        Mock Stop-Transcript { }
        Write-Done $dir
        $m = Get-Content (Join-Path $dir 'manifest.json') -Raw | ConvertFrom-Json
        @($m.files | ForEach-Object { $_.path }) | Should -Contain 'DONE.txt'
    }
}
