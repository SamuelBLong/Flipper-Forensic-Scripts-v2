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
