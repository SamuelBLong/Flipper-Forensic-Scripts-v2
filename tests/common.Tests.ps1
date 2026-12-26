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
        ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) |
            Should -BeFalse
        [System.IO.File]::ReadAllText($tmp) | Should -Be 'hello world'
    }

    It 'truncates content when volume free space is near the reserve limit' {
        Mock Get-DriveFreeBytes { return [int64]($MinFreeSpaceReserveBytes + 200) }
        $tmp = Join-Path $TestDrive 'tight.txt'
        Save-Text $tmp ('A' * 500)
        $raw = [System.IO.File]::ReadAllText($tmp)
        $raw | Should -Match '\[truncated: BADUSBMSC volume free-space guard'
    }

    It 'allows critical files to bypass the free-space guard with -SkipSpaceGuard' {
        Mock Get-DriveFreeBytes { return [int64]1024 }
        $tmp = Join-Path $TestDrive 'done.txt'
        Save-Text -Path $tmp -Text 'OK' -SkipSpaceGuard
        [System.IO.File]::ReadAllText($tmp) | Should -Be 'OK'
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

    It 'records a UTF-8 no-BOM tab-delimited commands.log entry with UTC time, duration, and status' {
        $dir = Join-Path $TestDrive 'mod2'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Save-Cmd $dir 'thing.txt' { 'abc' }
        $logPath = Join-Path $dir 'commands.log'
        $bytes = [System.IO.File]::ReadAllBytes($logPath)
        ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) |
            Should -BeFalse
        $log = Get-Content $logPath -Raw
        $log | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z'
        $log | Should -Match "`tthing\.txt`t\d+ms`tOK`t"
        $log | Should -Match "'abc'"
    }

    It 'captures a terminating exception instead of throwing' {
        $dir = Join-Path $TestDrive 'mod3'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        { Save-Cmd $dir 'err.txt' { throw 'kaboom' } } | Should -Not -Throw
        (Get-Content (Join-Path $dir 'err.txt') -Raw) | Should -Match 'kaboom'
        (Get-Content (Join-Path $dir 'commands.log') -Raw) | Should -Match "`tERROR`t"
    }

    It 'captures non-terminating cmdlet errors into the evidence file instead of dropping them' {
        $dir = Join-Path $TestDrive 'mod_nonterm'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Save-Cmd $dir 'nonterm.txt' { Write-Error 'visible-warning' }
        (Get-Content (Join-Path $dir 'nonterm.txt') -Raw) | Should -Match 'visible-warning'
    }

    It 'truncates output larger than 4,000,000 chars with the volume marker' {
        $dir = Join-Path $TestDrive 'mod4'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Save-Cmd $dir 'big.txt' { 'x' * 4000001 }
        $raw = Get-Content (Join-Path $dir 'big.txt') -Raw
        $raw | Should -Match '\[truncated at 4000000 chars for BADUSBMSC volume\]'
    }

    It 'does not throw when Save-Text fails with IOException' {
        $dir = Join-Path $TestDrive 'mod_ioerr'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Mock Save-Text { throw (New-Object System.IO.IOException 'disk full') }
        { Save-Cmd $dir 'fail.txt' { 'data' } } | Should -Not -Throw
        (Get-Content (Join-Path $dir 'commands.log') -Raw) | Should -Match 'WRITE_ERROR:disk full'
    }
}

Describe 'Invoke-NativeCmd' {
    It 'captures stdout and exit code from a real subprocess' {
        $out = Invoke-NativeCmd 'pwsh' '-NoProfile -Command "Write-Output ok123"' 15
        $out | Should -Match 'ok123'
        $script:__lastNativeExitCode | Should -Be 0
        $script:__lastNativeTimedOut | Should -BeFalse
    }

    It 'kills a hung subprocess and marks TIMED OUT' {
        $out = Invoke-NativeCmd 'pwsh' '-NoProfile -Command "Start-Sleep -Seconds 15"' 1
        $out | Should -Match '\[TIMED OUT after 1s:'
        $script:__lastNativeTimedOut | Should -BeTrue
    }
}

Describe 'Get-BadusbMscLetter' {
    It 'prefers ready DriveInfo match before WMI or Get-Volume' {
        Mock Get-ReadyDrives { @([pscustomobject]@{ IsReady = $true; VolumeLabel = 'BADUSBMSC'; Name = 'G:\' }) }
        Get-BadusbMscLetter | Should -Be 'G:'
    }

    It 'falls back to Get-Volume when DriveInfo has no match' {
        Mock Get-ReadyDrives { @() }
        Mock Get-Volume { [pscustomobject]@{ DriveLetter = 'E' } } `
            -ParameterFilter { $FileSystemLabel -eq 'BADUSBMSC' }
        Get-BadusbMscLetter | Should -Be 'E:'
    }

    It 'falls back to WMI VolumeName match and returns its DeviceID' {
        Mock Get-ReadyDrives { @() }
        Mock Get-Volume { @() }
        Mock Get-CimInstance { [pscustomobject]@{ DeviceID = 'F:'; VolumeName = 'BADUSBMSC' } } `
            -ParameterFilter { $ClassName -eq 'Win32_LogicalDisk' }
        Get-BadusbMscLetter | Should -Be 'F:'
    }

    It 'never returns SystemDrive even if labeled BADUSBMSC' {
        $sys = if ($env:SystemDrive) { $env:SystemDrive.TrimEnd('\') } else { 'C:' }
        Mock Get-ReadyDrives { @([pscustomobject]@{ IsReady = $true; VolumeLabel = 'BADUSBMSC'; Name = ($sys + '\') }) }
        Mock Get-Volume { @() }
        Mock Get-CimInstance { @() }
        Mock Get-WmiObject { @() }
        Get-BadusbMscLetter | Should -BeNullOrEmpty
    }

    It 'returns $null when no BADUSBMSC volume is present' {
        Mock Get-ReadyDrives { @([pscustomobject]@{ IsReady = $true; VolumeLabel = 'OS'; Name = 'C:\' }) }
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

    It 'fails closed ($null) instead of falling back to $PSScriptRoot' {
        $EvidenceRoot = $null
        Mock Get-EvidenceRoot { $null }
        Resolve-EvidenceRoot | Should -BeNullOrEmpty
    }
}

Describe 'New-SessionDir' {
    It 'creates <root>\<COMPUTERNAME>_<timestamp>\<module> and avoids collisions' {
        $root = Join-Path $TestDrive 'Evidence'
        Mock Resolve-EvidenceRoot { $root }
        Mock Start-Transcript { }
        $global:__transcript = $null
        $env:COMPUTERNAME = 'TESTHOST'

        $dir1 = New-SessionDir 'sysmod'
        $global:__transcript = $null
        $dir2 = New-SessionDir 'sysmod'

        $pattern = [regex]::Escape($root) +
            '[\\/]TESTHOST_\d{2}-\d{2}-\d{4}_\d{2}-\d{2}-\d{2}(?:_\d+)?[\\/]sysmod'
        $dir1 | Should -Match $pattern
        $dir2 | Should -Match $pattern
        $dir2 | Should -Not -Be $dir1
        Test-Path $dir1 | Should -BeTrue
        Test-Path $dir2 | Should -BeTrue
    }

    It 'fails closed (exit 2) and writes nothing when no evidence volume is found' {
        $common = (Join-Path $script:RepoRoot 'src/common.ps1')
        $child = Join-Path $TestDrive 'failclosed.ps1'
        $probe = Join-Path $TestDrive 'should-not-exist'
        @"
. '$common'
function Resolve-EvidenceRoot { `$null }
function Start-Sleep { param([int]`$Seconds) }
New-SessionDir 'x' | Out-Null
New-Item -ItemType Directory -Force -Path '$probe' | Out-Null
"@ | Set-Content -Path $child -Encoding UTF8

        pwsh -NoProfile -File $child | Out-Null
        $LASTEXITCODE | Should -Be 2
        Test-Path $probe | Should -BeFalse
    }
}

Describe 'Write-RunManifest' {
    It 'writes manifest_version 2 with elevation info, UTC times, script hash and per-file SHA256' {
        $dir = Join-Path $TestDrive 'mf1'
        New-Item -ItemType Directory -Force -Path (Join-Path $dir 'sub') | Out-Null
        Save-Text (Join-Path $dir 'a.txt') 'alpha'
        Save-Text (Join-Path $dir 'sub/b.txt') 'bravo'
        $env:COMPUTERNAME = 'TESTHOST'

        Write-RunManifest $dir

        $raw = Get-Content (Join-Path $dir 'manifest.json') -Raw
        $raw | Should -Match '"started_utc":\s*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"'
        $raw | Should -Match '"finished_utc":\s*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"'
        $m = $raw | ConvertFrom-Json
        $m.manifest_version | Should -Be 2
        $m.suite_version | Should -Be '0.2.0'
        $m.host | Should -Be 'TESTHOST'
        $m.is_admin | Should -BeOfType [bool]
        $m.process_bitness | Should -Match '^(32|64)-bit$'
        $m.script.sha256 | Should -Match '^[0-9a-f]{64}$'

        $m.files.Count | Should -Be 2
        $a = $m.files | Where-Object { $_.path -eq 'a.txt' }
        $b = $m.files | Where-Object { $_.path -eq 'sub/b.txt' }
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
    It 'stops transcript, writes DONE.txt with Admin status, and includes DONE.txt in manifest' {
        $dir = Join-Path $TestDrive 'done1'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Mock Start-Sleep { }
        Mock Stop-Transcript { }
        $global:__transcript = Join-Path $dir 'transcript.txt'
        Write-Done $dir
        Should -Invoke Stop-Transcript -Times 1
        $doneText = Get-Content (Join-Path $dir 'DONE.txt') -Raw
        $doneText | Should -Match 'Admin: (True|False)'
        $m = Get-Content (Join-Path $dir 'manifest.json') -Raw | ConvertFrom-Json
        @($m.files | ForEach-Object { $_.path }) | Should -Contain 'DONE.txt'
    }
}
