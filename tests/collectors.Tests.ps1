#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

# Pester tests for the src/collect_*.ps1 module functions, assembled scripts,
# plain-text launchers, and generated DuckyScript payloads.

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'src/common.ps1')
    Get-ChildItem (Join-Path $script:RepoRoot 'src') -Filter 'collect_*.ps1' |
        ForEach-Object { . $_.FullName }
}

Describe 'Collector output manifests' {
    BeforeEach { Mock Save-Cmd { } }

    It 'Collect-SystemTriage requests the 11 system-triage files, all in the session dir' {
        Collect-SystemTriage 'X:\out'
        Should -Invoke Save-Cmd -Exactly -Times 11
        Should -Invoke Save-Cmd -Exactly -Times 11 -ParameterFilter { $Dir -eq 'X:\out' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'systeminfo.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'net_localgroup_administrators.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'schtasks.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'hostname_env.txt' }
    }

    It 'Collect-ProcessNetwork requests the 4 process/network files' {
        Collect-ProcessNetwork 'X:\out'
        Should -Invoke Save-Cmd -Exactly -Times 4
        Should -Invoke Save-Cmd -Exactly -Times 4 -ParameterFilter { $Dir -eq 'X:\out' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'get_process.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'net_tcp_connection.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'tasklist_v.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'arp.txt' }
    }

    It 'Collect-UsbPnp requests the 4 USB/PnP registry files' {
        Collect-UsbPnp 'X:\out'
        Should -Invoke Save-Cmd -Exactly -Times 4
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'reg_enum_usb.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'reg_mounteddevices.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'reg_usbstor.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'reg_usb.txt' }
    }

    It 'Collect-TimeSkew requests time_skew.txt' {
        Collect-TimeSkew 'X:\out'
        Should -Invoke Save-Cmd -Exactly -Times 1
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'time_skew.txt' -and $Dir -eq 'X:\out' }
    }

    It 'Collect-Bitlocker requests BLKeys.txt' {
        Collect-Bitlocker 'X:\out'
        Should -Invoke Save-Cmd -Exactly -Times 1
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'BLKeys.txt' -and $Dir -eq 'X:\out' }
    }

    It 'Collect-BrowserPaths requests browser_paths.txt' {
        Collect-BrowserPaths 'X:\out'
        Should -Invoke Save-Cmd -Exactly -Times 1
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'browser_paths.txt' -and $Dir -eq 'X:\out' }
    }

    It 'Collect-CryptoHints requests crypto_hints.txt' {
        Collect-CryptoHints 'X:\out'
        Should -Invoke Save-Cmd -Exactly -Times 1
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'crypto_hints.txt' -and $Dir -eq 'X:\out' }
    }
}

Describe 'Collector behavior with mocked host commands' {
    It 'Collect-Bitlocker extracts letterless volume GUIDs and summarizes recovery passwords' {
        $dir = Join-Path $TestDrive 'bl_run'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Mock Get-ReadyDrives { @([pscustomobject]@{ IsReady = $true; DriveType = [System.IO.DriveType]::Fixed; Name = 'C:\' }) }
        Mock Invoke-NativeCmd {
            if ($Arguments -eq '-status') {
                return "Volume \\?\Volume{11111111-2222-3333-4444-555555555555}\ [Hidden]"
            }
            if ($Arguments -match 'Volume\{11111111') {
                return "Numerical Password:`r`n  123456-123456-123456-123456-123456-123456-123456-123456"
            }
            return 'No key protectors found.'
        }

        Collect-Bitlocker $dir
        $raw = Get-Content (Join-Path $dir 'BLKeys.txt') -Raw
        $raw | Should -Match 'Volume\{11111111-2222-3333-4444-555555555555\}'
        $raw | Should -Match 'Recovery Password Summary'
        $raw | Should -Match '123456-123456-123456-123456-123456-123456-123456-123456'
    }

    It 'Collect-TimeSkew records a single-instant snapshot and W32Time registry fallback' {
        $dir = Join-Path $TestDrive 'ts_run'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Mock Invoke-NativeCmd { return 'mocked-output' }

        Collect-TimeSkew $dir
        $raw = Get-Content (Join-Path $dir 'time_skew.txt') -Raw
        $raw | Should -Match 'Snapshot \(local\):'
        $raw | Should -Match 'Snapshot \(UTC\):'
        $raw | Should -Match 'W32Time Registry Parameters'
    }
}

Describe 'Syntax and plain DuckyScript invariants' {
    It 'parses every PowerShell source and launcher with zero parse errors' {
        $psFiles = Get-ChildItem -Path (Join-Path $script:RepoRoot 'src') -Recurse -Filter '*.ps1' -File
        $psFiles.Count | Should -BeGreaterThan 0
        foreach ($f in $psFiles) {
            $tokens = $null
            $errors = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because ($f.FullName + ' should parse cleanly')
        }
    }

    It 'emits plain DuckyScript payloads without -EncodedCommand and with slow HID pacing' {
        $txts = Get-ChildItem -Path $script:RepoRoot -Filter '*.txt' -File
        $txts.Count | Should -BeGreaterThan 0
        foreach ($t in $txts) {
            $raw = Get-Content -LiteralPath $t.FullName -Raw
            $nonRem = ($raw -split "`r?`n" | Where-Object { $_ -notmatch '^\s*REM\b' }) -join "`n"
            $nonRem | Should -Not -Match '-EncodedCommand|\s-Enc(\s|$)'
            $raw | Should -Match 'DEFAULT_STRING_DELAY\s+\d+'
            $raw | Should -Match 'DEFAULT_DELAY\s+\d+'
        }
    }
}
