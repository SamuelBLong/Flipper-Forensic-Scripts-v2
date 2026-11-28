#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

# Pester tests for the src/collect_*.ps1 module functions.
#
# Each collector is a thin wrapper that calls Save-Cmd $Dir <file> { ... }.
# We mock Save-Cmd so no real Windows commands run, and assert:
#   * the exact set / count of output files each module requests, and
#   * that every output is written into the session directory it was given
#     (output-folder-naming contract at the collector level).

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
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'reg_usbstor.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'reg_usb.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'reg_mounteddevices.txt' }
        Should -Invoke Save-Cmd -Times 1 -ParameterFilter { $File -eq 'reg_enum_usb.txt' }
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
