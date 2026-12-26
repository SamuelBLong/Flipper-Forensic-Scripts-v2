function Collect-SystemTriage {
    param($Dir)
    Save-Cmd $Dir 'systeminfo.txt' { Invoke-NativeCmd 'systeminfo.exe' '' 90 }
    Save-Cmd $Dir 'whoami_all.txt' { Invoke-NativeCmd 'whoami.exe' '/all' 30 }
    Save-Cmd $Dir 'net_user.txt' { Invoke-NativeCmd 'net.exe' 'user' 30 }
    Save-Cmd $Dir 'net_localgroup_administrators.txt' {
        $sb = New-Object System.Text.StringBuilder
        $adminGroupName = 'administrators'
        try {
            $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
            $acct = $sid.Translate([System.Security.Principal.NTAccount]).Value
            if ($acct -match '\\(.+)$') { $adminGroupName = $Matches[1] }
        } catch {}

        if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
            [void]$sb.AppendLine('======== Get-LocalGroupMember -SID S-1-5-32-544 ========')
            try {
                $members = Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop |
                    Select-Object ObjectClass, Name, PrincipalSource, SID |
                    Format-Table -AutoSize -Wrap |
                    Out-String -Width 240
                [void]$sb.AppendLine($members)
            } catch {
                [void]$sb.AppendLine('[Get-LocalGroupMember error: ' + $_.Exception.Message + ']')
            }
        }
        [void]$sb.AppendLine('======== net localgroup "' + $adminGroupName + '" ========')
        [void]$sb.AppendLine((Invoke-NativeCmd 'net.exe' ('localgroup "' + $adminGroupName + '"') 30))
        $sb.ToString()
    }
    Save-Cmd $Dir 'ipconfig_all.txt' { Invoke-NativeCmd 'ipconfig.exe' '/all' 30 }
    Save-Cmd $Dir 'route_print.txt' { Invoke-NativeCmd 'route.exe' 'print' 30 }
    Save-Cmd $Dir 'netstat_ano.txt' { Invoke-NativeCmd 'netstat.exe' '-ano' 45 }
    Save-Cmd $Dir 'net_share.txt' { Invoke-NativeCmd 'net.exe' 'share' 30 }
    Save-Cmd $Dir 'schtasks.txt' { Invoke-NativeCmd 'schtasks.exe' '/query /fo LIST /v' 90 }
    Save-Cmd $Dir 'services.txt' {
        Get-Service | Sort-Object Status, Name | Format-Table -AutoSize -Wrap Name, Status, StartType, DisplayName | Out-String -Width 240
    }
    Save-Cmd $Dir 'hostname_env.txt' {
        'COMPUTERNAME=' + $env:COMPUTERNAME
        'USERDOMAIN=' + $env:USERDOMAIN
        'USERNAME=' + $env:USERNAME
        'USERPROFILE=' + $env:USERPROFILE
        'OS=' + $env:OS
        'PROCESSOR_ARCHITECTURE=' + $env:PROCESSOR_ARCHITECTURE
        'IS_ADMIN=' + (Test-IsAdmin)
        'PROCESS_BITNESS=' + $(if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' })
        'PS_VERSION=' + $PSVersionTable.PSVersion.ToString()
    }
}
