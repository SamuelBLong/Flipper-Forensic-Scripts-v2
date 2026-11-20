function Collect-SystemTriage {
    param($Dir)
    Save-Cmd $Dir 'systeminfo.txt' { systeminfo }
    Save-Cmd $Dir 'whoami_all.txt' { whoami /all }
    Save-Cmd $Dir 'net_user.txt' { net user }
    Save-Cmd $Dir 'net_localgroup_administrators.txt' { net localgroup administrators }
    Save-Cmd $Dir 'ipconfig_all.txt' { ipconfig /all }
    Save-Cmd $Dir 'route_print.txt' { route print }
    Save-Cmd $Dir 'netstat_ano.txt' { netstat -ano }
    Save-Cmd $Dir 'net_share.txt' { net share }
    Save-Cmd $Dir 'schtasks.txt' { schtasks /query /fo LIST /v }
    Save-Cmd $Dir 'services.txt' {
        Get-Service | Sort-Object Status, Name | Format-Table -AutoSize Name, Status, StartType, DisplayName | Out-String -Width 240
    }
    Save-Cmd $Dir 'hostname_env.txt' {
        'COMPUTERNAME=' + $env:COMPUTERNAME
        'USERDOMAIN=' + $env:USERDOMAIN
        'USERNAME=' + $env:USERNAME
        'USERPROFILE=' + $env:USERPROFILE
        'OS=' + $env:OS
        'PROCESSOR_ARCHITECTURE=' + $env:PROCESSOR_ARCHITECTURE
    }
}
