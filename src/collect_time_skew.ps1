function Collect-TimeSkew {
    param($Dir)
    Save-Cmd $Dir 'time_skew.txt' {
        $sb = New-Object System.Text.StringBuilder
        $now = Get-Date
        $nowUtc = $now.ToUniversalTime()
        [void]$sb.AppendLine('Time and timezone snapshot')
        [void]$sb.AppendLine('Host: ' + $env:COMPUTERNAME)
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('Snapshot (local):     ' + $now.ToString('o'))
        [void]$sb.AppendLine('Snapshot (UTC):       ' + $nowUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ'))
        [void]$sb.AppendLine('Snapshot UTC ticks:   ' + $nowUtc.Ticks)
        [void]$sb.AppendLine('Snapshot local ticks: ' + $now.Ticks)
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('======== [System.TimeZoneInfo]::Local ========')
        [void]$sb.AppendLine(([System.TimeZoneInfo]::Local | Format-List | Out-String))
        [void]$sb.AppendLine('======== tzutil /g ========')
        [void]$sb.AppendLine((Invoke-NativeCmd 'tzutil.exe' '/g' 30))
        [void]$sb.AppendLine('======== W32Time Service Status ========')
        try {
            $w32svc = Get-Service -Name 'W32Time' -ErrorAction Stop |
                Select-Object Name, Status, StartType, DisplayName |
                Format-List | Out-String
            [void]$sb.AppendLine($w32svc)
        } catch {
            [void]$sb.AppendLine('[W32Time service query error: ' + $_.Exception.Message + ']')
        }
        [void]$sb.AppendLine('======== w32tm /query /status ========')
        [void]$sb.AppendLine((Invoke-NativeCmd 'w32tm.exe' '/query /status' 30))
        [void]$sb.AppendLine('======== w32tm /query /source ========')
        [void]$sb.AppendLine((Invoke-NativeCmd 'w32tm.exe' '/query /source' 30))
        [void]$sb.AppendLine('======== w32tm /query /configuration ========')
        [void]$sb.AppendLine((Invoke-NativeCmd 'w32tm.exe' '/query /configuration' 30))
        [void]$sb.AppendLine('======== W32Time Registry Parameters ========')
        [void]$sb.AppendLine((Invoke-NativeCmd 'reg.exe' 'query "HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters"' 30))
        $sb.ToString()
    }
}
