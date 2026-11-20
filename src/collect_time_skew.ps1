function Collect-TimeSkew {
    param($Dir)
    Save-Cmd $Dir 'time_skew.txt' {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine('Time and timezone snapshot')
        [void]$sb.AppendLine('Host: ' + $env:COMPUTERNAME)
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('Get-Date (local): ' + (Get-Date).ToString('o'))
        [void]$sb.AppendLine('Get-Date (UTC):   ' + (Get-Date).ToUniversalTime().ToString('o'))
        [void]$sb.AppendLine('Get-Date ticks:   ' + (Get-Date).Ticks)
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('======== [System.TimeZoneInfo]::Local ========')
        [void]$sb.AppendLine(([System.TimeZoneInfo]::Local | Format-List | Out-String))
        [void]$sb.AppendLine('======== tzutil /g ========')
        [void]$sb.AppendLine(((tzutil /g 2>&1) | Out-String))
        [void]$sb.AppendLine('======== w32tm /query /status ========')
        [void]$sb.AppendLine(((w32tm /query /status 2>&1) | Out-String))
        [void]$sb.AppendLine('======== w32tm /query /source ========')
        [void]$sb.AppendLine(((w32tm /query /source 2>&1) | Out-String))
        [void]$sb.AppendLine('======== w32tm /query /configuration ========')
        [void]$sb.AppendLine(((w32tm /query /configuration 2>&1) | Out-String))
        $sb.ToString()
    }
}
