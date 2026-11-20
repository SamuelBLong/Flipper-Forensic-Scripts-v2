function Collect-Bitlocker {
    param($Dir)
    Save-Cmd $Dir 'BLKeys.txt' {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine('BitLocker status and protectors')
        [void]$sb.AppendLine('Host: ' + $env:COMPUTERNAME)
        [void]$sb.AppendLine('User: ' + $env:USERNAME)
        [void]$sb.AppendLine('Collected: ' + (Get-Date).ToString('o'))
        [void]$sb.AppendLine('Out: ' + $Dir)
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('======== manage-bde -status ========')
        [void]$sb.AppendLine(((manage-bde -status 2>&1) | Out-String))
        $letters = @()
        try { $letters = @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name + ':' }) } catch {}
        if (-not $letters) {
            try { $letters = @(Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -eq 2 -or $_.DriveType -eq 3 } | ForEach-Object { $_.DeviceID }) } catch {}
        }
        foreach ($L in $letters) {
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine('======== manage-bde -protectors -get ' + $L + ' ========')
            [void]$sb.AppendLine(((manage-bde -protectors -get $L 2>&1) | Out-String))
        }
        $sb.ToString()
    }
}
