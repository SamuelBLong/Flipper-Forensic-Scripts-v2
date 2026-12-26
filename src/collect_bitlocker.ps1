function Collect-Bitlocker {
    param($Dir)
    Save-Cmd $Dir 'BLKeys.txt' {
        $sb = New-Object System.Text.StringBuilder
        $isAdmin = Test-IsAdmin
        [void]$sb.AppendLine('BitLocker status and protectors')
        [void]$sb.AppendLine('Host: ' + $env:COMPUTERNAME)
        [void]$sb.AppendLine('User: ' + $env:USERNAME)
        [void]$sb.AppendLine('Admin: ' + $isAdmin)
        [void]$sb.AppendLine('Collected: ' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
        [void]$sb.AppendLine('Out: ' + $Dir)
        if (-not $isAdmin) {
            [void]$sb.AppendLine('WARNING: Not running elevated; protector queries may fail with Access Denied.')
        }
        [void]$sb.AppendLine('')

        [void]$sb.AppendLine('======== manage-bde -status ========')
        $statusOut = Invoke-NativeCmd 'manage-bde.exe' '-status' 45
        [void]$sb.AppendLine($statusOut)

        $targets = New-Object 'System.Collections.Generic.List[string]'
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($drv in @(Get-ReadyDrives)) {
            if ($drv.DriveType -eq [System.IO.DriveType]::Fixed -or $drv.DriveType -eq [System.IO.DriveType]::Removable) {
                $dl = $drv.Name.TrimEnd('\')
                if ($dl -and $seen.Add($dl)) { [void]$targets.Add($dl) }
            }
        }
        if ($targets.Count -eq 0) {
            try {
                foreach ($d in @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop | Where-Object { $_.DriveType -eq 2 -or $_.DriveType -eq 3 })) {
                    if ($d.DeviceID -and $seen.Add($d.DeviceID)) { [void]$targets.Add($d.DeviceID) }
                }
            } catch {}
        }
        if ($targets.Count -eq 0) {
            try {
                foreach ($d in @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Name -match '^[A-Za-z]$' })) {
                    $dl = $d.Name + ':'
                    if ($seen.Add($dl)) { [void]$targets.Add($dl) }
                }
            } catch {}
        }
        foreach ($m in [regex]::Matches([string]$statusOut, '\\\\\?\\Volume\{[^}]+\}\\')) {
            if ($seen.Add($m.Value)) { [void]$targets.Add($m.Value) }
        }

        $recoveryKeys = New-Object 'System.Collections.Generic.List[string]'
        foreach ($vol in $targets) {
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine('======== manage-bde -protectors -get ' + $vol + ' ========')
            $protOut = Invoke-NativeCmd 'manage-bde.exe' ('-protectors -get ' + $vol) 45
            [void]$sb.AppendLine($protOut)
            foreach ($km in [regex]::Matches([string]$protOut, '\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}')) {
                [void]$recoveryKeys.Add($vol + '  ' + $km.Value)
            }
        }

        if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine('======== Get-BitLockerVolume ========')
            try {
                $blv = Get-BitLockerVolume -ErrorAction Stop |
                    Select-Object MountPoint, VolumeType, VolumeStatus, ProtectionStatus, EncryptionMethod, LockStatus |
                    Format-Table -AutoSize -Wrap |
                    Out-String -Width 240
                [void]$sb.AppendLine($blv)
            } catch {
                [void]$sb.AppendLine('[Get-BitLockerVolume error: ' + $_.Exception.Message + ']')
            }
        }

        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('======== Recovery Password Summary ========')
        if ($recoveryKeys.Count -gt 0) {
            foreach ($rk in $recoveryKeys) { [void]$sb.AppendLine($rk) }
        } else {
            [void]$sb.AppendLine('(no 48-digit numerical recovery passwords found)')
        }

        $sb.ToString()
    }
}
