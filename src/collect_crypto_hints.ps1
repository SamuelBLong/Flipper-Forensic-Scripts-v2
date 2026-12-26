function Collect-CryptoHints {
    param($Dir)
    Save-Cmd $Dir 'crypto_hints.txt' {
        $sb = New-Object System.Text.StringBuilder
        $pattern = 'bitlocker|veracrypt|truecrypt|keepass|1password|lastpass|diskcryptor'
        [void]$sb.AppendLine('Encrypted-container and password-manager hints')
        [void]$sb.AppendLine('Host: ' + $env:COMPUTERNAME)
        [void]$sb.AppendLine('Collected: ' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
        [void]$sb.AppendLine('Pattern: ' + $pattern)
        [void]$sb.AppendLine('')

        [void]$sb.AppendLine('======== Matching services ========')
        $svcs = @(Get-Service | Where-Object { $_.Name -match $pattern -or $_.DisplayName -match $pattern })
        if ($svcs) {
            [void]$sb.AppendLine(($svcs | Format-Table -AutoSize -Wrap Name, Status, StartType, DisplayName | Out-String -Width 240))
        } else {
            [void]$sb.AppendLine('(none matched)')
        }

        [void]$sb.AppendLine('======== Matching processes ========')
        $procs = @(Get-Process | Where-Object { $_.ProcessName -match $pattern -or (($_.Path + '') -match $pattern) })
        if ($procs) {
            [void]$sb.AppendLine(($procs | Select-Object Id, ProcessName, Path | Format-Table -AutoSize -Wrap | Out-String -Width 240))
        } else {
            [void]$sb.AppendLine('(none matched)')
        }

        [void]$sb.AppendLine('======== Common program paths (Test-Path only) ========')
        $userDirs = @(Get-UserProfileDirs)
        $rootSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $roots = New-Object 'System.Collections.Generic.List[string]'
        foreach ($cand in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:LOCALAPPDATA, $env:APPDATA)) {
            if ($cand -and $rootSet.Add($cand.TrimEnd('\', '/'))) { [void]$roots.Add($cand) }
        }
        foreach ($u in $userDirs) {
            foreach ($subApp in @('AppData\Local', 'AppData\Roaming')) {
                $ap = Join-Path $u.FullName $subApp
                if ($rootSet.Add($ap.TrimEnd('\', '/'))) { [void]$roots.Add($ap) }
            }
        }
        $bins = @(
            'VeraCrypt\VeraCrypt.exe',
            'TrueCrypt\TrueCrypt.exe',
            'DiskCryptor\dcrypt.exe',
            'KeePass Password Safe 2\KeePass.exe',
            'KeePass Password Safe\KeePass.exe',
            'KeePassXC\KeePassXC.exe',
            '1Password\1Password.exe',
            '1Password 8\1Password.exe',
            '1Password\app\8\1Password.exe',
            'LastPass\lastpass.exe'
        )
        $foundBin = $false
        foreach ($root in $roots) {
            foreach ($bin in $bins) {
                $p = Join-Path $root $bin
                if (Test-Path -LiteralPath $p) {
                    $foundBin = $true
                    [void]$sb.AppendLine('EXISTS  ' + $p)
                }
            }
        }
        if (-not $foundBin) { [void]$sb.AppendLine('(no common install paths found)') }

        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('======== manage-bde -status ========')
        [void]$sb.AppendLine((Invoke-NativeCmd 'manage-bde.exe' '-status' 45))

        [void]$sb.AppendLine('======== Container-like files (.hc .vc .tc .kdbx) ========')
        [void]$sb.AppendLine('Quick listing: profile root (non-recursive) plus Desktop, Documents, Downloads (max depth 4, 30s hard cap).')
        $limit = (Get-Date).AddSeconds(30)
        $timedOut = $false
        $extPat = '^\.(hc|vc|tc|kdbx)$'
        $hitSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $hits = New-Object 'System.Collections.Generic.List[string]'
        $skipAttr = [System.IO.FileAttributes]::ReparsePoint -bor [System.IO.FileAttributes]::Offline

        foreach ($u in $userDirs) {
            if ((Get-Date) -gt $limit) { $timedOut = $true; break }
            try {
                foreach ($f in $u.EnumerateFiles()) {
                    if ((Get-Date) -gt $limit) { $timedOut = $true; break }
                    if ($f.Extension -match $extPat -and $hitSet.Add($f.FullName)) {
                        [void]$hits.Add($f.FullName)
                    }
                }
            } catch {}
            if ($timedOut) { break }

            foreach ($sub in @('Desktop', 'Documents', 'Downloads')) {
                if ((Get-Date) -gt $limit) { $timedOut = $true; break }
                $startPath = Join-Path $u.FullName $sub
                if (-not (Test-Path -LiteralPath $startPath)) { continue }

                $stack = New-Object 'System.Collections.Generic.Stack[object]'
                $stack.Push([pscustomobject]@{ Dir = (New-Object System.IO.DirectoryInfo($startPath)); Depth = 0 })

                while ($stack.Count -gt 0) {
                    if ((Get-Date) -gt $limit) { $timedOut = $true; break }
                    $cur = $stack.Pop()
                    $di = $cur.Dir
                    try {
                        if ($di.Attributes -band $skipAttr) { continue }
                    } catch { continue }

                    try {
                        foreach ($f in $di.EnumerateFiles()) {
                            if ((Get-Date) -gt $limit) { $timedOut = $true; break }
                            if ($f.Extension -match $extPat -and $hitSet.Add($f.FullName)) {
                                [void]$hits.Add($f.FullName)
                            }
                        }
                    } catch {}
                    if ($timedOut) { break }

                    if ($cur.Depth -lt 4) {
                        try {
                            foreach ($child in $di.EnumerateDirectories()) {
                                if ((Get-Date) -gt $limit) { $timedOut = $true; break }
                                if ($child.Attributes -band $skipAttr) { continue }
                                $stack.Push([pscustomobject]@{ Dir = $child; Depth = ($cur.Depth + 1) })
                            }
                        } catch {}
                    }
                }
                if ($timedOut) { break }
            }
        }

        if ($hits.Count -gt 0) {
            foreach ($h in $hits) { [void]$sb.AppendLine($h) }
        } else {
            [void]$sb.AppendLine('(none found in the quick search window)')
        }
        if ($timedOut) {
            [void]$sb.AppendLine('[search stopped at 30 second cap]')
        }
        $sb.ToString()
    }
}
