function Collect-BrowserPaths {
    param($Dir)
    Save-Cmd $Dir 'browser_paths.txt' {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine('Browser profile path inventory')
        [void]$sb.AppendLine('Directory listing only. Databases were not opened or copied.')
        [void]$sb.AppendLine('Host: ' + $env:COMPUTERNAME)
        [void]$sb.AppendLine('Collected: ' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
        [void]$sb.AppendLine('')
        $rel = @(
            'AppData\Local\Google\Chrome\User Data',
            'AppData\Local\Google\Chrome Beta\User Data',
            'AppData\Local\Google\Chrome SxS\User Data',
            'AppData\Local\Microsoft\Edge\User Data',
            'AppData\Local\Microsoft\Edge Beta\User Data',
            'AppData\Local\Microsoft\Edge SxS\User Data',
            'AppData\Local\BraveSoftware\Brave-Browser\User Data',
            'AppData\Local\BraveSoftware\Brave-Browser-Beta\User Data',
            'AppData\Local\Chromium\User Data',
            'AppData\Local\Vivaldi\User Data',
            'AppData\Local\Opera Software\Opera Stable',
            'AppData\Roaming\Opera Software\Opera Stable',
            'AppData\Roaming\Mozilla\Firefox\Profiles',
            'AppData\Local\Mozilla\Firefox\Profiles',
            'AppData\Roaming\Waterfox\Profiles',
            'AppData\Roaming\librewolf\Profiles',
            'AppData\Local\Microsoft\Internet Explorer'
        )
        $userDirs = @(Get-UserProfileDirs)
        foreach ($u in $userDirs) {
            [void]$sb.AppendLine('======== User: ' + $u.Name + ' (' + $u.FullName + ') ========')
            $any = $false
            foreach ($r in $rel) {
                $p = Join-Path $u.FullName $r
                if (Test-Path -LiteralPath $p) {
                    $any = $true
                    [void]$sb.AppendLine('')
                    [void]$sb.AppendLine('EXISTS  ' + $p)
                    [void]$sb.AppendLine('  (top-level listing only; files shown as names and sizes)')
                    Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue | Sort-Object { -not $_.PSIsContainer }, Name | ForEach-Object {
                        if ($_.PSIsContainer) {
                            [void]$sb.AppendLine('  [DIR]  ' + $_.Name + '  WrittenUtc:' + $_.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
                        } else {
                            [void]$sb.AppendLine('  [FILE] ' + $_.Name + '  Size:' + $_.Length + '  WrittenUtc:' + $_.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
                        }
                    }
                }
            }
            if (-not $any) { [void]$sb.AppendLine('(no known browser profile paths found)') }
            [void]$sb.AppendLine('')
        }
        $sb.ToString()
    }
}
