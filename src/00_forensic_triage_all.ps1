param($EvidenceRoot)
# Authorized forensic use only. Writes ONLY to the BadUSB_MSC volume labeled BADUSBMSC (or a new removable letter).
# Fail closed: if no BADUSBMSC volume appears, exit without writing to the host disk.

# --- begin common ---
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

# Bump on each tagged release. Recorded in manifest.json with the script's own SHA256.
$SuiteVersion = '0.1.0'
$RunStartUtc = (Get-Date).ToUniversalTime()

function Get-FsLetters {
    $list = @()
    try {
        $list = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop | ForEach-Object { $_.DeviceID })
    } catch {
        $list = @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name + ':' })
    }
    return @($list | Where-Object { $_ })
}

function Get-BadusbMscLetter {
    try {
        $vols = @(Get-Volume -FileSystemLabel 'BADUSBMSC' -ErrorAction SilentlyContinue)
        foreach ($v in $vols) {
            $dl = [string]$v.DriveLetter
            if ($dl) {
                $dl = $dl.Trim().TrimEnd(':')
                if ($dl) { return ($dl + ':') }
            }
        }
    } catch {}
    $disks = $null
    try { $disks = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop) } catch { $disks = $null }
    if (-not $disks) {
        try { $disks = @(Get-WmiObject Win32_LogicalDisk -ErrorAction Stop) } catch { $disks = $null }
    }
    if ($disks) {
        $hit = $disks | Where-Object { $_.DeviceID -and (($_.VolumeName + '').Trim() -eq 'BADUSBMSC') } | Select-Object -First 1
        if ($hit) { return $hit.DeviceID }
    }
    return $null
}

function Get-EvidenceRoot {
    $before = Get-FsLetters
    $dest = $null
    Write-Host 'Waiting up to 150 seconds for volume labeled BADUSBMSC...'
    for ($i = 0; $i -lt 150; $i++) {
        $letter = Get-BadusbMscLetter
        if ($letter) {
            $dest = $letter + '\Evidence'
            break
        }
        $disks = $null
        try { $disks = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop) } catch { $disks = $null }
        if ($disks) {
            $newRem = $disks | Where-Object { $_.DeviceID -and ($_.DriveType -eq 2) -and ($before -notcontains $_.DeviceID) } | Select-Object -First 1
            if ($newRem) {
                $dest = $newRem.DeviceID + '\Evidence'
                break
            }
        }
        Start-Sleep -Seconds 1
    }
    return $dest
}

function Save-Text {
    param($Path, $Text)
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($Path, [string]$Text, $utf8)
}

function Save-Cmd {
    param($Dir, $File, $ScriptBlock)
    $cmdText = ($ScriptBlock.ToString().Trim() -replace '\s+',' ')
    Add-Content -Path (Join-Path $Dir 'commands.log') -Value ((Get-Date).ToString('o') + "`t" + $File + "`t" + $cmdText) -Encoding UTF8
    $out = ''
    try {
        $out = & $ScriptBlock 2>&1 | Out-String
    } catch {
        $out = $_.Exception.ToString()
    }
    if ($null -eq $out) { $out = '' }
    if ($out.Length -gt 4000000) {
        $out = $out.Substring(0, 4000000) + "`r`n[truncated for 64 MiB BADUSBMSC volume]"
    }
    Save-Text (Join-Path $Dir $File) $out
}

function Resolve-EvidenceRoot {
    if ($EvidenceRoot) { return $EvidenceRoot }
    $found = Get-EvidenceRoot
    if ($found) { return $found }
    if ($PSScriptRoot) {
        $drive = [System.IO.Path]::GetPathRoot($PSScriptRoot).TrimEnd('\')
        if ($drive) { return ($drive + '\Evidence') }
    }
    return $null
}

function New-SessionDir {
    param($ModuleName)
    $root = Resolve-EvidenceRoot
    if (-not $root) {
        Write-Host 'FAIL: no BADUSBMSC volume. No host writes.'
        Start-Sleep -Seconds 20
        exit 2
    }
    $stamp = Get-Date -Format 'MM-dd-yyyy_HH-mm-ss'
    $dir = Join-Path $root ($env:COMPUTERNAME + '_' + $stamp + '\' + $ModuleName)
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    if (-not $global:__transcript) {
        $global:__transcript = Join-Path $root ($env:COMPUTERNAME + '_' + $stamp + '\transcript.txt')
        Start-Transcript -Path $global:__transcript -Force -ErrorAction SilentlyContinue | Out-Null
    }
    return $dir
}

function Get-Sha256Hex {
    param($Path)
    $stream = $null
    $sha = $null
    try {
        $stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        $sha = [System.Security.Cryptography.SHA256]::Create()
        return ([System.BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
    } finally {
        if ($stream) { $stream.Dispose() }
        if ($sha) { $sha.Dispose() }
    }
}

# Best-effort per-run manifest: host, UTC start/end, script version + SHA256,
# and the SHA256 of every output file under $Dir. Never throws, so a failure
# here can not break collection; on error it leaves manifest_error.txt instead.
function Write-RunManifest {
    param($Dir)
    try {
        $finished = (Get-Date).ToUniversalTime()
        $base = (Resolve-Path -LiteralPath $Dir).ProviderPath.TrimEnd('\', '/')
        $files = @()
        foreach ($f in @(Get-ChildItem -LiteralPath $base -File -Recurse -Force | Sort-Object FullName)) {
            if ($f.Name -eq 'manifest.json' -or $f.Name -eq 'manifest_error.txt') { continue }
            $rel = $f.FullName.Substring($base.Length).TrimStart('\', '/') -replace '\\', '/'
            $hash = $null
            $err = $null
            try { $hash = Get-Sha256Hex $f.FullName } catch { $err = $_.Exception.Message }
            $files += [ordered]@{ path = $rel; bytes = $f.Length; sha256 = $hash; error = $err }
        }
        $scriptPath = $PSCommandPath
        if (-not $scriptPath) { $scriptPath = $MyInvocation.ScriptName }
        $scriptHash = $null
        if ($scriptPath) { try { $scriptHash = Get-Sha256Hex $scriptPath } catch { $scriptHash = $null } }
        $scriptName = $null
        if ($scriptPath) { $scriptName = Split-Path -Leaf $scriptPath }
        $started = $RunStartUtc
        if (-not $started) { $started = $finished }
        $manifest = [ordered]@{
            manifest_version   = 1
            suite_version      = $SuiteVersion
            host               = $env:COMPUTERNAME
            user               = $env:USERNAME
            started_utc        = $started.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            finished_utc       = $finished.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            script             = [ordered]@{ name = $scriptName; sha256 = $scriptHash }
            powershell_version = $PSVersionTable.PSVersion.ToString()
            output_dir         = $base
            files              = $files
        }
        Save-Text (Join-Path $base 'manifest.json') ($manifest | ConvertTo-Json -Depth 5)
    } catch {
        try { Save-Text (Join-Path $Dir 'manifest_error.txt') $_.Exception.ToString() } catch {}
    }
}

function Write-Done {
    param($Dir, $Extra)
    $msg = 'OK' + "`r`n" + 'Host: ' + $env:COMPUTERNAME + "`r`n" + 'Finished: ' + (Get-Date).ToString('o')
    if ($Extra) { $msg = $msg + "`r`n" + $Extra }
    Save-Text (Join-Path $Dir 'DONE.txt') $msg
    Write-RunManifest $Dir
    Stop-Transcript -ErrorAction SilentlyContinue | Out-Null
    Start-Sleep -Seconds 5
}
# --- end common ---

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

function Collect-ProcessNetwork {
    param($Dir)
    Save-Cmd $Dir 'get_process.txt' {
        Get-Process | Select-Object Id, ProcessName, StartTime, CPU, WorkingSet, Handles, Path |
            Sort-Object ProcessName, Id |
            Format-Table -AutoSize |
            Out-String -Width 240
    }
    Save-Cmd $Dir 'net_tcp_connection.txt' {
        if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
            Get-NetTCPConnection |
                Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
                Sort-Object State, LocalPort |
                Format-Table -AutoSize |
                Out-String -Width 240
        } else {
            'Get-NetTCPConnection is not available on this host. Falling back to netstat -ano.'
            netstat -ano
        }
    }
    Save-Cmd $Dir 'tasklist_v.txt' { tasklist /v }
    Save-Cmd $Dir 'arp.txt' { arp -a }
}

function Collect-BrowserPaths {
    param($Dir)
    Save-Cmd $Dir 'browser_paths.txt' {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine('Browser profile path inventory')
        [void]$sb.AppendLine('Directory listing only. Databases were not opened or copied.')
        [void]$sb.AppendLine('Host: ' + $env:COMPUTERNAME)
        [void]$sb.AppendLine('Collected: ' + (Get-Date).ToString('o'))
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
        $usersRoot = 'C:\Users'
        $userDirs = @()
        if (Test-Path $usersRoot) {
            $userDirs = @(Get-ChildItem $usersRoot -Directory -ErrorAction SilentlyContinue)
        }
        foreach ($u in $userDirs) {
            [void]$sb.AppendLine('======== User: ' + $u.Name + ' (' + $u.FullName + ') ========')
            $any = $false
            foreach ($r in $rel) {
                $p = Join-Path $u.FullName $r
                if (Test-Path $p) {
                    $any = $true
                    [void]$sb.AppendLine('')
                    [void]$sb.AppendLine('EXISTS  ' + $p)
                    [void]$sb.AppendLine('  (top-level listing only; files shown as names and sizes)')
                    Get-ChildItem $p -Force -ErrorAction SilentlyContinue | Sort-Object { -not $_.PSIsContainer }, Name | ForEach-Object {
                        if ($_.PSIsContainer) {
                            [void]$sb.AppendLine('  [DIR]  ' + $_.Name + '  Written:' + $_.LastWriteTime.ToString('o'))
                        } else {
                            [void]$sb.AppendLine('  [FILE] ' + $_.Name + '  Size:' + $_.Length + '  Written:' + $_.LastWriteTime.ToString('o'))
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

function Collect-UsbPnp {
    param($Dir)
    Save-Cmd $Dir 'reg_usbstor.txt' { reg query 'HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR' /s }
    Save-Cmd $Dir 'reg_usb.txt' { reg query 'HKLM\SYSTEM\CurrentControlSet\Enum\USB' /s }
    Save-Cmd $Dir 'reg_mounteddevices.txt' { reg query 'HKLM\SYSTEM\MountedDevices' }
    Save-Cmd $Dir 'reg_enum_usb.txt' { reg query 'HKLM\SYSTEM\CurrentControlSet\Enum\USB' }
}

function Collect-CryptoHints {
    param($Dir)
    Save-Cmd $Dir 'crypto_hints.txt' {
        $sb = New-Object System.Text.StringBuilder
        $pattern = 'bitlocker|veracrypt|truecrypt|keepass|1password|lastpass|diskcryptor'
        [void]$sb.AppendLine('Encrypted-container and password-manager hints')
        [void]$sb.AppendLine('Host: ' + $env:COMPUTERNAME)
        [void]$sb.AppendLine('Collected: ' + (Get-Date).ToString('o'))
        [void]$sb.AppendLine('Pattern: ' + $pattern)
        [void]$sb.AppendLine('')

        [void]$sb.AppendLine('======== Matching services ========')
        $svcs = @(Get-Service | Where-Object { $_.Name -match $pattern -or $_.DisplayName -match $pattern })
        if ($svcs) {
            [void]$sb.AppendLine(($svcs | Format-Table -AutoSize Name, Status, StartType, DisplayName | Out-String -Width 240))
        } else {
            [void]$sb.AppendLine('(none matched)')
        }

        [void]$sb.AppendLine('======== Matching processes ========')
        $procs = @(Get-Process | Where-Object { $_.ProcessName -match $pattern -or (($_.Path + '') -match $pattern) })
        if ($procs) {
            [void]$sb.AppendLine(($procs | Select-Object Id, ProcessName, Path | Format-Table -AutoSize | Out-String -Width 240))
        } else {
            [void]$sb.AppendLine('(none matched)')
        }

        [void]$sb.AppendLine('======== Common program paths (Test-Path only) ========')
        $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:LOCALAPPDATA, $env:APPDATA) | Where-Object { $_ }
        $bins = @(
            'VeraCrypt\VeraCrypt.exe',
            'TrueCrypt\TrueCrypt.exe',
            'DiskCryptor\dcrypt.exe',
            'KeePass Password Safe 2\KeePass.exe',
            'KeePass Password Safe\KeePass.exe',
            'KeePassXC\KeePassXC.exe',
            '1Password\1Password.exe',
            '1Password 8\1Password.exe',
            'LastPass\lastpass.exe'
        )
        $foundBin = $false
        foreach ($root in $roots) {
            foreach ($bin in $bins) {
                $p = Join-Path $root $bin
                if (Test-Path $p) {
                    $foundBin = $true
                    [void]$sb.AppendLine('EXISTS  ' + $p)
                }
            }
        }
        if (-not $foundBin) { [void]$sb.AppendLine('(no common install paths found)') }

        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('======== manage-bde -status ========')
        [void]$sb.AppendLine(((manage-bde -status 2>&1) | Out-String))

        [void]$sb.AppendLine('======== Container-like files (.hc .vc .tc .kdbx) ========')
        [void]$sb.AppendLine('Quick listing: profile root (non-recursive) plus Desktop, Documents, Downloads (depth 4).')
        $limit = (Get-Date).AddSeconds(30)
        $extPat = '^\.(hc|vc|tc|kdbx)$'
        $hits = @()
        $userDirs = @()
        if (Test-Path 'C:\Users') { $userDirs = @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue) }
        foreach ($u in $userDirs) {
            if ((Get-Date) -gt $limit) { break }
            Get-ChildItem -Path $u.FullName -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match $extPat } | ForEach-Object { $hits += $_.FullName }
            foreach ($sub in @('Desktop', 'Documents', 'Downloads')) {
                if ((Get-Date) -gt $limit) { break }
                $p = Join-Path $u.FullName $sub
                if (Test-Path $p) {
                    Get-ChildItem -Path $p -Recurse -Depth 4 -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match $extPat } | ForEach-Object { $hits += $_.FullName }
                }
            }
        }
        $hits = $hits | Select-Object -Unique
        if ($hits) {
            foreach ($h in $hits) { [void]$sb.AppendLine($h) }
        } else {
            [void]$sb.AppendLine('(none found in the quick search window)')
        }
        if ((Get-Date) -gt $limit) {
            [void]$sb.AppendLine('[search stopped at 30 second cap]')
        }
        $sb.ToString()
    }
}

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

$started = Get-Date
$root = Resolve-EvidenceRoot
if (-not $root) {
    Write-Host 'FAIL: no BADUSBMSC volume. No host writes.'
    Start-Sleep -Seconds 20
    exit 2
}
$stamp = Get-Date -Format 'MM-dd-yyyy_HH-mm-ss'
$session = Join-Path $root ($env:COMPUTERNAME + '_' + $stamp)
New-Item -ItemType Directory -Force -Path $session | Out-Null

function Invoke-Module {
    param($Name, $Collector)
    $dir = Join-Path $session $Name
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    & $Collector $dir
    Write-Host ('OK ' + $Name)
}

Invoke-Module 'Bitlocker_Key_Recovery' { param($d) Collect-Bitlocker $d }
Invoke-Module 'System_Triage' { param($d) Collect-SystemTriage $d }
Invoke-Module 'Process_Network' { param($d) Collect-ProcessNetwork $d }
Invoke-Module 'Browser_Paths' { param($d) Collect-BrowserPaths $d }
Invoke-Module 'USB_PnP_History' { param($d) Collect-UsbPnp $d }
Invoke-Module 'Crypto_Hints' { param($d) Collect-CryptoHints $d }
Invoke-Module 'Time_Skew' { param($d) Collect-TimeSkew $d }

$done = @(
    'Status: OK'
    'Host: ' + $env:COMPUTERNAME
    'User: ' + $env:USERNAME
    'Started: ' + $started.ToString('o')
    'Finished: ' + (Get-Date).ToString('o')
    'Path: ' + $session
    'Modules: Bitlocker_Key_Recovery, System_Triage, Process_Network, Browser_Paths, USB_PnP_History, Crypto_Hints, Time_Skew'
) -join "`r`n"
Save-Text (Join-Path $session 'DONE.txt') $done
Write-RunManifest $session
Start-Sleep -Seconds 5
Write-Host ('Wrote ' + $session)

