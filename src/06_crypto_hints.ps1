param($EvidenceRoot, $ScriptPath)
# Authorized forensic use only. Writes ONLY to the BadUSB_MSC volume labeled BADUSBMSC.
# Fail closed: if no BADUSBMSC volume appears, exit 2 without writing to the host disk.

# --- begin common ---
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

# Bump on each tagged release. Recorded in manifest.json with the script's own SHA256.
$SuiteVersion = '0.2.0'
$RunStartUtc = (Get-Date).ToUniversalTime()
$MaxOutputChars = 4000000
$MinFreeSpaceReserveBytes = 262144
$DefaultCommandTimeoutSec = 90

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        if ($null -eq $id) { return $false }
        $principal = New-Object Security.Principal.WindowsPrincipal($id)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Resolve-NativeToolPath {
    param([string]$ToolName)
    if (-not $ToolName) { return $ToolName }
    try {
        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $env:WINDIR) {
            $exe = if ($ToolName -match '\.exe$') { $ToolName } else { $ToolName + '.exe' }
            $sysnative = Join-Path (Join-Path $env:WINDIR 'Sysnative') $exe
            if (Test-Path -LiteralPath $sysnative) { return $sysnative }
        }
    } catch {}
    return $ToolName
}

function Get-UserProfileDirs {
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirs = New-Object 'System.Collections.Generic.List[System.IO.DirectoryInfo]'

    try {
        $regRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        if (Test-Path -LiteralPath $regRoot) {
            foreach ($key in @(Get-ChildItem -LiteralPath $regRoot -ErrorAction SilentlyContinue)) {
                try {
                    $props = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue
                    $p = [string]$props.ProfileImagePath
                    if (-not $p) { continue }
                    if ($p -match '\\(systemprofile|LocalService|NetworkService)$') { continue }
                    if (Test-Path -LiteralPath $p) {
                        $di = New-Object System.IO.DirectoryInfo($p)
                        if ($di.Exists -and -not ($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                            if ($seen.Add($di.FullName.TrimEnd('\', '/'))) {
                                [void]$dirs.Add($di)
                            }
                        }
                    }
                } catch {}
            }
        }
    } catch {}

    $sysDrive = if ($env:SystemDrive) { $env:SystemDrive.TrimEnd('\') } else { 'C:' }
    $usersRoot = $sysDrive + '\Users'
    if (Test-Path -LiteralPath $usersRoot) {
        foreach ($d in @(Get-ChildItem -LiteralPath $usersRoot -Directory -ErrorAction SilentlyContinue)) {
            if ($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
            if ($seen.Add($d.FullName.TrimEnd('\', '/'))) {
                [void]$dirs.Add($d)
            }
        }
    }

    return @($dirs)
}

function Get-ReadyDrives {
    try {
        return @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady })
    } catch {
        return @()
    }
}

function Get-FsLetters {
    $list = @()
    $ready = @(Get-ReadyDrives)
    if ($ready.Count -gt 0) {
        $list = @($ready | ForEach-Object { $_.Name.TrimEnd('\') })
    }
    if (-not $list) {
        try {
            $list = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop | ForEach-Object { $_.DeviceID })
        } catch {
            $list = @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Name -match '^[A-Za-z]$' } | ForEach-Object { $_.Name + ':' })
        }
    }
    return @($list | Where-Object { $_ })
}

function Get-BadusbMscLetter {
    $sysDrive = if ($env:SystemDrive) { $env:SystemDrive.TrimEnd('\') } else { '' }
    try {
        foreach ($drv in @(Get-ReadyDrives)) {
            $lbl = ($drv.VolumeLabel + '').Trim()
            if ($lbl -eq 'BADUSBMSC') {
                $dl = $drv.Name.TrimEnd('\')
                if ($dl -and ($dl -ne $sysDrive)) { return $dl }
            }
        }
    } catch {}
    try {
        $vols = @(Get-Volume -FileSystemLabel 'BADUSBMSC' -ErrorAction SilentlyContinue)
        foreach ($v in $vols) {
            $dl = [string]$v.DriveLetter
            if ($dl) {
                $dl = $dl.Trim().TrimEnd(':')
                if ($dl) {
                    $cand = $dl + ':'
                    if ($cand -ne $sysDrive) { return $cand }
                }
            }
        }
    } catch {}
    $disks = $null
    try { $disks = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop) } catch { $disks = $null }
    if (-not $disks) {
        try { $disks = @(Get-WmiObject Win32_LogicalDisk -ErrorAction Stop) } catch { $disks = $null }
    }
    if ($disks) {
        $hit = $disks | Where-Object {
            $_.DeviceID -and
            (($_.VolumeName + '').Trim() -eq 'BADUSBMSC') -and
            ($_.DeviceID -ne $sysDrive)
        } | Select-Object -First 1
        if ($hit) { return $hit.DeviceID }
    }
    return $null
}

function Get-EvidenceRoot {
    $dest = $null
    Write-Host 'Waiting up to 150 seconds for volume labeled BADUSBMSC...'
    for ($i = 0; $i -lt 150; $i++) {
        $letter = Get-BadusbMscLetter
        if ($letter) {
            $dest = $letter + '\Evidence'
            break
        }
        Start-Sleep -Seconds 1
    }
    return $dest
}

function Resolve-EvidenceRoot {
    if ($EvidenceRoot) { return $EvidenceRoot }
    $found = Get-EvidenceRoot
    if ($found) { return $found }
    # Strictly fail closed: never fall back to $PSScriptRoot or the host disk.
    return $null
}

function Get-DriveFreeBytes {
    param([string]$Path)
    try {
        $root = [System.IO.Path]::GetPathRoot($Path)
        if (-not $root) { return $null }
        $di = New-Object System.IO.DriveInfo($root)
        if ($di.IsReady) { return [int64]$di.AvailableFreeSpace }
    } catch {}
    return $null
}

function Save-Text {
    param(
        [string]$Path,
        [string]$Text,
        [switch]$SkipSpaceGuard
    )
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $content = if ($null -eq $Text) { '' } else { [string]$Text }
    if (-not $SkipSpaceGuard) {
        $free = Get-DriveFreeBytes $Path
        if ($null -ne $free) {
            $budget = $free - $MinFreeSpaceReserveBytes
            if ($budget -le 0) {
                throw (New-Object System.IO.IOException "Insufficient free space on target volume ($free bytes available).")
            }
            $bytes = $utf8.GetBytes($content)
            if ($bytes.Length -gt $budget) {
                $keep = [Math]::Max(0, [int]($budget - 128))
                if ($keep -lt $content.Length) {
                    $content = $content.Substring(0, [Math]::Min($content.Length, $keep))
                }
                $content = $content + "`r`n[truncated: BADUSBMSC volume free-space guard ($free bytes free)]"
            }
        }
    }
    $bytesOut = $utf8.GetBytes($content)
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream(
            $Path,
            [System.IO.FileMode]::Create,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::Read
        )
        $fs.Write($bytesOut, 0, $bytesOut.Length)
        $fs.Flush($true)
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

function Add-LogLine {
    param([string]$Path, [string]$Line)
    try {
        $utf8 = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::AppendAllText($Path, ([string]$Line + "`r`n"), $utf8)
    } catch {}
}

function Invoke-NativeCmd {
    param(
        [string]$FilePath,
        [string]$Arguments = '',
        [int]$TimeoutSec = $DefaultCommandTimeoutSec
    )
    $script:__lastNativeExitCode = $null
    $script:__lastNativeTimedOut = $false
    $resolved = Resolve-NativeToolPath $FilePath

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $resolved
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = $null
    try {
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        $outSb = New-Object System.Text.StringBuilder
        $errSb = New-Object System.Text.StringBuilder

        $null = $proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()

        $exited = $proc.WaitForExit($TimeoutSec * 1000)
        if (-not $exited) {
            $script:__lastNativeTimedOut = $true
            $script:__lastNativeExitCode = -1
            try { $proc.Kill() } catch {}
            try { $null = $proc.WaitForExit(3000) } catch {}
        } else {
            $script:__lastNativeExitCode = $proc.ExitCode
        }

        try {
            if ($outTask.Wait(3000) -and $outTask.Result) {
                [void]$outSb.Append($outTask.Result)
            }
        } catch {}
        try {
            if ($errTask.Wait(3000) -and $errTask.Result) {
                if ($outSb.Length -gt 0) { [void]$outSb.AppendLine('') }
                [void]$errSb.Append($errTask.Result)
            }
        } catch {}

        $combined = $outSb.ToString()
        if ($errSb.Length -gt 0) {
            $combined = $combined + $errSb.ToString()
        }
        if ($script:__lastNativeTimedOut) {
            $combined = $combined + "`r`n[TIMED OUT after ${TimeoutSec}s: $resolved $Arguments]"
        }
        return $combined
    } catch {
        $script:__lastNativeExitCode = -1
        return ("[EXEC ERROR: $resolved $Arguments] " + $_.Exception.Message)
    } finally {
        if ($proc) { $proc.Dispose() }
    }
}

function Save-Cmd {
    param($Dir, $File, $ScriptBlock)
    $cmdText = ($ScriptBlock.ToString().Trim() -replace '\s+', ' ')
    $logPath = Join-Path $Dir 'commands.log'
    $startedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $script:__lastNativeExitCode = $null
    $script:__lastNativeTimedOut = $false
    $global:LASTEXITCODE = 0

    $out = ''
    $status = 'OK'
    try {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $out = & $ScriptBlock 2>&1 | Out-String
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($script:__lastNativeTimedOut) {
            $status = 'TIMEOUT'
        } elseif ($null -ne $script:__lastNativeExitCode -and $script:__lastNativeExitCode -ne 0) {
            $status = 'EXIT=' + $script:__lastNativeExitCode
        } elseif ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
            $status = 'EXIT=' + $LASTEXITCODE
        }
    } catch {
        $status = 'ERROR'
        $out = $_.Exception.ToString()
    }
    $sw.Stop()

    if ($null -eq $out) { $out = '' }
    if ($out.Length -gt $MaxOutputChars) {
        $out = $out.Substring(0, $MaxOutputChars) + "`r`n[truncated at $MaxOutputChars chars for BADUSBMSC volume]"
    }

    $target = Join-Path $Dir $File
    try {
        Save-Text -Path $target -Text $out
    } catch {
        $status = 'WRITE_ERROR:' + $_.Exception.Message
        Write-Host ("WARN: failed writing $File : " + $_.Exception.Message)
    }
    Add-LogLine $logPath ($startedUtc + "`t" + $File + "`t" + $sw.ElapsedMilliseconds + "ms`t" + $status + "`t" + $cmdText)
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
    $hostName = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'UNKNOWN' }
    $sessionBase = Join-Path $root ($hostName + '_' + $stamp)
    $candidate = $sessionBase
    $suffix = 1
    while (Test-Path -LiteralPath $candidate) {
        $candidate = $sessionBase + '_' + $suffix
        $suffix++
    }
    $dir = if ($ModuleName) { Join-Path $candidate $ModuleName } else { $candidate }
    try {
        New-Item -ItemType Directory -Force -Path $dir -ErrorAction Stop | Out-Null
    } catch {
        Write-Host ('FAIL: cannot create evidence directory: ' + $_.Exception.Message)
        Start-Sleep -Seconds 20
        exit 2
    }
    if (-not $global:__transcript) {
        $global:__transcript = Join-Path $dir 'transcript.txt'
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

# Best-effort per-run manifest: host, elevation, UTC start/end, script version + SHA256,
# and the SHA256 of every output file under $Dir. Never throws, so a failure
# here cannot break collection; on error it leaves manifest_error.txt instead.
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
        if (-not $scriptPath -and $ScriptPath) { $scriptPath = $ScriptPath }
        if (-not $scriptPath) { $scriptPath = $MyInvocation.ScriptName }
        $scriptHash = $null
        if ($scriptPath -and (Test-Path -LiteralPath $scriptPath)) {
            try { $scriptHash = Get-Sha256Hex $scriptPath } catch { $scriptHash = $null }
        }
        $scriptName = $null
        if ($scriptPath) { $scriptName = Split-Path -Leaf $scriptPath }
        $started = $RunStartUtc
        if (-not $started) { $started = $finished }
        $manifest = [ordered]@{
            manifest_version   = 2
            suite_version      = $SuiteVersion
            host               = $env:COMPUTERNAME
            user               = $env:USERNAME
            is_admin           = (Test-IsAdmin)
            process_bitness    = $(if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' })
            started_utc        = $started.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            finished_utc       = $finished.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            script             = [ordered]@{ name = $scriptName; sha256 = $scriptHash }
            powershell_version = $PSVersionTable.PSVersion.ToString()
            output_dir         = $base
            files              = $files
        }
        Save-Text -Path (Join-Path $base 'manifest.json') -Text ($manifest | ConvertTo-Json -Depth 5) -SkipSpaceGuard
    } catch {
        try { Save-Text -Path (Join-Path $Dir 'manifest_error.txt') -Text $_.Exception.ToString() -SkipSpaceGuard } catch {}
    }
}

function Write-Done {
    param($Dir, $Extra)
    if ($global:__transcript) {
        Stop-Transcript -ErrorAction SilentlyContinue | Out-Null
        $global:__transcript = $null
    }
    $isAdmin = Test-IsAdmin
    $lines = @(
        'Status: OK'
        'Host: ' + $env:COMPUTERNAME
        'User: ' + $env:USERNAME
        'Admin: ' + $isAdmin
        'FinishedUtc: ' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        'FinishedLocal: ' + (Get-Date).ToString('o')
    )
    if ($Extra) { $lines += $Extra }
    $msg = $lines -join "`r`n"
    try { Save-Text -Path (Join-Path $Dir 'DONE.txt') -Text $msg -SkipSpaceGuard } catch {}
    Write-RunManifest $Dir
    Start-Sleep -Seconds 5
}
# --- end common ---

# --- begin collector: collect_crypto_hints.ps1 ---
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
# --- end collector: collect_crypto_hints.ps1 ---

$dir = New-SessionDir 'Crypto_Hints'
Collect-CryptoHints $dir
Write-Done $dir
