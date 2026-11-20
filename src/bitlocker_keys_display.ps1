# Authorized forensic use only.
# Show BitLocker status and protectors in this window for photographic documentation.
# No file writes and no mass storage. The window stays open for five minutes.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
try { $Host.UI.RawUI.WindowTitle = 'BITLOCKER KEYS - PHOTO THIS WINDOW' } catch {}
try { [Console]::Title = 'BITLOCKER KEYS - PHOTO THIS WINDOW' } catch {}
try {
  $raw = $Host.UI.RawUI
  $raw.BufferSize = New-Object System.Management.Automation.Host.Size([Math]::Max($raw.BufferSize.Width, 120), 5000)
} catch {}
Clear-Host
Write-Host ''
Write-Host '================================================================'
Write-Host '  BITLOCKER KEYS - PHOTO THIS WINDOW'
Write-Host '  Authorized forensic use only. Nothing is written to disk.'
Write-Host ('  Host: ' + $env:COMPUTERNAME + '  User: ' + $env:USERNAME)
Write-Host ('  Collected: ' + (Get-Date))
Write-Host '  Window stays open 5 minutes after this output.'
Write-Host '================================================================'
Write-Host ''
Write-Host '======== manage-bde -status ========'
Write-Host (((manage-bde -status 2>&1) | Out-String))
$letters = @()
try { $letters = @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name + ':' }) } catch {}
if (-not $letters) { try { $letters = @(Get-CimInstance Win32_LogicalDisk | ForEach-Object { $_.DeviceID }) } catch {} }
foreach ($L in $letters) {
  Write-Host ''
  Write-Host '================================================================'
  Write-Host ('  manage-bde -protectors -get ' + $L)
  Write-Host '================================================================'
  Write-Host (((manage-bde -protectors -get $L 2>&1) | Out-String))
}
Write-Host ''
Write-Host '================================================================'
Write-Host '  END OF OUTPUT - PHOTO THIS WINDOW'
Write-Host '  This window will remain open for 5 minutes.'
Write-Host '================================================================'
Start-Sleep -Seconds 300
