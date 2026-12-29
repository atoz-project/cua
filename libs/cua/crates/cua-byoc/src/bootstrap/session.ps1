# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Cua AI, Inc.

$reuseUser = $null
$wln = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -EA Stop
$dun = $wln.DefaultUserName
$pin = $wln.AutoAdminLogon -eq '1' -and $dun -and $dun -ine 'defaultuser0'
if ($requireSandbox -and (-not $pin -or $dun -ine 'sandbox')) { throw 'invalid prewarmed account' }
$settleMs = 0
$owner = ''
if ($pin) {
  $settleMs = 42000
  $owner = (Get-LocalUser -Name $dun -EA Stop).SID.Value
  if (-not $owner) { throw 'missing local account' }
}
try {
  $t0 = $bw.ElapsedMilliseconds
  Add-Type -Path (Join-Path $sys 'wts.cs') -ErrorAction Stop
  Log "wts compiled elapsed_ms=$($bw.ElapsedMilliseconds-$t0)"
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $tries = 0
  Log "session probe start settle_ms=$settleMs"
  while ($true) {
    $tries++
    try {
      foreach ($s in [CuaWts]::Ids(0)) {
        $un = [CuaWts]::User([int]$s)
        if (-not $un -or $un -ieq 'defaultuser0') { continue }
        if ([CuaWts]::User($s,7) -ine $env:COMPUTERNAME) { continue }
        if ($pin -and ($s -ne [CuaWts]::Console() -or $un -ine $dun)) { continue }
        $ep = ExpPids $s | Select-Object -First 1
        if ($ep -and [CuaWts]::HasGroup($ep,'S-1-5-32-544',$owner)) { $reuseUser = $un; break }
      }
    } catch { Log 'session probe attempt failed' }
    if ($reuseUser -or $settleMs -le 0) { break }
    $rem = $settleMs - $sw.ElapsedMilliseconds
    if ($rem -le 0) { break }
    Start-Sleep -Milliseconds ([Math]::Min(500,[int]$rem))
  }
  Log "session probe done outcome=$(if($reuseUser){'reuse'}elseif($pin){'unavailable'}else{'fallback'}) attempts=$tries elapsed_ms=$($sw.ElapsedMilliseconds)"
} catch { Log 'WTS probe failed' }
if ($pin -and -not $reuseUser) { throw 'prewarmed session unavailable' }
