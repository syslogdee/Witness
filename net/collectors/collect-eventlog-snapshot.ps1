# collect-eventlog-snapshot.ps1 — used for audit-log-cleared (1102/104), audit-loss, log cleared.
# READ-ONLY: exports the current Security/System event logs to an evidence folder, and records
# who is currently logged on. Does not clear, modify, or reconfigure anything.
param([string] $EventId = "", [string] $Hostname = "", [string] $Message = "")
$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "_common.ps1")

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$dir = Join-Path $EvidenceDir ("eventlog-" + $stamp)
New-Item -ItemType Directory -Force -Path $dir | Out-Null

$exported = @()
foreach ($log in @("Security","System","Application")) {
  $out = Join-Path $dir ("{0}.evtx" -f $log)
  try {
    wevtutil epl $log $out 2>$null
    if (Test-Path $out) { $exported += [ordered]@{ log = $log; file = $out; bytes = (Get-Item $out).Length } }
  } catch { }
}

$sessions = @()
try { $sessions = (quser 2>$null) -split "`r?`n" | Select-Object -Skip 1 } catch { }

Write-Evidence -Collector "eventlog-snapshot" -Data @{
  event_id = $EventId; triggered_from = $Hostname
  exported_logs = $exported
  logged_on = $sessions
}
