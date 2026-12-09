# collect-privilege-change.ps1 — used for account/group/user-right/ACL changes
# (4720,4726,4728,4732,4756,4704,4705,4717,4718,4780,...).
# READ-ONLY: snapshots the local administrators group, enabled local users, and assigned rights,
# so a change can be diffed against the previous snapshot. Changes nothing.
param([string] $EventId = "", [string] $Hostname = "", [string] $Message = "")
$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "_common.ps1")

$admins = @()
try { $admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop | Select-Object Name,ObjectClass,PrincipalSource } catch { }

$users = @()
try {
  $users = Get-LocalUser | Where-Object { $_.Enabled } | Select-Object Name,Enabled,LastLogon
} catch { }

$rights = @()
try {
  # secedit export of the local security policy (who has which user right)
  $sec = Join-Path $env:TEMP ("secpol-" + [guid]::NewGuid().ToString("N") + ".inf")
  secedit /export /cfg $sec /quiet 2>$null | Out-Null
  if (Test-Path $sec) {
    $rights = Get-Content $sec | Where-Object { $_ -match "^Se.*Assignments" }
    Remove-Item $sec -Force -ErrorAction SilentlyContinue
  }
} catch { }

Write-Evidence -Collector "privilege-change" -Data @{
  event_id = $EventId; triggered_from = $Hostname
  administrators = $admins; enabled_users = $users; user_rights = $rights
}
