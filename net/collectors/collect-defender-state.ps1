# collect-defender-state.ps1 — used for Defender detections/disabled and firewall changes
# (1006,1116,5001,5010,4946,2004,...). READ-ONLY: records protection status, exclusions,
# and firewall profile/rule state. Changes nothing.
param([string] $EventId = "", [string] $Hostname = "", [string] $Message = "")
$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "_common.ps1")

$defender = @{}
try { $defender = Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated,TamperProtected } catch { }
$exclusions = @{}
try { $exclusions = Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension } catch { }
$firewall = @{}
try { $firewall = Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction } catch { }

Write-Evidence -Collector "defender-state" -Data @{
  event_id = $EventId; triggered_from = $Hostname
  defender = $defender; exclusions = $exclusions; firewall_profiles = $firewall
}
