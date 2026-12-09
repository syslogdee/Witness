# Witness evidence collector — shared helper.
# Sourced by each collect-*.ps1. Read-only: appends a JSON record to the evidence log and
# (optionally) POSTs it to a webhook. Never modifies the system under observation.

param(
  [Parameter(Mandatory=$false)] [string] $EvidenceDir = "D:\SyslogV2\evidence",
  [Parameter(Mandatory=$false)] [string] $WebhookUrl = $env:WITNESS_WEBHOOK
)

function Write-Evidence {
  param(
    [Parameter(Mandatory)] [string] $Collector,
    [Parameter(Mandatory)] [hashtable] $Data
  )
  $record = [ordered]@{
    collected_at = (Get-Date).ToUniversalTime().ToString("o")
    collector    = $Collector
    host         = $env:COMPUTERNAME
    data         = $Data
  }
  $json = $record | ConvertTo-Json -Depth 8 -Compress
  if (-not (Test-Path $EvidenceDir)) { New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null }
  $file = Join-Path $EvidenceDir ("evidence-{0:yyyy-MM-dd}.jsonl" -f (Get-Date))
  Add-Content -Path $file -Value $json -Encoding UTF8
  if ($WebhookUrl) {
    try { Invoke-RestMethod -Method Post -Uri $WebhookUrl -ContentType "application/json" -Body $json -TimeoutSec 10 | Out-Null }
    catch { Write-Warning "webhook post failed: $($_.Exception.Message)" }
  }
  Write-Output $json
}
