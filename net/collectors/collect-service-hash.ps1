# collect-service-hash.ps1 — EventID 4697/7045 (new service installed).
# READ-ONLY: resolves the service's image path and hashes the binary. Changes nothing.
# Args templated by the router: {eventid} {hostname} {message}
param(
  [string] $EventId = "",
  [string] $Hostname = "",
  [string] $Message = ""
)
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "_common.ps1")

# Pull the service image path out of the event text if present, else scan recently installed services.
$imagePath = $null
if ($Message -match '(?im)(imagePath|image path|%SystemRoot%[^\s"'']+\.exe|[A-Z]:\\[^\s"'']+\.exe)') {
  $imagePath = ($Matches[0] -replace '^(?i)imagePath\s*[:=]\s*','').Trim('"')
}

$services = @()
try {
  foreach ($svc in (Get-CimInstance Win32_Service | Where-Object { $_.PathName })) {
    $path = $svc.PathName.Trim('"')
    if ($imagePath -and ($path -notlike "*$([IO.Path]::GetFileName($imagePath))*")) { continue }
    $hash = $null; $exists = $false
    $exe = ($path -split '"')[1]; if (-not $exe) { $exe = ($path -split ' ')[0] }
    if ($exe -and (Test-Path $exe)) {
      $exists = $true
      $hash = (Get-FileHash -Algorithm SHA256 -Path $exe).Hash
    }
    $services += [ordered]@{
      name = $svc.Name; display = $svc.DisplayName; state = $svc.State
      start_mode = $svc.StartMode; account = $svc.StartName
      image_path = $path; binary_exists = $exists; sha256 = $hash
    }
    if ($imagePath) { break }
  }
} catch {
  Write-Evidence -Collector "service-hash" -Data @{ error = $_.Exception.Message }
  exit
}

Write-Evidence -Collector "service-hash" -Data @{
  event_id = $EventId; triggered_from = $Hostname
  image_path_from_event = $imagePath
  services = $services
}
