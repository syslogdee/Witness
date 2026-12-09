<#
Adds Witness as a second destination to NXLog on this machine, or takes it out again.

    .\add-witness-to-nxlog.ps1                     on the server Witness runs on
    .\add-witness-to-nxlog.ps1 -Server 10.1.2.3    on every other Windows machine
    .\add-witness-to-nxlog.ps1 -Remove             undo

Run it as administrator, from the folder that also holds nxlog-witness.conf.

What it does:
  1. copies nxlog-witness.conf into NXLog's conf folder, set to send to -Server,
     without the logs this machine does not have;
  2. adds one "include" line to the end of nxlog.conf (the original is kept as
     nxlog.conf.before-witness);
  3. asks NXLog to check the configuration, and puts everything back if it objects;
  4. restarts the NXLog service, and puts everything back if it does not come up.

The existing output to the old syslog server is not touched. Restarting NXLog loses
nothing: it carries on from where it stopped reading.
#>
param(
  [string] $Server = '127.0.0.1',
  [int]    $Port = 5514,
  [string] $NxlogRoot,
  [switch] $Remove
)
$ErrorActionPreference = 'Stop'

function Stop-With([string] $text) { Write-Host "STOPPED: $text" -ForegroundColor Red; exit 1 }

$me = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-With 'run this from PowerShell opened as administrator.' }

if (-not $NxlogRoot) {
  $NxlogRoot = @("$env:ProgramFiles\nxlog", "${env:ProgramFiles(x86)}\nxlog") | Where-Object { $_ -and (Test-Path "$_\conf\nxlog.conf") } | Select-Object -First 1
}
if (-not $NxlogRoot -or -not (Test-Path "$NxlogRoot\conf\nxlog.conf")) { Stop-With 'nxlog.conf was not found. Give the NXLog folder with -NxlogRoot.' }
$conf    = "$NxlogRoot\conf\nxlog.conf"
$mine    = "$NxlogRoot\conf\nxlog-witness.conf"
$backup  = "$conf.before-witness"
$exe     = "$NxlogRoot\nxlog.exe"
$include = "include $mine"
$note    = '# Witness: a second destination, kept in its own file'
$plain   = New-Object System.Text.UTF8Encoding($false)
$service = Get-Service -Name nxlog -ErrorAction SilentlyContinue
if (-not $service) { Stop-With 'there is no service called nxlog on this machine.' }

function Get-ConfText { [System.IO.File]::ReadAllText($conf) }
function Remove-Include {
  $kept = [System.IO.File]::ReadAllLines($conf) | Where-Object { $_.Trim() -ne $include -and $_.Trim() -ne $note }
  [System.IO.File]::WriteAllLines($conf, [string[]] $kept, $plain)
  if (Test-Path $mine) { Remove-Item $mine -Force }
}
# Asks NXLog itself whether the configuration is acceptable. Returns $null when it is, the complaint when not.
function Test-Conf {
  if (-not (Test-Path $exe)) { return $null }
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  $out = (& $exe -v -c $conf 2>&1 | Out-String)
  $code = $LASTEXITCODE
  $ErrorActionPreference = $old
  if ($code -ne 0 -or $out -match '(?m)\bERROR\b') { return $out.Trim() }
  return $null
}
function Restart-Nxlog {
  try { Restart-Service -Name nxlog -Force } catch { Write-Host "    $($_.Exception.Message)" }
  Start-Sleep -Seconds 6
  return ((Get-Service -Name nxlog).Status -eq 'Running')
}

if ($Remove) {
  if ((Get-ConfText) -notmatch [regex]::Escape($include) -and -not (Test-Path $mine)) { Write-Host 'Witness is not in this NXLog configuration. Nothing to do.'; exit 0 }
  Remove-Include
  if (-not (Restart-Nxlog)) { Stop-With 'the include line is gone, but the NXLog service did not start. Look at data\nxlog.log.' }
  Write-Host 'Removed. NXLog is running with its original configuration.' -ForegroundColor Green
  exit 0
}

$template = Join-Path $PSScriptRoot 'nxlog-witness.conf'
if (-not (Test-Path $template)) { Stop-With "nxlog-witness.conf must be in the same folder as this script ($PSScriptRoot)." }
if ($Server -notmatch '^[0-9A-Za-z.:-]+$') { Stop-With "'$Server' does not look like an address or a name." }

# The include file for this machine: its destination, and only the logs that exist here.
$missing = @()
$lines = foreach ($line in [System.IO.File]::ReadAllLines($template)) {
  if ($line -match '^define WITNESS_HOST\s') { "define WITNESS_HOST  $Server"; continue }
  if ($line -match '^define WITNESS_PORT\s') { "define WITNESS_PORT  $Port"; continue }
  if ($line -match '<Select Path="([^"]+)">') {
    $log = $Matches[1]
    if (-not (Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue)) { $missing += $log; continue }
  }
  $line
}

if (-not (Test-Path $backup)) { Copy-Item $conf $backup }
$before = [System.IO.File]::ReadAllBytes($conf)
[System.IO.File]::WriteAllLines($mine, [string[]] $lines, $plain)
if ((Get-ConfText) -notmatch [regex]::Escape($include)) {
  [System.IO.File]::AppendAllText($conf, "`r`n$note`r`n$include`r`n", $plain)
}

$complaint = Test-Conf
if ($complaint) {
  [System.IO.File]::WriteAllBytes($conf, $before)
  Remove-Item $mine -Force
  Write-Host $complaint
  Stop-With 'NXLog did not accept the configuration (its message is above). Everything was put back; the service was not touched.'
}

if (-not (Restart-Nxlog)) {
  [System.IO.File]::WriteAllBytes($conf, $before)
  Remove-Item $mine -Force
  $back = Restart-Nxlog
  Stop-With ("the NXLog service did not start with the new configuration. Everything was put back and the service is " + $(if ($back) { 'running again.' } else { 'STILL NOT RUNNING: start it and look at data\nxlog.log.' }))
}

Write-Host "Done. NXLog on $env:COMPUTERNAME now also sends to ${Server}:$Port (UDP)." -ForegroundColor Green
if ($missing.Count -gt 0) { Write-Host ('Left out, because this machine does not have these logs: ' + ($missing -join '; ')) }
$log = "$NxlogRoot\data\nxlog.log"
if (Test-Path $log) {
  Write-Host "The last lines of $log (look for ERROR or WARNING about witness_eventlog or witness_udp):"
  Get-Content $log -Tail 12 | ForEach-Object { Write-Host "    $_" }
}
Write-Host 'To undo: .\add-witness-to-nxlog.ps1 -Remove'
