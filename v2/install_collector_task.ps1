# Run once, in PowerShell as administrator, from this folder:
#     powershell -ExecutionPolicy Bypass -File .\install_collector_task.ps1
# Registers the collector as a startup task (runs as SYSTEM, restarts on failure)
# and opens the syslog ports in Windows Firewall.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$py = (Get-Command py.exe).Source

$action   = New-ScheduledTaskAction -Execute $py `
              -Argument "-3.11 -m syslog_core.collector --config `"$here\collector.toml`"" `
              -WorkingDirectory $here
$trigger  = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
              -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
              -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest
Register-ScheduledTask -TaskName "Syslog Collector v2" -Action $action -Trigger $trigger `
    -Settings $settings -Principal $principal -Force | Out-Null

foreach ($r in @(@("UDP",514), @("TCP",1468), @("TCP",601), @("TCP",6514))) {
    $name = "Syslog v2 $($r[0]) $($r[1])"
    if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $name -Direction Inbound -Protocol $r[0] `
            -LocalPort $r[1] -Action Allow | Out-Null
    }
}
Start-ScheduledTask -TaskName "Syslog Collector v2"
Write-Host "Installed and started. The status file and log are where [status] and [log] in collector.toml say. Stop cleanly with stop_collector.bat."
