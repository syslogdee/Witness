@echo off
rem Asks the running collector to stop cleanly (writes everything queued first).
cd /d "%~dp0"
py -3.11 -m syslog_core.collector --config "%~dp0collector.toml" --stop
