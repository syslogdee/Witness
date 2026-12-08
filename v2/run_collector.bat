@echo off
rem Runs the syslog collector in this window. Ctrl+C stops it cleanly.
cd /d "%~dp0"
py -3.11 -m syslog_core.collector --config "%~dp0collector.toml"
