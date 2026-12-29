@echo off
rem ShieldClean monitor daemon (used by Task Scheduler / manual run)
cd /d "%~dp0"
set PYTHONPATH=%~dp0src
pyw -3 -m wesp_av service run >> "%~dp0data\monitor-console.log" 2>&1
