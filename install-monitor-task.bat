@echo off
rem Create ShieldClean Monitor logon task (no admin needed)
cd /d "%~dp0"
set PYTHONPATH=%~dp0src
py -3 -m wesp_av service install-task --execute
pause
