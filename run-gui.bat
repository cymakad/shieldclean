@echo off
rem ShieldClean GUI
cd /d "%~dp0"
set PYTHONPATH=%~dp0src
pyw -3 -m wesp_av gui
