@echo off
rem ShieldClean v0.2 launcher (Python 3.11+; dry-run by default)
setlocal
cd /d "%~dp0"
set PYTHONPATH=%~dp0src
if "%~1"=="" (
  py -3 -m wesp_av doctor
  echo.
  echo Examples:
  echo   run.bat scan "%USERPROFILE%\Downloads"
  echo   run.bat cleanup
  echo   run.bat docker report
  echo   run.bat wsl report
  echo   run.bat registry audit
  echo   run.bat firewall status
  echo   run.bat monitor
  echo   run.bat feeds stats
  echo   run-gui.bat
) else (
  py -3 -m wesp_av %*
)
endlocal
