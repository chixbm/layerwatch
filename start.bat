@echo off
rem Double-click to run Layerwatch on this computer. Options: --new-key  --port 8001
setlocal
cd /d "%~dp0"
rem Reinstalls only when the list of dependencies changed. The code itself runs from this folder.
fc /b requirements.lock ".venv\installed.lock" >nul 2>&1 && goto run

set "PY="
for %%V in (3.12 3.13 3.14) do if not defined PY py -%%V -c "import sys" >nul 2>&1 && set "PY=py -%%V"
if not defined PY python -c "import sys; sys.exit(sys.version_info < (3, 12))" >nul 2>&1 && set "PY=python"
if not defined PY (
  echo Python 3.12 or newer is needed. Get it from https://www.python.org/downloads/
  echo Tick "Add python.exe to PATH" while installing, then run this file again.
  pause
  exit /b 1
)
echo Installing. This takes a minute or two and happens only once.
if not exist ".venv\Scripts\python.exe" %PY% -m venv .venv || goto failed
".venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check -c requirements.lock . || goto failed
copy /y requirements.lock ".venv\installed.lock" >nul

:run
set "PYTHONPATH=%~dp0src"
".venv\Scripts\python.exe" -m layerwatch start %*
if errorlevel 1 pause
exit /b

:failed
echo.
echo Installation failed. Check your internet connection and run this file again.
pause
exit /b 1
