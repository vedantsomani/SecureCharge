@echo off
rem SecureCharge showcase: red-team console for the attacker laptop. Lab use against our own equipment only.
rem Usage: START-ATTACKER.bat            (finds the operator laptop as vedant-book6.local)
rem        START-ATTACKER.bat --legacy ws://10.213.57.69:9100 --secure wss://10.213.57.69:9000
cd /d "%~dp0"
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY (
  echo Python 3.11 or newer is required: https://www.python.org/downloads/
  pause
  exit /b 1
)
%PY% -c "import sys; sys.exit(sys.version_info < (3, 11))" || (echo Python 3.11 or newer is required. & pause & exit /b 1)
if not exist .venv\Scripts\python.exe %PY% -m venv .venv
echo Installing requirements (first run only takes a minute)...
.venv\Scripts\python.exe -m pip install --quiet --disable-pip-version-check -r requirements.txt || (echo Could not install the requirements. & pause & exit /b 1)
echo If Windows asks, allow Python on this network: the relay listens on port 9200.
start "" cmd /c "timeout /t 4 >nul & start http://127.0.0.1:8666"
.venv\Scripts\python.exe -m showcase.attacker_console %*
pause
