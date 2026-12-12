@echo off
cd /d "%~dp0.."
py -3 -m venv .venv || exit /b 1
.venv\Scripts\python.exe -m pip install -r requirements.lock.txt || exit /b 1
echo Setup complete. Run scripts\start.bat.
