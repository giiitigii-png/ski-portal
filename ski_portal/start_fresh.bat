@echo off
cd /d "%~dp0"
echo This moves the current database aside (kept as a backup) and starts completely blank.
pause
if not exist .venv\Scripts\python.exe (python -m venv .venv)
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py --fresh
pause
