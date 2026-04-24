@echo off
setlocal
for %%I in ("%~dp0.") do set "SCRIPT_DIR=%%~fI"
cd /d "%SCRIPT_DIR%"

set "PYTHON_EXE=C:\Users\JedBu\AppData\Local\Programs\Python\Python313\python.exe"
if defined DAILY_NEWS_PYTHON set "PYTHON_EXE=%DAILY_NEWS_PYTHON%"

"%PYTHON_EXE%" scraper.py --domain cti --ai --email --window-hours 24 --anchor-hour 6 --report-timezone America/New_York --total-limit 20
