@echo off
setlocal
for %%I in ("%~dp0.") do set "SCRIPT_DIR=%%~fI"
cd /d "%SCRIPT_DIR%"

set "PYTHON_EXE=C:\Users\JedBu\AppData\Local\Programs\Python\Python313\python.exe"
if defined NEWS_PORTAL_PYTHON set "PYTHON_EXE=%NEWS_PORTAL_PYTHON%"

"%PYTHON_EXE%" -m streamlit run streamlit_app.py
