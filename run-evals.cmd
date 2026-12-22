@echo off
title Agent Eval Lab
cd /d "%~dp0"
python run.py --runs 3
echo.
for /f "delims=" %%f in ('dir /b /o-d results\report-*.html') do (start "" "results\%%f" & goto done)
:done
pause
