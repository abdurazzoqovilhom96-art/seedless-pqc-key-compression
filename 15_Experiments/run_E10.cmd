@echo off
rem Campaign E10 launcher (separate console window). Runs only if approval A7 is APPROVED in APPROVAL_RECORD.md (checked by e10_run.py).
title E10 campaign - constant-time B4 on P-core and E-core, gcc -O2/-O3/-Os
cd /d "%~dp0.."
echo E10 started %date% %time%
".venv\Scripts\python.exe" -I "15_Experiments\e10_run.py"
set RC=%errorlevel%
if not "%RC%"=="0" (
  echo.
  echo E10 orchestration stopped with exit code %RC%. See 16_Raw_Results\E10\e10_run.log
) else (
  ".venv\Scripts\python.exe" -I "15_Experiments\e10_analyse.py"
)
if exist "16_Raw_Results\E10" > "16_Raw_Results\E10\run_E10.exitcode" echo %RC%
echo.
echo E10 finished %date% %time%. This window closes automatically in 120 seconds.
timeout /t 120 >nul
