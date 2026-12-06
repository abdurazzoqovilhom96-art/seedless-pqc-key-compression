@echo off
rem Campaign E9 launcher (separate console window). Runs only if approval A5 is APPROVED in APPROVAL_RECORD.md (checked by e9_run.py).
title E9 campaign - FrodoKEM seedless compression and constant-time B4
cd /d "%~dp0.."
echo E9 started %date% %time%
".venv\Scripts\python.exe" -I "15_Experiments\e9_run.py" %*
set RC=%errorlevel%
if not "%RC%"=="0" (
  echo.
  echo E9 orchestration stopped with exit code %RC%. See 16_Raw_Results\E9\e9_run.log
) else (
  ".venv\Scripts\python.exe" -I "15_Experiments\e9_analyse.py"
)
rem redirection written first (fix after run 2: "echo 0> file" redirected handle 0 and left the file empty)
if exist "16_Raw_Results\E9" > "16_Raw_Results\E9\run_E9.exitcode" echo %RC%
echo.
echo E9 finished %date% %time%. This window closes automatically in 120 seconds.
timeout /t 120 >nul
