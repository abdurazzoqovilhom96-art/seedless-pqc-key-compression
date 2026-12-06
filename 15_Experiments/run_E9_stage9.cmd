@echo off
rem E9 stage-9 completion launcher (dudect only, separate console window). Runs only if approval A5c is APPROVED
rem in APPROVAL_RECORD.md (checked by e9_run.py). All other E9 raw data of run 2 are left untouched.
title E9 stage 9 - dudect fixed-vs-random (constant-time B4)
cd /d "%~dp0.."
echo E9 stage 9 started %date% %time%
".venv\Scripts\python.exe" -I "15_Experiments\e9_run.py" --only-stage 9
set RC=%errorlevel%
if not "%RC%"=="0" (
  echo.
  echo E9 stage 9 stopped with exit code %RC%. See 16_Raw_Results\E9\e9_run.log
) else (
  ".venv\Scripts\python.exe" -I "15_Experiments\e9_analyse.py"
)
rem redirection written first: "echo 0> file" would redirect handle 0 (this left run_E9.exitcode empty in run 2)
if exist "16_Raw_Results\E9" > "16_Raw_Results\E9\run_E9_stage9.exitcode" echo %RC%
echo.
echo E9 stage 9 finished %date% %time%. This window closes automatically in 120 seconds.
timeout /t 120 >nul
