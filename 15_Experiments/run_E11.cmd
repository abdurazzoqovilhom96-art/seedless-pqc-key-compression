@echo off
rem Campaign E11 (approval A10). Runs the orchestrator, then the analysis.
title E11 key-vault benchmark - do not close
cd /d "%~dp0.."
".venv\Scripts\python.exe" -I "15_Experiments\e11_run.py"
if errorlevel 1 (
  echo E11 orchestration stopped with an error. See 16_Raw_Results\E11\e11_run.log
  exit /b 1
)
".venv\Scripts\python.exe" -I "15_Experiments\e11_analyse.py" > "16_Raw_Results\E11\e11_analyse_stdout.txt"
echo E11 finished.
