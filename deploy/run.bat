@echo off
rem Start on Windows. Usage: run.bat [port] [address]
rem   run.bat              -> http://127.0.0.1:8000 (this computer only)
rem   run.bat 8080 0.0.0.0 -> reachable from the local network on port 8080
chcp 65001 >nul
cd /d "%~dp0"
set "PORT=%~1"
if "%PORT%"=="" set "PORT=8000"
set "HOST=%~2"
if "%HOST%"=="" set "HOST=127.0.0.1"
set "PY=python"
where py >nul 2>nul && set "PY=py -3"
%PY% server.py --host %HOST% --port %PORT%

pause
