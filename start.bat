@echo off
rem Start SafeGate EDU on Windows (double-click, or run "start.bat -Mock" without Ollama).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" %*
