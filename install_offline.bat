@echo off
rem PacketIQ offline installer launcher for Windows.
rem Double-click, or run from cmd:  install_offline.bat [setup|analyze|webapp]
rem Forwards all arguments to install_offline.ps1 and bypasses the PowerShell
rem execution policy for this one run only (nothing is changed system-wide).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_offline.ps1" %*
