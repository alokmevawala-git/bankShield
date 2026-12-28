@echo off
rem Double-click to start the demo. What it does: deploy\windows\demo.ps1
title BankShield demo
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0deploy\windows\demo.ps1"
