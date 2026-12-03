@echo off
chcp 65001 >nul
title AGY-HEX // Go Native Binary Workstation
cd /d "%~dp0"
if exist "%~dp0HeX_Editor_agy.exe" (
    start "" "%~dp0HeX_Editor_agy.exe" %*
) else (
    echo [AGY-HEX] Compiling Go native workstation binary...
    go build -ldflags="-s -w -H=windowsgui" -o "%~dp0HeX_Editor_agy.exe" ./cmd/hex-editor-agy
    start "" "%~dp0HeX_Editor_agy.exe" %*
)
