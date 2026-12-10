@echo off
chcp 65001 >nul
cd /d "%~dp0"
set CGO_ENABLED=0
echo [AGY-HEX] Running Go unit test suite...
go test -count=1 ./internal/... ./pkg/...
if errorlevel 1 exit /b 1
echo [AGY-HEX] Building standalone Windows GUI executable (HeX_Editor_agy.exe)...
go build -ldflags="-s -w -H=windowsgui" -o "%~dp0HeX_Editor_agy.exe.tmp" ./cmd/hex-editor-agy
if errorlevel 1 (
    del /Q "%~dp0HeX_Editor_agy.exe.tmp" 2>nul
    exit /b 1
)
move /Y "%~dp0HeX_Editor_agy.exe.tmp" "%~dp0HeX_Editor_agy.exe" >nul
if errorlevel 1 (
    del /Q "%~dp0HeX_Editor_agy.exe.tmp" 2>nul
    exit /b 1
)
echo [AGY-HEX] Build complete: %~dp0HeX_Editor_agy.exe
