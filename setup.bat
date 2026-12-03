@echo off
setlocal EnableExtensions
chcp 65001 >nul
title AGY-HEX Setup // HeX_Editor_agy

set "ROOT_DIR=%~dp0"
set "ROOT_DIR_TRIM=%ROOT_DIR%"
if "%ROOT_DIR_TRIM:~-1%"=="\" set "ROOT_DIR_TRIM=%ROOT_DIR_TRIM:~0,-1%"
cd /d "%ROOT_DIR%"

set "RUN_TEST=0"
set "NO_RUN=0"
set "NO_PAUSE=0"
set "MAKE_SHORTCUT=0"
set "SHOW_HELP=0"
set "TARGET_ARGS="

:parse_args
if "%~1"=="" goto :args_done
if /i "%~1"=="--test" (
    set "RUN_TEST=1"
    shift
    goto :parse_args
)
if /i "%~1"=="--no-run" (
    set "NO_RUN=1"
    shift
    goto :parse_args
)
if /i "%~1"=="--no-pause" (
    set "NO_PAUSE=1"
    shift
    goto :parse_args
)
if /i "%~1"=="--shortcut" (
    set "MAKE_SHORTCUT=1"
    shift
    goto :parse_args
)
if /i "%~1"=="--help" (
    set "SHOW_HELP=1"
    shift
    goto :parse_args
)
if /i "%~1"=="-h" (
    set "SHOW_HELP=1"
    shift
    goto :parse_args
)
if "%~1"=="/?" (
    set "SHOW_HELP=1"
    shift
    goto :parse_args
)
set "TARGET_ARGS=%TARGET_ARGS% "%~1""
shift
goto :parse_args

:args_done
if "%SHOW_HELP%"=="1" (
    echo.
    echo 사용법: setup.bat [옵션] [열 파일 경로...]
    echo.
    echo 옵션:
    echo   --test       빌드 전 Go 단위 테스트^(./internal/... ./pkg/...^)를 함께 실행합니다.
    echo   --shortcut   바탕화면에 HeX_Editor_agy 바로가기를 생성합니다.
    echo   --no-run     환경 설정 및 빌드만 수행하고 GUI를 실행하지 않습니다.
    echo   --no-pause   오류 발생 시 키 입력 대기 없이 즉시 종료합니다.
    echo   --help, -h   이 도움말을 표시합니다.
    echo.
    exit /b 0
)

echo ============================================================
echo   AGY-HEX ^(HeX_Editor_agy^) 초기 설정 및 실행 스크립트
echo ============================================================
echo.

REM [1/4] 프로젝트 구조 확인
echo [1/4] 프로젝트 파일 확인 중...
if not exist "%ROOT_DIR%go.mod" (
    echo [오류] go.mod 파일을 찾을 수 없습니다.
    echo        저장소 루트 폴더에서 setup.bat을 실행해 주세요.
    goto :fail
)
if not exist "%ROOT_DIR%cmd\hex-editor-agy\main.go" (
    echo [오류] cmd\hex-editor-agy\main.go 파일을 찾을 수 없습니다.
    echo        저장소가 정상적으로 클론되었는지 확인해 주세요.
    goto :fail
)
if not exist "%ROOT_DIR%configs" (
    mkdir "%ROOT_DIR%configs" >nul 2>&1
    if errorlevel 1 (
        echo [오류] configs 폴더를 생성하지 못했습니다.
        goto :fail
    )
)
echo       확인 완료: %ROOT_DIR_TRIM%
echo.

REM [2/4] Go 개발 환경 확인 및 필요 시 자동 설치
echo [2/4] Go 개발 환경 확인 중...
call :find_go
if errorlevel 1 (
    echo       Go가 설치되어 있지 않습니다.
    where winget >nul 2>&1
    if errorlevel 1 (
        echo [오류] Go와 winget을 모두 찾을 수 없습니다.
        echo        https://go.dev/dl/ 에서 Go 1.24 이상을 설치한 뒤 setup.bat을 다시 실행해 주세요.
        goto :fail
    )
    echo       winget으로 Go 최신 버전을 설치합니다...
    winget install --id GoLang.Go -e --source winget --accept-package-agreements --accept-source-agreements
    if errorlevel 1 (
        echo [오류] winget을 통한 Go 자동 설치에 실패했습니다.
        echo        https://go.dev/dl/ 에서 Go 1.24 이상을 직접 설치한 뒤 다시 실행해 주세요.
        goto :fail
    )
    call :find_go
    if errorlevel 1 (
        echo [오류] Go 설치는 완료되었으나 현재 창에서 go.exe를 찾지 못했습니다.
        echo        터미널을 새로 열거나 setup.bat을 다시 실행해 주세요.
        goto :fail
    )
)

call :check_go_version
if errorlevel 1 goto :fail
echo.

REM [3/4] 단위 테스트(선택) 및 네이티브 GUI 실행 파일 빌드 (필요 모듈 자동 다운로드, go.sum 미수정)
set "CGO_ENABLED=0"
set "GOTOOLCHAIN=auto"

if "%RUN_TEST%"=="1" (
    echo [3/4] Go 단위 테스트 실행 중...
    go test -count=1 ./internal/... ./pkg/...
    if errorlevel 1 (
        echo [오류] 단위 테스트가 실패하여 빌드를 중단합니다.
        goto :fail
    )
    echo       단위 테스트 모두 통과!
    echo.
)

echo [3/4] 의존성 확인 및 HeX_Editor_agy.exe 빌드 중 ^(No-CGO^)...
set "OUT_BIN=%ROOT_DIR%HeX_Editor_agy.exe"
set "TMP_BIN=%ROOT_DIR%HeX_Editor_agy.exe.tmp"
if exist "%TMP_BIN%" del /f /q "%TMP_BIN%" >nul 2>&1

go build -ldflags="-s -w -H=windowsgui" -o "%TMP_BIN%" ./cmd/hex-editor-agy
if errorlevel 1 (
    if exist "%TMP_BIN%" del /f /q "%TMP_BIN%" >nul 2>&1
    echo [오류] HeX_Editor_agy.exe 빌드에 실패했습니다.
    echo        인터넷 연결 또는 방화벽/프록시 설정을 확인해 주세요.
    goto :fail
)

move /y "%TMP_BIN%" "%OUT_BIN%" >nul 2>&1
if errorlevel 1 (
    if exist "%TMP_BIN%" del /f /q "%TMP_BIN%" >nul 2>&1
    echo [오류] 기존 HeX_Editor_agy.exe를 교체할 수 없습니다.
    echo        실행 중인 HeX_Editor_agy.exe를 종료한 뒤 다시 실행해 주세요.
    goto :fail
)
echo       빌드 완료: %OUT_BIN%
echo.

REM [4/4] 바로가기 생성(선택) 및 프로그램 실행
if "%MAKE_SHORTCUT%"=="1" (
    echo [4/4] 바탕화면 바로가기 생성 중...
    call :create_shortcut
)

echo ============================================================
echo   설정 및 빌드가 완료되었습니다!
echo   - 실행 파일: HeX_Editor_agy.exe
echo   - 이후 재실행: HeX_Editor_agy.exe 또는 run_hex_editor.bat
echo   - CLI 모드 예: HeX_Editor_agy.exe --cli --format json sample.bin
echo ============================================================

if "%NO_RUN%"=="1" (
    echo [--no-run] 옵션으로 인해 GUI 자동 실행을 건너뜁니다.
    exit /b 0
)

echo.
echo [4/4] HeX_Editor_agy.exe를 실행합니다...
start "" "%OUT_BIN%"%TARGET_ARGS%
exit /b 0

REM ------------------------------------------------------------
REM 서브루틴: Go 실행 파일 탐색 및 PATH 보정
REM ------------------------------------------------------------
:find_go
where go >nul 2>&1
if not errorlevel 1 exit /b 0

if exist "%ProgramFiles%\Go\bin\go.exe" (
    set "PATH=%ProgramFiles%\Go\bin;%PATH%"
    exit /b 0
)
if exist "%ProgramFiles(x86)%\Go\bin\go.exe" (
    set "PATH=%ProgramFiles(x86)%\Go\bin;%PATH%"
    exit /b 0
)
if exist "%LOCALAPPDATA%\Programs\Go\bin\go.exe" (
    set "PATH=%LOCALAPPDATA%\Programs\Go\bin;%PATH%"
    exit /b 0
)
if exist "C:\Go\bin\go.exe" (
    set "PATH=C:\Go\bin;%PATH%"
    exit /b 0
)
exit /b 1

REM ------------------------------------------------------------
REM 서브루틴: Go 버전 확인 (go.mod 최소 요구: 1.24.0)
REM ------------------------------------------------------------
:check_go_version
set "GO_VER_LINE="
set "GO_VER_TOKEN="
for /f "delims=" %%L in ('go version 2^>nul') do set "GO_VER_LINE=%%L"
for /f "tokens=3" %%V in ("%GO_VER_LINE%") do set "GO_VER_TOKEN=%%V"

if "%GO_VER_TOKEN%"=="" (
    echo [오류] go version 확인에 실패했습니다.
    exit /b 1
)
echo       감지된 Go: %GO_VER_LINE%

if /i not "%GO_VER_TOKEN:~0,2%"=="go" (
    echo       [안내] 개발 버전 Go가 감지되었습니다. GOTOOLCHAIN=auto로 진행합니다.
    exit /b 0
)

set "GO_VER_NUM=%GO_VER_TOKEN:~2%"
set "GO_MAJOR="
set "GO_MINOR_RAW="
set "GO_MINOR="
for /f "tokens=1,2 delims=." %%A in ("%GO_VER_NUM%") do (
    set "GO_MAJOR=%%A"
    set "GO_MINOR_RAW=%%B"
)
for /f "tokens=1 delims=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-+" %%M in ("%GO_MINOR_RAW%") do set "GO_MINOR=%%M"

if "%GO_MAJOR%"=="" exit /b 0
if "%GO_MINOR%"=="" exit /b 0
echo %GO_MAJOR%| findstr /r "^[0-9][0-9]*$" >nul || exit /b 0
echo %GO_MINOR%| findstr /r "^[0-9][0-9]*$" >nul || exit /b 0

if %GO_MAJOR% LSS 1 (
    echo [오류] Go 1.24 이상이 필요합니다. 현재 버전: %GO_VER_TOKEN%
    echo        https://go.dev/dl/ 에서 최신 Go를 설치해 주세요.
    exit /b 1
)
if %GO_MAJOR% EQU 1 (
    if %GO_MINOR% LSS 21 (
        echo [오류] Go 버전이 너무 낮습니다 ^(%GO_VER_TOKEN%^). 최소 Go 1.24 이상이 필요합니다.
        echo        https://go.dev/dl/ 에서 최신 Go를 설치하거나 winget upgrade GoLang.Go를 실행해 주세요.
        exit /b 1
    )
    if %GO_MINOR% LSS 24 (
        echo       [안내] 현재 버전^(%GO_VER_TOKEN%^)은 go.mod^(1.24.0^)보다 낮아 Go 툴체인을 자동 다운로드합니다.
    )
)
exit /b 0

REM ------------------------------------------------------------
REM 서브루틴: 바탕화면 바로가기 생성
REM ------------------------------------------------------------
:create_shortcut
set "AGY_EXE=%OUT_BIN%"
set "AGY_DIR=%ROOT_DIR_TRIM%"
set "AGY_ICO=%ROOT_DIR%assets\icons\app_icon.ico"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ws = New-Object -ComObject WScript.Shell; $lnkPath = Join-Path ([Environment]::GetFolderPath('Desktop')) 'HeX_Editor_agy.lnk'; $lnk = $ws.CreateShortcut($lnkPath); $lnk.TargetPath = $env:AGY_EXE; $lnk.WorkingDirectory = $env:AGY_DIR; if (Test-Path -LiteralPath $env:AGY_ICO) { $lnk.IconLocation = $env:AGY_ICO }; $lnk.Description = 'AGY-HEX Go Native Forensics and Binary Inspection Workstation'; $lnk.Save(); Write-Output $lnkPath"
if errorlevel 1 (
    echo       [경고] 바탕화면 바로가기 생성에 실패했습니다. 실행 파일 자체는 정상 빌드되었습니다.
) else (
    echo       바탕화면 바로가기 생성 완료.
)
echo.
exit /b 0

REM ------------------------------------------------------------
REM 실패 처리
REM ------------------------------------------------------------
:fail
echo.
echo [실패] AGY-HEX 설정 중 오류가 발생했습니다.
if "%NO_PAUSE%"=="0" (
    set "SAFE_CMD=%CMDCMDLINE:"=%"
    echo "%SAFE_CMD%" | find /i "/c" >nul 2>&1
    if not errorlevel 1 pause
)
exit /b 1
