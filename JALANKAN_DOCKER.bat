@echo off
title Secure Parking Calculator - CMD to Docker to Web
cd /d "%~dp0"

if exist "%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin\docker.exe" (
    set "PATH=%PATH%;%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin"
)

where docker >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Docker belum terpasang atau belum ada di PATH.
    pause
    exit /b 1
)

if not exist ".env" (
    if exist ".env.example" copy ".env.example" ".env" >nul
)

echo ============================================================
echo   ALUR OTOMATIS: CMD -^> DOCKER -^> WEB APPLICATION
echo ============================================================
echo.

echo [1/5] Memeriksa dan menyalakan Docker Desktop...
docker info >nul 2>&1
if errorlevel 1 (
    if exist "%LOCALAPPDATA%\Programs\DockerDesktop\Docker Desktop.exe" (
        start "" "%LOCALAPPDATA%\Programs\DockerDesktop\Docker Desktop.exe"
    )
    docker desktop start >nul 2>&1
    for /l %%w in (1,1,30) do (
        docker info >nul 2>&1 && goto :docker_ready
        echo       Menunggu Docker Engine menyala... (%%w/30)
        timeout /t 2 /nobreak >nul
    )
    echo [ERROR] Docker Desktop tidak merespons. Pastikan WSL 2 aktif.
    pause
    exit /b 1
)
:docker_ready
echo       [OK] Docker Engine aktif dan tersambung.
if exist "%LOCALAPPDATA%\Programs\DockerDesktop\Docker Desktop.exe" (
    start "" "%LOCALAPPDATA%\Programs\DockerDesktop\Docker Desktop.exe"
)

echo.
echo [2/5] Menjalankan uji keamanan otomatis (5 tests)...
python -B test_security.py
if errorlevel 1 (
    echo [ERROR] Pengujian keamanan gagal!
    pause
    exit /b 1
)

echo.
echo [3/5] Build image & jalankan container Docker (sinkron volume ./data)...
docker rm -f secure-calc-app >nul 2>&1
docker compose up -d --build
if errorlevel 1 (
    echo [ERROR] Gagal menjalankan Docker Compose.
    pause
    exit /b 1
)

echo.
echo [4/5] Menunggu aplikasi di dalam Docker siap...
for /l %%i in (1,1,20) do (
    python -c "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5002/health', timeout=2).status==200 else 1)" >nul 2>&1 && goto :app_ready
    timeout /t 1 /nobreak >nul
)
echo [ERROR] Container berjalan tetapi aplikasi belum merespons di port 5002.
docker logs secure-calc-app --tail 20
pause
exit /b 1

:app_ready
echo       [OK] Aplikasi di dalam Docker Container siap!
echo.
echo [5/5] Status Docker Image, Container, dan Non-Root User:
docker images secure-calculator
echo.
docker ps --filter "name=secure-calc-app"
echo.
docker exec secure-calc-app id
echo.
echo ============================================================
echo   BERHASIL! Membuka Web di http://127.0.0.1:5002
echo   Login Admin : admin / CalcAdmin!2026
echo   Login User  : user  / CalcUser!2026
echo ============================================================
start "" http://127.0.0.1:5002
pause
