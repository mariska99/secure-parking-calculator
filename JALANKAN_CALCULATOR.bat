@echo off
cd /d "%~dp0"
if not exist ".env" (
    if exist ".env.example" copy ".env.example" ".env" >nul
)
echo [1/2] Menjalankan pengujian keamanan...
python -B test_security.py
if errorlevel 1 (
    echo Pengujian gagal!
    pause
    exit /b 1
)
echo.
echo [2/2] Menjalankan Secure Calculator di http://127.0.0.1:5001 ...
start "" http://127.0.0.1:5001
python -B app.py
pause
