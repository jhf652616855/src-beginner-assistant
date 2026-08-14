@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================
echo  Authorized SRC Workflow - Installer
echo ============================================
echo.
where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python not found.
    echo Please install Python 3.8+ from https://www.python.org/downloads/
    echo and check "Add python.exe to PATH" during installation.
    pause
    exit /b 1
)
echo Python found:
python --version
echo.
if not exist config.json (
    copy config.example.json config.json >nul
    echo [OK] config.json created.
)
echo [OK] Creating desktop shortcut Start-Monitor...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ws=New-Object -ComObject WScript.Shell; $d=[Environment]::GetFolderPath('Desktop'); $s=$ws.CreateShortcut($d+'\Start-Monitor.lnk'); $s.TargetPath='C:\Windows\System32\cmd.exe'; $s.Arguments='/c \"\"%~dp0start.bat\"\"'; $s.WorkingDirectory='%~dp0'; $s.Save()"
echo [OK] Installation finished.
echo.
echo Next steps:
echo   1. Double-click Start-Monitor on your desktop.
echo   2. Answer the questions and confirm authorization.
echo   3. Read docs/ (compliance checklist and tutorial).
pause
