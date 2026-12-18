@echo off
setlocal

REM SpySpotter Desktop — Windows PyInstaller Builder
REM Optional: place adb.exe, AdbWinApi.dll, and AdbWinUsbApi.dll into vendor\platform-tools\ before running.

cd /d "%~dp0"

if not exist ".venv" (
    echo [*] Creating build virtual environment...
    python -m venv .venv
)

call .venv\Scripts\activate.bat
python -m pip install --upgrade pip pyinstaller

echo [*] Building SpySpotterDesktop.exe...
pyinstaller --clean --noconfirm spyspotter_desktop.spec

echo.
echo [+] Build complete!
echo     Output folder: %cd%\dist\SpySpotterDesktop\
echo     Run:           %cd%\dist\SpySpotterDesktop\SpySpotterDesktop.exe
pause
