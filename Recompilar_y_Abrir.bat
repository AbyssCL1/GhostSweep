@echo off
setlocal
title GhostSweep - Compilar y Abrir
cd /d "%~dp0"

REM Corrige comillas sueltas en PATH para que npm y cargo funcionen siempre
set "PATH=%PATH:"=%"

echo ==================================================
echo   Compilando GhostSweep.exe (modo optimizado)...
echo ==================================================
call npx.cmd tauri build --no-bundle
if errorlevel 1 (
    echo.
    echo [ERROR] La compilacion fallo. Revisa los mensajes de arriba.
    pause
    exit /b 1
)

copy /Y "src-tauri\target\release\ghostsweep.exe" "GhostSweep.exe" >nul
if errorlevel 1 (
    echo [AVISO] No se pudo reemplazar GhostSweep.exe (cierra la app si esta abierta).
    pause
    exit /b 1
)

echo.
echo [OK] GhostSweep.exe actualizado correctamente. Abriendo aplicacion...
start "" "%~dp0GhostSweep.exe"
endlocal
