@echo off
cd /d "%~dp0"
if exist "%~dp0target\release\aegisdl.exe" (
    start "" "%~dp0target\release\aegisdl.exe"
) else (
    echo AegisDL release binary not found. Building now...
    cargo build --release
    start "" "%~dp0target\release\aegisdl.exe"
)
