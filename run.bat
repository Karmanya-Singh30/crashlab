@echo off
rem Start CrashLab on Windows: API on 8000, UI on 5173. Needs uv and Node 18+ (see README).
cd /d "%~dp0"
where uv >nul 2>nul || (echo uv not found. Install it from https://docs.astral.sh/uv/ & pause & exit /b 1)
where node >nul 2>nul || (echo Node 18+ not found. Install it from https://nodejs.org & pause & exit /b 1)
uv sync || (pause & exit /b 1)
start "CrashLab API" cmd /k uv run --with uvicorn uvicorn crashlab.api.app:app --factory
start "CrashLab UI" cmd /k node web\server.mjs
timeout /t 4 >nul
start "" http://127.0.0.1:5173
