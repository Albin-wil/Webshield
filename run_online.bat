@echo off
title WebShield AI - Starting Online Tunnel
echo ========================================================
echo  WebShield AI - Public Cloudflare Tunnel Launcher
echo ========================================================
echo.
echo Starting WebShield AI Scanner on port 5000...
start "WebShield AI Platform (Port 5000)" cmd /k "python app.py"

timeout /t 2 /nobreak >nul
echo Launching Cloudflare Public Tunnel...
echo Look for the 'https://...trycloudflare.com' link below:
echo.
.\cloudflared.exe tunnel --protocol http2 --url http://127.0.0.1:5000
pause
