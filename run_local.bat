@echo off
title WebShield AI - Starting Services
echo ========================================================
echo  WebShield AI - Intelligent Web Security Platform
echo  ICCS College of Engineering & Management
echo ========================================================
echo.
echo Starting Local Demo Vulnerable Lab on port 5001...
start "WebShield Demo Lab (Port 5001)" cmd /k "python test_lab.py"

echo Starting WebShield AI Scanner on port 5000...
start "WebShield AI Platform (Port 5000)" cmd /k "python app.py"

timeout /t 3 /nobreak >nul
echo Opening WebShield AI in your browser...
start http://127.0.0.1:5000

echo.
echo Both services are now running!
echo Dashboard: http://127.0.0.1:5000
echo Demo Lab:  http://127.0.0.1:5001
echo.
pause
