@echo off
echo Starting CipherWatch Frontend UI...
echo The UI will be available at http://localhost:3000

:: Run the simple Python HTTP server to serve the frontend directory
python serve_frontend.py

pause
