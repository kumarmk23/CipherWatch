@echo off
echo Starting CipherWatch Backend API...

:: Check if virtual environment exists
if not exist "venv\Scripts\activate.bat" (
    echo ERROR: Virtual environment not found at .\venv.
    echo Please make sure you have created it and installed dependencies.
    pause
    exit /b 1
)

:: Activate the virtual environment
call venv\Scripts\activate.bat

:: Run the Flask server
python run.py

pause
