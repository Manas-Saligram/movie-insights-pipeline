@echo off
echo Installing Flask...
pip install flask
echo.
echo Starting Movie Insights Agent UI...
echo Open your browser at: http://localhost:5000
echo Press Ctrl+C to stop
echo.
python app.py
pause
