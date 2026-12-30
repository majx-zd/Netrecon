@echo off
REM Build netrecon.exe with Visual Studio 2019/2022 (run from "x64 Native Tools Command Prompt")
cmake -S . -B build -A x64 || exit /b 1
cmake --build build --config Release || exit /b 1
echo.
echo Built: build\Release\netrecon.exe
