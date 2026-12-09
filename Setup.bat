@echo off
echo Checking and installing Visual C++ Redistributable...
start /wait "" "%~dp0vc_redist.x64.exe" /install /quiet /norestart

echo Copying WinMedic to Program Files...
mkdir "C:\Program Files\WinMedic" 2>nul
xcopy "%~dp0*.*" "C:\Program Files\WinMedic\" /E /Y /EXCLUDE:exclude.txt

echo Launching WinMedic...
start "" "C:\Program Files\WinMedic\winmedic.exe"
