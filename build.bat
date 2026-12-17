@echo off
rem Builds DiscordFixer.exe with the compiler that is already part of Windows. Add "test" to also run the tests.
setlocal
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
set REFS=/r:System.Management.dll /r:System.ServiceProcess.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.IO.Compression.dll /r:Microsoft.CSharp.dll
"%CSC%" /nologo /codepage:65001 /optimize /target:winexe /win32manifest:"%~dp0src\app.manifest" /out:"%~dp0DiscordFixer.exe" %REFS% "%~dp0src\*.cs"
if errorlevel 1 exit /b 1
if not "%1"=="test" exit /b 0
"%CSC%" /nologo /codepage:65001 /main:DiscordFixer.Tests /out:"%TEMP%\DiscordFixerTests.exe" %REFS% "%~dp0src\*.cs" "%~dp0tests\*.cs"
if errorlevel 1 exit /b 1
"%TEMP%\DiscordFixerTests.exe"
