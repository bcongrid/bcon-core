@echo off
rem Nativer Kern-Test unter Windows ohne gcc/WSL: MSVC mit AddressSanitizer und Unity.
rem Aufruf:  tools\msvc_test.bat test_improv bcon\improv.cpp [weitere Quellen relativ zu src\ ...]
rem Voraussetzung: VS Build Tools (vcvars64.bat) und Unity unter .pio\libdeps\native\Unity (einmal per
rem "pio pkg install -e native" bzw. aus einem frueheren Lauf). Ausgabe und Zwischendateien in .pio\msvc\<test>.
setlocal
set ROOT=%~dp0..
set VSW=C:\Program Files (x86)\Microsoft Visual Studio
set PATH=%VSW%\Installer;%PATH%
set VCV=
for %%v in (18 2022 2019) do if exist "%VSW%\%%v\BuildTools\VC\Auxiliary\Build\vcvars64.bat" set VCV=%VSW%\%%v\BuildTools\VC\Auxiliary\Build\vcvars64.bat
if not defined VCV (echo vcvars64.bat nicht gefunden & exit /b 2)
call "%VCV%" >nul
set T=%1
shift
set SRC=
:args
if "%~1"=="" goto bauen
set SRC=%SRC% "%ROOT%\src\%~1"
shift
goto args
:bauen
set OUT=%ROOT%\.pio\msvc\%T%
if not exist "%OUT%" mkdir "%OUT%"
set U=%ROOT%\.pio\libdeps\native\Unity\src
cl /nologo /O1 /EHsc /std:c++17 /fsanitize=address /Zi /W3 /DUNITY_INCLUDE_DOUBLE /DENABLE_MODULE_SCHNORRSIG=1 /DENABLE_MODULE_EXTRAKEYS=1 /DENABLE_MODULE_ECDH=1 /DECMULT_WINDOW_SIZE=8 /DECMULT_GEN_KB=22 /I"%ROOT%\src" /I"%ROOT%\src\flashdb" /I"%U%" /Fo"%OUT%\\" /Fd"%OUT%\\" "%ROOT%\test\%T%\test_main.cpp" "%U%\unity.c" %SRC% /Fe:"%OUT%\%T%.exe" > "%OUT%\bau.log" 2>&1
if errorlevel 1 (type "%OUT%\bau.log" | findstr /i "error warning" & exit /b 1)
"%OUT%\%T%.exe"
