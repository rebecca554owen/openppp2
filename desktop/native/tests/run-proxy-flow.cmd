@echo off
setlocal
rem Run in an x64 Visual Studio Developer Command Prompt.
pushd "%~dp0..\..\.." || exit /b 1
set "ROOT=%CD%"
if not defined VCPKG_ROOT set "VCPKG_ROOT=C:\vcpkg"
set "DEPS=%VCPKG_ROOT%\installed\x64-windows-static"
if not exist "%DEPS%\include\boost\version.hpp" set "DEPS=C:\vcpkg\installed\x64-windows-static"
set "OUT=%TEMP%\openppp2-flow-%RANDOM%-%RANDOM%"
mkdir "%OUT%" || (popd & exit /b 1)
pushd "%OUT%" || (popd & exit /b 1)
cl /nologo /EHsc /std:c++17 /MT /DBOOST_ALL_NO_LIB /DNOMINMAX /D_WIN32_WINNT=0x0601 /D_CRT_SECURE_NO_WARNINGS ^
 /I"%DEPS%\include" /I"%ROOT%" /I"%ROOT%\common" /I"%ROOT%\common\json\include" ^
 "%ROOT%\desktop\native\tests\proxy_flow.cpp" "%ROOT%\common\json\src\json_value.cpp" ^
 "%ROOT%\common\json\src\json_reader.cpp" "%ROOT%\common\json\src\json_writer.cpp" ^
 /Fe:flow-test.exe /link /LIBPATH:"%DEPS%\lib" ws2_32.lib crypt32.lib advapi32.lib user32.lib libcrypto.lib
if not errorlevel 1 flow-test.exe
set "RESULT=%ERRORLEVEL%"
popd
popd
exit /b %RESULT%
