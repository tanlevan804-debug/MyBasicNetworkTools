@echo off
REM Build NetworkCore.dll (64-bit) using MinGW-w64 / Dev-C++ TDM-GCC 64-bit
REM Option 1: MSYS2 UCRT64 (if installed)
if exist "C:\msys64\ucrt64\bin\g++.exe" (
    "C:\msys64\ucrt64\bin\g++.exe" -shared -O2 -Wall -DNETWORKCORE_EXPORTS NetworkCore.cpp -o NetworkCore.dll -static -static-libgcc -static-libstdc++ -lws2_32 -ladvapi32 -liphlpapi
    goto :done
)

REM Option 2: Dev-C++ TDM-GCC 64-bit
if exist "C:\Program Files (x86)\Dev-Cpp\MinGW64\bin\g++.exe" (
    "C:\Program Files (x86)\Dev-Cpp\MinGW64\bin\g++.exe" -shared -O2 -Wall -DNETWORKCORE_EXPORTS NetworkCore.cpp -o NetworkCore.dll -static-libgcc -static-libstdc++ -lws2_32 -ladvapi32 -liphlpapi
    goto :done
)

echo Khong tim thay trinh bien dich 64-bit g++!
exit /b 1

:done
if %errorlevel% neq 0 (
    echo Build that bai!
    exit /b %errorlevel%
)
echo Build thanh cong: NetworkCore.dll

