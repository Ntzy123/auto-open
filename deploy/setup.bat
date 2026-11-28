@echo off
REM 本文件必须保存为 GBK/ANSI 编码。切勿加 chcp 65001：在批处理内切代码页会导致 cmd 读取偏移错位，吞掉后续行首字符。
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
title auto-open 离线环境配置

REM ================= 管理员检测 =================
net session >nul 2>&1
if errorlevel 1 (
    fltmc >nul 2>&1
    if errorlevel 1 (
        echo 需要管理员权限，正在提权 ...
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -Verb RunAs -FilePath '%~f0' -WorkingDirectory '%~dp0'"
        exit /b
    )
)

echo ============================================================
echo    auto-open 离线环境配置
echo ============================================================
echo.

REM ================= 1. 内置 Python =================
if not exist "%~dp0runtime\python\python.exe" (
    echo [错误] 未找到 runtime\python\python.exe，请确认压缩包已完整解压
    goto :end
)
"%~dp0runtime\python\python.exe" -V > "%TEMP%\ao_pyver.txt" 2>&1
set "PYV="
if exist "%TEMP%\ao_pyver.txt" set /p PYV=<"%TEMP%\ao_pyver.txt"
del /q "%TEMP%\ao_pyver.txt" >nul 2>&1
echo [1/4] 内置 Python 就绪  !PYV!

REM ================= 2. scapy =================
"%~dp0runtime\python\python.exe" -c "import scapy" >nul 2>&1
if errorlevel 1 (
    echo [错误] 内置 Python 无法导入 scapy，压缩包可能已损坏，请重新解压
    goto :end
)
"%~dp0runtime\python\python.exe" -c "import scapy;print(scapy.__version__)" > "%TEMP%\ao_scapy.txt" 2>&1
set "SCV="
if exist "%TEMP%\ao_scapy.txt" set /p SCV=<"%TEMP%\ao_scapy.txt"
del /q "%TEMP%\ao_scapy.txt" >nul 2>&1
echo [2/4] scapy !SCV! 就绪

REM ================= 3. Npcap =================
set "HAS=0"
if exist "C:\Windows\System32\Npcap\wpcap.dll" set "HAS=1"
if exist "C:\Windows\System32\wpcap.dll" set "HAS=1"

if "!HAS!"=="1" (
    echo [3/4] 已安装 Npcap，跳过安装
) else (
    if not exist "%~dp0runtime\npcap\*.exe" (
        echo [错误] 未找到 npcap 安装包，请确认压缩包完整
        goto :end
    )
    set "EXE="
    for %%f in ("%~dp0runtime\npcap\*.exe") do set "EXE=%%~ff"
    echo [3/4] 未检测到 Npcap，需要手动安装
    echo       即将打开 Npcap 安装程序，请在安装界面中完成以下设置：
    echo         - 勾选 Install Npcap in WinPcap API-compatible Mode
    echo         - 其余选项保持默认即可
    echo       安装完成后回到本窗口继续 ...
    echo.
    pause
    start /wait "" "!EXE!"
    echo       安装程序已退出，正在重新检测 ...
    if not exist "C:\Windows\System32\Npcap\wpcap.dll" (
        if not exist "C:\Windows\System32\wpcap.dll" (
            echo [警告] 仍未检测到 wpcap.dll，请重新运行安装程序并完成安装
        )
    )
)

REM ================= 4. 校验抓包后端 =================
set "USEPCAP="
"%~dp0runtime\python\python.exe" -c "from scapy.all import conf;print(conf.use_pcap)" > "%TEMP%\ao_pcap.txt" 2>nul
if exist "%TEMP%\ao_pcap.txt" set /p USEPCAP=<"%TEMP%\ao_pcap.txt"
del /q "%TEMP%\ao_pcap.txt" >nul 2>&1

if /i "!USEPCAP!"=="True" (
    echo [4/4] 抓包后端可用（Npcap / libpcap）
    echo.
    echo 环境配置完成，双击 start.bat 即可运行服务
) else (
    echo [4/4] 抓包后端不可用（返回值: !USEPCAP!）
    echo.
    echo [警告] 请确认 Npcap 已安装；若刚装完，重启电脑后再试
)

:end
echo.
echo 按任意键关闭窗口 ...
pause >nul
exit /b 0
