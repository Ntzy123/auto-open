@echo off
REM 本文件必须保存为 GBK/ANSI 编码。切勿加 chcp 65001：在批处理内切代码页会导致 cmd 读取偏移错位，吞掉后续行首字符。
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
title auto-open 自动开门服务

REM ================= 管理员检测（含自动提权） =================
net session >nul 2>&1
if errorlevel 1 (
    fltmc >nul 2>&1
    if errorlevel 1 (
        echo 需要管理员权限，正在提权 ...
        if "%~1"=="" (
            powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -Verb RunAs -FilePath '%~f0' -WorkingDirectory '%~dp0'"
        ) else (
            powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -Verb RunAs -FilePath '%~f0' -ArgumentList '%*' -WorkingDirectory '%~dp0'"
        )
        exit /b
    )
)

REM ================= 环境自检 =================
if not exist "%~dp0runtime\python\python.exe" (
    echo [错误] 未找到 runtime\python\python.exe，请先运行 setup.bat，或确认压缩包已完整解压
    pause
    exit /b 1
)

"%~dp0runtime\python\python.exe" -c "from scapy.all import conf;import sys;sys.exit(0 if conf.use_pcap else 3)" >nul 2>&1
if errorlevel 1 (
    echo [错误] 抓包后端不可用（Npcap 未安装或刚装完未重启），请先运行 setup.bat
    echo.
    pause
    exit /b 1
)

echo ============================================================
echo    auto-open 自动开门服务
echo    按 Ctrl+C 停止
echo ============================================================
echo.

"%~dp0runtime\python\python.exe" "%~dp0src\auto_open\auto_open.py" %*

echo.
echo 服务已退出，按任意键关闭窗口 ...
pause >nul
exit /b 0
