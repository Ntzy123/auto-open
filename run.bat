@echo off
chcp 65001 >nul 2>&1
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
title 打包 auto-open 离线部署包

REM ==================== 可调参数 ====================
set "PYVER=3.12.10"
set "SCAPYVER=2.6.1"
REM Npcap 版本留空 = 自动取 npcap.com 上的最新版；也可写死，例如 1.79
set "NPCAPVER="
REM ==================================================

set "BUILD=%~dp0build"
set "DL=%BUILD%\downloads"
set "STAGE=%BUILD%\stage"
set "OUT=%~dp0dist\auto-open-offline.zip"

echo ============================================================
echo    打包 auto-open 离线部署包
echo    Python !PYVER!  +  scapy !SCAPYVER!  +  Npcap
echo ============================================================
echo.

where python >nul 2>&1
if errorlevel 1 (
    echo [错误] 未找到 python，请先安装 Python 3.8+ 并加入 PATH
    goto :fail
)
if not exist "%BUILD%" mkdir "%BUILD%" >nul 2>&1
if not exist "%DL%" mkdir "%DL%" >nul 2>&1
if not exist "%~dp0dist" mkdir "%~dp0dist" >nul 2>&1

REM ---------------- 1. Python 嵌入式包 ----------------
echo [1/6] Python 嵌入式包
call :download "https://www.python.org/ftp/python/!PYVER!/python-!PYVER!-embed-amd64.zip" "%DL%\python-!PYVER!-embed-amd64.zip"
if errorlevel 1 goto :fail

REM ---------------- 2. scapy wheel ----------------
echo [2/6] scapy wheel
set "WHL=%DL%\scapy-!SCAPYVER!-py3-none-any.whl"
if exist "!WHL!" (
    echo   已存在，跳过
) else (
    python -m pip download scapy==!SCAPYVER! --no-deps --dest "%DL%" -i https://pypi.org/simple -q
    if not exist "!WHL!" (
        echo   官方源未取到，改用本机默认源重试 ...
        python -m pip download scapy==!SCAPYVER! --no-deps --dest "%DL%" -q
    )
)
if not exist "!WHL!" (
    echo [错误] scapy wheel 下载失败
    goto :fail
)

REM ---------------- 3. Npcap 安装包 ----------------
echo [3/6] Npcap 安装包
set "NPCAP_NAME="
if defined NPCAPVER (
    set "NPCAP_NAME=npcap-!NPCAPVER!.exe"
) else (
    if exist "%BUILD%\npcap_latest.txt" del /q "%BUILD%\npcap_latest.txt"
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference='SilentlyContinue'; try { $h=(Invoke-WebRequest -UseBasicParsing 'https://npcap.com/dist/').Links.href; $c=@(); foreach($x in $h){ $m=[regex]::Match($x,'npcap-([0-9.]+)\.exe$'); if($m.Success){ $c += [pscustomobject]@{ v=[version]$m.Groups[1].Value; n=$m.Value } } }; if($c.Count -gt 0){ $best=$c | Sort-Object v -Descending | Select-Object -First 1; Set-Content -Encoding ASCII '%BUILD%\npcap_latest.txt' $best.n } } catch { }"
    if exist "%BUILD%\npcap_latest.txt" set /p NPCAP_NAME=<"%BUILD%\npcap_latest.txt"
)
if not defined NPCAP_NAME (
    echo [错误] 无法自动确定 Npcap 版本
    echo        请手动下载 https://npcap.com/#download 的安装包放进:
    echo        %DL%
    echo        然后设置 set "NPCAPVER=x.xx" 或直接把文件名改成 npcap-<版本>.exe 后重跑本脚本
    goto :fail
)
call :download "https://npcap.com/dist/!NPCAP_NAME!" "%DL%\!NPCAP_NAME!"
if errorlevel 1 goto :fail

REM ---------------- 4. 组装目录 ----------------
echo [4/6] 组装目录
if exist "%STAGE%" rmdir /s /q "%STAGE%"
mkdir "%STAGE%\runtime\python" >nul 2>&1
mkdir "%STAGE%\runtime\npcap" >nul 2>&1
mkdir "%STAGE%\src\auto_open" >nul 2>&1

powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::ExtractToDirectory('%DL%\python-!PYVER!-embed-amd64.zip','%STAGE%\runtime\python')"
if errorlevel 1 (
    echo [错误] 解压 Python 失败
    goto :fail
)

for /f "tokens=1,2 delims=." %%a in ("!PYVER!") do set "PYTAG=%%a%%b"
set "PTH=%STAGE%\runtime\python\python!PYTAG!._pth"
if not exist "!PTH!" (
    echo [错误] 未找到 !PTH!
    goto :fail
)
findstr /i /c:"Lib\site-packages" "!PTH!" >nul 2>&1
if errorlevel 1 echo Lib\site-packages>>"!PTH!"

mkdir "%STAGE%\runtime\python\Lib\site-packages" >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::ExtractToDirectory('!WHL!','%STAGE%\runtime\python\Lib\site-packages')"
if errorlevel 1 (
    echo [错误] 解压 scapy wheel 失败
    goto :fail
)

copy /y "%~dp0README.md" "%STAGE%\" >nul
copy /y "%~dp0deploy\setup.bat" "%STAGE%\" >nul
copy /y "%~dp0deploy\start.bat" "%STAGE%\" >nul
copy /y "%~dp0src\requirements.txt" "%STAGE%\src\" >nul
copy /y "%~dp0src\auto_open\*.py" "%STAGE%\src\auto_open\" >nul
copy /y "%DL%\!NPCAP_NAME!" "%STAGE%\runtime\npcap\" >nul
if not exist "%STAGE%\runtime\npcap\!NPCAP_NAME!" (
    echo [错误] Npcap 安装包复制失败
    goto :fail
)

REM ---------------- 5. 校验 ----------------
echo [5/6] 校验离线运行环境
"!STAGE!\runtime\python\python.exe" -c "import scapy;print('  scapy', scapy.__version__)"
if errorlevel 1 (
    echo [错误] 离线 Python 无法导入 scapy
    goto :fail
)
"!STAGE!\runtime\python\python.exe" -m py_compile "!STAGE!\src\auto_open\auto_open.py" "!STAGE!\src\auto_open\test.py"
if errorlevel 1 (
    echo [错误] 脚本语法检查失败
    goto :fail
)
if exist "!STAGE!\src\auto_open\__pycache__" rmdir /s /q "!STAGE!\src\auto_open\__pycache__"

REM ---------------- 6. 打包 zip ----------------
echo [6/6] 打包 zip
if exist "%OUT%" del /q "%OUT%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::CreateFromDirectory('%STAGE%','%OUT%',[IO.Compression.CompressionLevel]::Optimal,$false)"
if errorlevel 1 (
    echo [错误] 打包失败
    goto :fail
)

for %%f in ("%OUT%") do echo   已生成: %%~ff  ^(%%~zf 字节^)
echo.
echo ============================================================
echo  完成。目标机器解压后：
echo    1) setup.bat  安装 Npcap 并校验环境（需管理员）
echo    2) start.bat  启动服务（自动提权）
echo ============================================================
pause
exit /b 0

:fail
echo.
echo 打包失败，请检查上面的错误信息。
pause
exit /b 1

REM ==================== 下载子过程 ====================
:download
set "U=%~1"
set "O=%~2"
if exist "%O%" (
    for %%a in ("%O%") do if %%~za GTR 10240 (
        echo   已存在，跳过: %~nx2
        exit /b 0
    )
)
echo   下载 %~nx2 ...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference='SilentlyContinue'; try { Invoke-WebRequest -UseBasicParsing -Uri '%U%' -OutFile '%O%' } catch { Write-Host ('  ' + $_.Exception.Message); exit 1 }"
if errorlevel 1 (
    if exist "%O%" del /q "%O%" >nul 2>&1
    echo [错误] 下载失败: %~nx2
    exit /b 1
)
exit /b 0
