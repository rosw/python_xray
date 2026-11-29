@echo off
cd /d "%~dp0"
set PYTHONUTF8=1

echo ================================================
echo   代理订阅同步 - 环境初始化
echo ================================================
echo.

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [错误] 未找到 Python。
    echo 请从 https://www.python.org/downloads/ 安装 Python 3.10+，
    echo 安装时请勾选 "Add Python to PATH"。
    echo.
    pause
    exit /b 1
)

if exist ".venv\Scripts\python.exe" (
    echo 虚拟环境已存在，跳过创建。
) else (
    echo [1/4] 创建虚拟环境 .venv ...
    python -m venv .venv
    if errorlevel 1 (
        echo [错误] 创建虚拟环境失败。
        pause
        exit /b 1
    )
)

echo [2/4] 升级 pip ...
".venv\Scripts\python.exe" -m pip install --upgrade pip -q

echo [3/4] 安装依赖 (PyYAML / requests / Flask / pystray / Pillow) ...
".venv\Scripts\python.exe" -m pip install pyyaml requests flask pystray pillow
if errorlevel 1 (
    echo [错误] 依赖安装失败，请检查网络后重试。
    pause
    exit /b 1
)

echo [4/4] 下载 Xray-core 到 bin\ ...
".venv\Scripts\python.exe" proxy_sync.py --download-xray
if errorlevel 1 (
    echo [警告] Xray 下载失败，稍后启动代理时会再试一次。
)

echo.
echo ================================================
echo  初始化完成。以后双击 "启动代理.cmd" 即可使用。
echo ================================================
echo.
pause
