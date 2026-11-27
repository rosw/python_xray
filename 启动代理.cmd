@echo off
cd /d "%~dp0"
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8

REM 优先使用虚拟环境里的 pythonw，避免弹出黑色控制台窗口
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" launcher.py
    goto :eof
)

REM 没有虚拟环境时，尝试系统 pythonw
where pythonw >nul 2>&1
if %errorlevel%==0 (
    start "" pythonw launcher.py
    goto :eof
)

REM 都没找到，提示先初始化环境
echo.
echo [错误] 未找到 Python，请先双击 "初始化环境.cmd" 完成初始化。
echo.
echo 或手动在项目目录执行：  python -m venv .venv
echo.
pause
