@echo off
cd /d "%~dp0"
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8

REM ����ʹ�����⻷����� pythonw�����ⵯ����ɫ����̨����
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" launcher.py
    goto :eof
)

REM û�����⻷��ʱ������ϵͳ pythonw
where pythonw >nul 2>&1
if %errorlevel%==0 (
    start "" pythonw launcher.py
    goto :eof
)

REM ��û�ҵ�����ʾ�ȳ�ʼ������
echo.
echo [����] δ�ҵ� Python������˫�� "��ʼ������.cmd" ��ɳ�ʼ����
echo.
echo ���ֶ�����ĿĿ¼ִ�У�  python -m venv .venv
echo.
pause
