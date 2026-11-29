@echo off
cd /d "%~dp0"
set PYTHONUTF8=1

echo ================================================
echo  ��������ͬ�� - ������ʼ��
echo ================================================
echo.

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [����] δ��⵽ Python��
    echo ���ȴ� https://www.python.org/downloads/ ��װ Python 3.10+��
    echo ��װʱ��ع�ѡ "Add Python to PATH"��
    echo.
    pause
    exit /b 1
)

if exist ".venv\Scripts\python.exe" (
    echo ���⻷���Ѵ��ڣ�����������
) else (
    echo [1/3] ���ڴ������⻷�� .venv ...
    python -m venv .venv
    if errorlevel 1 (
        echo [����] �������⻷��ʧ�ܡ�
        pause
        exit /b 1
    )
)

echo [2/3] ���� pip ...
".venv\Scripts\python.exe" -m pip install --upgrade pip -q

echo [3/3] ��װ���� (PyYAML / requests / Flask / pystray / Pillow) ...
".venv\Scripts\python.exe" -m pip install pyyaml requests flask pystray pillow
if errorlevel 1 (
    echo [����] ������װʧ�ܣ�������������ԡ�
    pause
    exit /b 1
)

echo.
echo ================================================
echo  ������ʼ����ɣ�����˫�� "��������.cmd" ����ʹ�á�
echo ================================================
echo.
pause
