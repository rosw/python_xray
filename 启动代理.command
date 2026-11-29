#!/usr/bin/env bash
# macOS 双击启动图形界面（Finder 中双击本文件即可）
cd "$(dirname "$0")" || exit 1

if [ -x .venv/bin/python ]; then
    PY=".venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
    PY="python3"
else
    echo "[错误] 未找到 Python，请先双击「初始化环境.command」完成初始化。"
    read -r -p "按回车退出..." _
    exit 1
fi

# 脱离终端后台启动（等价于 Windows 的 pythonw）：
# 双击后这个终端窗口会自动关闭，之后关掉终端也不会杀掉图形界面。
nohup "$PY" launcher.py >launcher.log 2>&1 &
pid=$!
disown 2>/dev/null || true

# 启动失败时把日志打出来，避免窗口一闪而过看不到原因
sleep 1
if ! kill -0 "$pid" 2>/dev/null; then
    echo "[错误] 启动失败，日志如下："
    cat launcher.log
    read -r -p "按回车退出..." _
    exit 1
fi

exit 0