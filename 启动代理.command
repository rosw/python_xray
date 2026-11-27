#!/usr/bin/env bash
# macOS 双击启动图形界面（Finder 中双击本文件即可）
cd "$(dirname "$0")" || exit 1

if [ -x .venv/bin/python ]; then
    exec .venv/bin/python launcher.py
elif command -v python3 >/dev/null 2>&1; then
    exec python3 launcher.py
else
    echo "[错误] 未找到 Python，请先双击「初始化环境.command」完成初始化。"
    read -r -p "按回车退出..." _
    exit 1
fi