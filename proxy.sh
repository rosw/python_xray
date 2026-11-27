#!/usr/bin/env bash
# Linux/macOS 命令行入口：把参数原样传给 proxy_sync.py
cd "$(dirname "$0")" || exit 1

if [ -x .venv/bin/python ]; then
    PY=.venv/bin/python
elif command -v python3 >/dev/null 2>&1; then
    PY=python3
else
    echo "[错误] 未找到 Python，请先运行 ./初始化环境.sh"
    exit 1
fi

exec "$PY" proxy_sync.py "$@"