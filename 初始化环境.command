#!/usr/bin/env bash
# macOS 环境初始化：创建 .venv、安装依赖并检查 tkinter（图形启动器需要）
cd "$(dirname "$0")" || exit 1

echo "================================================"
echo "  代理订阅同步 - 环境初始化 (macOS)"
echo "================================================"
echo

if ! command -v python3 >/dev/null 2>&1; then
    echo "[错误] 未检测到 python3，请先安装 Python 3.10+。"
    echo "  https://www.python.org/downloads/"
    read -r -p "按回车退出..." _
    exit 1
fi

if [ -x .venv/bin/python ]; then
    echo "虚拟环境已存在，跳过创建。"
else
    echo "[1/4] 创建虚拟环境 .venv ..."
    python3 -m venv .venv || {
        echo "[错误] 创建虚拟环境失败。"
        read -r -p "按回车退出..." _
        exit 1
    }
fi

echo "[2/4] 升级 pip ..."
./.venv/bin/python -m pip install --upgrade pip -q

echo "[3/4] 安装依赖 (PyYAML / requests / Flask) ..."
./.venv/bin/python -m pip install pyyaml requests flask
if [ $? -ne 0 ]; then
    echo "[错误] 依赖安装失败，请检查网络后重试。"
    read -r -p "按回车退出..." _
    exit 1
fi

echo "[4/4] 检查 tkinter ..."
if ./.venv/bin/python -c "import tkinter" >/dev/null 2>&1; then
    echo "  tkinter 可用。"
else
    echo "[警告] 当前 Python 缺少 tkinter，图形启动器无法运行。"
    echo "  - 若使用 python.org 安装包：默认自带 Tk，可重装并勾选 Tcl/Tk。"
    echo "  - 若使用 Homebrew：请执行 brew install python-tk（版本号与你的 Python 对应）。"
fi

echo
echo "================================================"
echo "  初始化完成。以后双击「启动代理.command」即可。"
echo "================================================"
echo
read -r -p "按回车关闭本窗口..." _