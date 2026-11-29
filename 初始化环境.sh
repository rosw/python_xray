#!/usr/bin/env bash
# Linux 环境初始化：创建 .venv 并安装命令行所需依赖（不含图形界面依赖）
set -e
cd "$(dirname "$0")"

echo "================================================"
echo "  代理订阅同步 - 环境初始化 (Linux CLI)"
echo "================================================"
echo

if ! command -v python3 >/dev/null 2>&1; then
    echo "[错误] 未检测到 python3，请先安装 Python 3.10+。"
    echo "  Debian/Ubuntu: sudo apt install python3 python3-venv"
    exit 1
fi

if [ -x .venv/bin/python ]; then
    echo "虚拟环境已存在，跳过创建。"
else
    echo "[1/4] 创建虚拟环境 .venv ..."
    python3 -m venv .venv || {
        echo "[错误] 创建虚拟环境失败。Ubuntu 需先安装 python3-venv："
        echo "  sudo apt install python3-venv"
        exit 1
    }
fi

echo "[2/4] 升级 pip ..."
./.venv/bin/python -m pip install --upgrade pip -q

echo "[3/4] 安装依赖 (PyYAML / requests / Flask) ..."
./.venv/bin/python -m pip install pyyaml requests flask

echo "[4/4] 下载 Xray-core 到 bin/ ..."
if ! ./.venv/bin/python proxy_sync.py --download-xray; then
    echo "[警告] Xray 下载失败，稍后启动代理时会再试一次。"
fi

echo
echo "================================================"
echo "  初始化完成。常用命令："
echo "    ./proxy.sh --serve                 # 抓取筛选并启动本地代理"
echo "    ./proxy.sh --serve-stop            # 停止代理"
echo "    ./proxy.sh --serve-status          # 查看状态"
echo "    ./proxy.sh --serve-system-proxy    # 启动并开启系统代理(GNOME)"
echo "    ./proxy.sh --serve-ui 8765         # 启动 Web 管理面板"
echo "================================================"