# FreeProxySync

代理订阅一键工具：**抓取 → 解析 → 真测 → 智能分流 → 本地代理服务 → Web 管理**。单文件 Python 脚本，Xray-core 驱动。

---

## 功能概览

| 阶段 | 说明 |
|---|---|
| 订阅抓取 | 支持 URL 在线拉取 + 本地文件，可多源合并 |
| 协议解析 | vmess / vless / trojan / ss / ssr / hysteria2 等 |
| TCP 粗筛 | 并发 64 线程，2.5s 超时快速淘汰死节点 |
| 真实代理测试 | 每个节点独立 Xray 进程跑 `https://cp.cloudflare.com/generate_204`，拿到真实延迟 |
| 智能分流 serve | geoip 内网/国内直连 + 白名单直连 + 黑名单走代理 + 其余走最快节点 |
| 自动探测 | 后台线程周期性测试外网直连可达性，自动更新白/黑名单 |
| Web UI | Flask 最小页面，浏览器里编辑白/黑名单、看节点、一键 reload |

### 分流规则（Xray 路由链，命中优先）

```
1. geoip:private    → direct        # 局域网/私有 IP
2. geoip:cn         → direct        # 中国境内 IP
3. whitelist.txt    → direct        # 可直连外网缓存
4. blacklist.txt    → primary       # 必须走代理的外网
5. 默认             → primary       # 其余外网走最快节点
```

### 代理选择
- 主代理 = 真实测试延迟**最快**的节点（`p0`）
- 进程完全脱离父进程（Windows `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`），不受终端退出影响

---

## 目录结构

```
freeproxysync/
├── proxy_sync.py        # 全部逻辑，单文件
├── _cfg_test.py         # 调试辅助（忽略）
├── bin/
│   ├── xray.exe         # Xray-core 26.x（Windows）
│   ├── geoip.dat        # IP 库
│   └── geosite.dat      # 域名库
├── .venv/               # Python 虚拟环境
└── output/
    ├── proxies.txt              # 筛选后的明文节点列表
    ├── proxies_base64.txt       # base64 订阅格式
    ├── report.json              # 详细检测报告
    ├── invalid_YYYY-MM-DD.txt   # 当日失效节点
    ├── serve_config.json        # Xray serve 配置
    ├── serve_status.json        # serve 运行状态
    ├── serve_xray.log           # Xray 日志
    ├── serve_whitelist.txt      # 白名单（直连域名/IP/CIDR）
    ├── serve_blacklist.txt      # 黑名单（必须走代理）
    └── serve_probes.json        # 最近一次探测结果
```

---

## 环境准备

```powershell
# 1. 创建虚拟环境
python -m venv .venv

# 2. 激活
.venv\Scripts\Activate.ps1

# 3. 安装依赖
pip install pyyaml flask requests
```

> Flask 是可选的——不用 Web UI 就不装也能跑。PyYAML 和 requests 必须。

> 💡 **普通用户**：无需手动敲命令，双击 `初始化环境.cmd`（首次）再双击 `启动代理.cmd` 即可，见下方「图形启动器」。

---

## 图形启动器（推荐普通用户）

无需记忆任何命令行参数，双击启动，窗口里点按钮操作。

### 首次使用

1. 双击 **`初始化环境.cmd`** —— 自动创建虚拟环境并安装依赖（PyYAML / requests / Flask）
2. 双击 **`启动代理.cmd`** —— 弹出「代理服务面板」窗口

以后每次只需双击 `启动代理.cmd`。

### 窗口功能

顶部是**配置区**（订阅地址、输出目录、端口、几个开关），改完点「保存当前设置」写入 `launcher_config.json`，下次启动自动记住。

中部是**操作按钮**（带序号，点选即执行）：

| 序号 | 操作 | 说明 |
|---|---|---|
| 1 | 抓取并筛选可用节点 | 拉取订阅 → 解析 → 检测 → 输出可用列表 |
| 2 | 一键启动代理 | 筛选 + 启动本地代理 + 自动开系统代理 + 开 Web 面板（按顶部勾选） |
| 3 | 停止代理服务 | 停止 Xray，并自动还原系统代理到启动前状态 |
| 4 | 查看服务状态 | 显示 PID / 端口 / 节点数 |
| 5 | 重载代理配置 | 改了白/黑名单后点此生效 |
| 6 | 浏览器打开 Web 管理面板 | 在浏览器里编辑白/黑名单、看节点 |
| 7 | 打开输出文件夹 | 打开 `output/` 目录 |

底部是**运行日志**，实时显示执行过程。

> 图形启动器是 `launcher.py`（Tkinter，Python 自带，无需额外安装），所有操作最终都调用 `proxy_sync.py` 的同一套逻辑，与命令行完全等价。

---

## Linux / macOS

### Linux（仅命令行）

```bash
./初始化环境.sh          # 首次：创建 .venv 并安装依赖
./proxy.sh --serve       # 抓取筛选并启动本地代理（SOCKS5:1080, HTTP:7890）
./proxy.sh --serve-status
./proxy.sh --serve-stop
./proxy.sh --serve-system-proxy   # 启动并开启系统代理（仅 GNOME）
```

- 依赖：`python3` + `python3-venv`（Debian/Ubuntu：`sudo apt install python3 python3-venv`）。
- 系统代理自动开关仅支持 GNOME（`gsettings`）；KDE 等其他桌面请在系统设置里手动填写。
- Xray 二进制需放在 `bin/xray`（Linux 版）；`./初始化环境.sh` 会自动下载到该位置，启动时缺失也会补下载。

### macOS（完整图形界面）

首次双击 `初始化环境.command`：创建 `.venv`、安装依赖、下载 Xray 到 `bin/`，并自动执行
`xattr -dr com.apple.quarantine` 解除隔离标记；之后双击 `启动代理.command`。

- 关闭窗口 = **最小化到 Dock**，点击 Dock 图标恢复。
- 双击 `启动代理.command` 后终端窗口会自动关闭，程序在后台运行（日志写入 `launcher.log`）；之后再关终端不会影响主窗口。
- 顶部菜单栏「**代理**」：显示主窗口 / 打开 Web 面板 / 停止代理并退出 / 退出（代理继续运行）。
- `Cmd+Q` 会询问是否停止代理再退出。
- 系统代理通过 `networksetup` 自动开关，停止时按快照还原。
- Xray 二进制需放在 `bin/xray`（macOS 版，Apple Silicon / Intel 对应架构）。
- 若提示缺少 tkinter：python.org 安装包自带 Tk；Homebrew 需 `brew install python-tk`。
- **双击 `.command` 提示「无法验证开发者 / Apple 无法检查是否包含恶意软件」**：发布包没有 Apple 签名公证，
  属于 Gatekeeper 对网络下载脚本的拦截，不是文件损坏。任选一种放行方式：
  1. 右键点击该文件 →「打开」→ 弹窗里再点「打开」；
  2. 终端进入解压目录后执行一次：`xattr -dr com.apple.quarantine . && chmod +x *.command`。
  放行后即可正常双击。

---

## 快速开始

```powershell
# 最简：从 clash 输出目录读取本地文件，做筛选
python proxy_sync.py -f output/clash/proxies.txt -o output/test

# 从远程订阅拉取
python proxy_sync.py -u "https://your-sub-url.com/sub" -o output/test

# 多源合并
python proxy_sync.py -u "https://a.com/sub" -u "https://b.com/sub" -f local.txt -o output/test

# 筛选完直接起本地代理（SOCKS5:1080, HTTP:7890）
python proxy_sync.py -f output/clash/proxies.txt -o output/serve --serve
```

输出示例：

```
==================================================================
代理订阅同步: 抓取 -> 解析 -> 检测 -> 输出
==================================================================
[1/5] 抓取订阅 ...
[2/5] 解析节点链接 ...
[3/5] TCP 连通性粗筛(并发 64) ...
[4/5] 准备 Xray-core ...
[5/5] 写出结果 ...
[6/6] 启动本地 Xray 代理服务 ...
  SOCKS5: 127.0.0.1:10910

    #     延迟(ms)  协议       节点地址
    1       1028  vmess    www.shopify.com:443
    2       3310  trojan   sclass-01.catcat321.com:20103
    3       4553  trojan   sclass-c2.catcat321.com:20051
```

---

## 本地代理服务

```powershell
# 启动（筛选 + serve 一体化）
python proxy_sync.py -f output/clash/proxies.txt -o output/serve --serve

# 已有实例运行时强制重启
python proxy_sync.py -f output/clash/proxies.txt -o output/serve --serve --serve-force

# 自定义端口
python proxy_sync.py -f ... --serve --serve-socks 10900 --serve-http 7891

# 禁用 HTTP 代理（只留 SOCKS5）
python proxy_sync.py -f ... --serve --serve-http 0

# 查看状态
python proxy_sync.py --serve-status -o output/serve

# 停止
python proxy_sync.py --serve-stop -o output/serve

# 前台运行（日志直接打印）
python proxy_sync.py -f ... --serve --serve-foreground
```

### 测试代理是否正常

```powershell
# SOCKS5 代理测试外网连通
curl.exe --socks5-hostname 127.0.0.1:1080 https://cp.cloudflare.com/generate_204 -o NUL -w "HTTP:%{http_code} TIME:%{time_total}s\n"
```

---

## 白名单 / 黑名单

`serve_whitelist.txt` 和 `serve_blacklist.txt` 位于 serve 的输出目录下，每行一条，支持：

- **域名**：`cp.cloudflare.com`、`google.com`（子域名自动匹配）
- **IP**：`1.2.3.4`
- **CIDR**：`192.168.0.0/16`

### 手动编辑

```powershell
# 添加白名单
Add-Content output/serve/serve_whitelist.txt "cp.cloudflare.com"
Add-Content output/serve/serve_whitelist.txt "10.0.0.0/8"

# 添加黑名单
Add-Content output/serve/serve_blacklist.txt "www.google.com"

# 重载配置让修改生效
python -c "import sys, pathlib; sys.path.insert(0,'.'); import proxy_sync as ps; ps.reload_local_proxy(pathlib.Path('output/serve'))"
```

### 自动探测更新

```powershell
# 启动 serve 时带 --serve-probe，后台线程会周期性测试外网直连可达性
# 可达 -> 加入白名单；不可达 -> 加入黑名单
python proxy_sync.py -f ... --serve --serve-probe --serve-probe-interval 120
```

自定义探测目标：

```powershell
python proxy_sync.py -f ... --serve --serve-probe `
  --serve-probe-targets "https://cp.cloudflare.com/generate_204,https://www.google.com/generate_204,https://github.com/generate_204"
```

---

## Web UI

```powershell
python proxy_sync.py -f ... --serve --serve-ui 8765
# 浏览器打开 http://127.0.0.1:8765
```

### API 列表

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | UI 页面 |
| GET | `/api/status` | serve 运行状态 |
| GET | `/api/nodes` | 当前存活节点列表 |
| GET | `/api/whitelist` | 读取白名单 |
| PUT | `/api/whitelist` | 更新白名单（body 为纯文本，每行一条） |
| GET | `/api/blacklist` | 读取黑名单 |
| PUT | `/api/blacklist` | 更新黑名单 |
| POST | `/api/reload` | 重载 Xray 配置 |
| POST | `/api/stop` | 停止 Xray（若开启过系统代理会自动还原） |
| GET | `/api/system-proxy` | 读取当前系统代理状态 |
| POST | `/api/system-proxy` | 手动开/关系统代理，body `{"enable": true/false, "override": "..."}` |

---

## 系统代理（Windows）

系统代理通过注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` 控制（`ProxyEnable` / `ProxyServer` / `ProxyOverride`），改完会调用 wininet 通知系统立即生效。

### 自动开关

```powershell
# 启动 serve 时自动把系统代理指向本实例，停止时自动还原
python proxy_sync.py -f ... --serve --serve-system-proxy
```

行为：
- **启动**：先快照当前系统代理状态存入 `serve_status.json` 的 `system_proxy_prev`，再写入 `http=...;https=...;socks=...` 并标记 `system_proxy_managed: true`
- **停止**（`--serve-stop` 或 Web UI 点「停止代理」）：精确还原到快照，**不会破坏你原有的系统代理配置**
- **reload**：只重启 Xray 进程，不动系统代理（端口不变，`ProxyServer` 仍有效），避免闪烁
- 不加 `--serve-system-proxy` 时完全不碰系统代理

### 手动开关（Web UI）

打开 UI →「系统代理」卡片 → 点「开启/关闭系统代理」按钮，可单独控制并编辑绕过列表（`ProxyOverride`）。手动开关不会写 `system_proxy_managed` 标记，停止 serve 时不会自动还原手动设置的状态。

> 非 Windows 系统会返回 `supported: false`，自动开关自动跳过。

---

## 全部参数

```
订阅源
  -u, --url URL            订阅地址，可重复
  -f, --file FILE          本地订阅文件，可重复
  -o, --out-dir DIR        输出目录，默认 output

筛选
  --tcp-timeout FLOAT      TCP 粗筛超时秒，默认 2.5
  --test-timeout FLOAT     代理测试超时秒，默认 8.0
  --workers INT            并发线程数，默认 64
  --batch-size INT         单次 Xray 进程承载节点数，默认 40
  --limit INT              最多测试多少个节点(0=不限)
  --xray PATH              Xray 可执行文件路径，默认自动找 bin/
  --skip-tcp               跳过 TCP 粗筛，直接做代理测试
  --skip-proxy-test        只做 TCP 检测，不做真实代理测试
  --keep-unsupported       保留无法检测的协议节点到输出
  --no-sort                不按延迟排序
  --top INT                控制台展示前 N 个节点，默认 10
  --keep-temp              保留 Xray 临时配置目录
  -q, --quiet              减少输出

Serve 本地代理
  --serve                  筛选完成后启动本地 Xray 全局代理服务
  --serve-stop             停止本地代理服务并退出
  --serve-status           查看本地代理服务状态并退出
  --serve-socks INT        SOCKS5 端口，默认 1080
  --serve-http INT         HTTP 端口，默认 7890；传 0 禁用 HTTP
  --serve-host HOST        监听地址，默认 127.0.0.1
  --serve-force            已有实例运行时强制重启
  --serve-foreground       前台运行
  --serve-system-proxy     启动时自动开启系统代理，停止时自动还原（仅 Windows）

探测与 Web UI
  --serve-probe            启动后台直连探测线程
  --serve-probe-interval   探测间隔秒，默认 120
  --serve-probe-targets    探测目标 URL，逗号分隔
  --serve-ui INT           Web UI 端口(0=不启动)，默认 0
```

---

## 常见问题

**Q: 为什么有些节点延迟显示 `-`？**
A: 用了 `--skip-proxy-test`，只做了 TCP 粗筛，没有真实代理测试。去掉这个参数就会测延迟。

**Q: 为什么 curl 到白名单域名超时？**
A: 这是正确行为——白名单意味着强制直连，如果本机网络本身直连不通（比如 www.google.com 在大陆），就会超时。把它移出白名单或加入黑名单即可走代理。

**Q: serve 进程会随终端关闭退出吗？**
A: 不会。Windows 上用 `DETACHED_PROCESS + CREATE_NEW_PROCESS_GROUP` 完全脱离父进程组。

**Q: 怎么确认 geoip 分流在工作？**
A: 看 `serve_xray.log` 里有没有被路由到 `geoip:private` / `geoip:cn` 的连接。或者临时把一个国内域名（如 `www.baidu.com`）加进黑名单，再 curl 看延迟变化（走代理会变慢）。

**Q: Flask 没装也能跑 serve 吗？**
A: 可以。`--serve-ui 8765` 不传就不启动 Web UI，Flask 非必需依赖。

---

## 技术栈

- **Python 3.12+**
- **Xray-core 26.x** — 代理核心
- **PyYAML** — 解析 clash 格式订阅
- **requests** — 拉取在线订阅
- **Flask**（可选）— Web UI

## License

本项目采用 [MIT License](LICENSE) 开源。

Xray-core 及其 geoip/geosite.dat 遵循各自项目的开源协议（Xray-core 为 MPL-2.0），
本仓库不修改、不重新分发其源码，仅按需下载二进制使用。
