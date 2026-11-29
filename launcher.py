# -*- coding: utf-8 -*-
"""图形启动器：双击启动，窗口里点选操作，无需命令行参数。

依赖：Python 自带 tkinter（无需 pip 安装）。
proxy_sync.py 的所有功能都通过本窗口的按钮触发，配置写入 launcher_config.json。
"""
from __future__ import annotations

import json
import os
import platform
import queue
import sys
import threading
import time
import webbrowser
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

import proxy_sync as ps  # noqa: E402

CONFIG_FILE = BASE_DIR / "launcher_config.json"

# 日志框最多保留的行数；超出后按先进先出删除最旧的行，避免长时间运行内存膨胀
MAX_LOG_LINES = 2000

SOURCE_CHOICES = (
    ("自动（GitHub 优先，失败切换）", "auto"),
    ("仅 GitHub", "github"),
    ("仅免费节点（freeclashnode）", "daily"),
)


def source_label(code: str) -> str:
    for label, value in SOURCE_CHOICES:
        if value == code:
            return label
    return SOURCE_CHOICES[0][0]


def source_code(label: str) -> str:
    for text, value in SOURCE_CHOICES:
        if text == label:
            return value
    return "auto"

DEFAULT_CONFIG: dict = {
    "sub_urls": "",          # 每行一个订阅地址
    "sub_files": "",         # 本地订阅文件，多个用 | 分隔
    "out_dir": "output",
    "socks_port": 1080,
    "http_port": 7890,
    "ui_port": 8765,
    "system_proxy": True,    # 启动时自动开系统代理
    "enable_ui": True,       # 启动时同时开 Web 管理面板
    "skip_proxy_test": False,  # 快速模式：只 TCP 粗筛
    "source_mode": "auto",    # 默认订阅源：auto / github / daily
}


def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            cfg.update(json.loads(CONFIG_FILE.read_text(encoding="utf-8")))
        except Exception:
            pass
    return cfg


def save_config(cfg: dict) -> None:
    CONFIG_FILE.write_text(
        json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8"
    )


class _LogRedirector:
    """把 print/log 输出重定向到队列，供 GUI 主线程轮询显示。"""

    def __init__(self, q: "queue.Queue[str]"):
        self.q = q

    def write(self, text: str) -> None:
        if text:
            self.q.put(text)

    def flush(self) -> None:
        pass


class LauncherApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.cfg = load_config()
        self.log_queue: "queue.Queue[str]" = queue.Queue()
        # 后台线程 → 主线程的 UI 事件队列（tkinter 只能在主线程调用）
        self.events: "queue.Queue[tuple]" = queue.Queue()
        self._running = False
        self._run_label = ""
        self._run_started = 0.0
        self._next_beat = 0.0
        self._webui_thread: threading.Thread | None = None
        self._tray = None
        self._tray_available = False
        self._log_selecting = False

        root.title("代理服务面板")
        root.geometry("860x680")
        root.minsize(720, 560)
        self._build_ui()
        self._poll_log()
        # 关闭窗口 → 最小化到系统托盘（托盘不可用时退回询问逻辑）
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        # 初始化系统托盘（右键菜单里提供真正的退出）
        self._init_tray()
        # 启动时先显示一次状态
        self.root.after(300, self._action_status)
        # 启动自愈：检查系统代理是否残留（指向本工具端口但服务已不在）
        self.root.after(1500, self._selfheal_check)

    # ---------------- UI 构建 ----------------
    def _build_ui(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Accent.TButton", font=("Microsoft YaHei UI", 10, "bold"))

        pad = {"padx": 8, "pady": 4}

        # 顶部配置区
        cfg_frame = ttk.LabelFrame(self.root, text="配置（修改后点“保存设置”生效）")
        cfg_frame.pack(fill="x", padx=10, pady=8)

        ttk.Label(cfg_frame, text="订阅地址（每行一个）：").grid(row=0, column=0, sticky="nw", **pad)
        self.txt_urls = tk.Text(cfg_frame, height=3, width=52, font=("Consolas", 10))
        self.txt_urls.grid(row=0, column=1, columnspan=2, sticky="we", **pad)
        self.txt_urls.insert("1.0", self.cfg.get("sub_urls", ""))

        ttk.Label(cfg_frame, text="本地订阅文件：").grid(row=1, column=0, sticky="w", **pad)
        self.var_files = tk.StringVar(value=self.cfg.get("sub_files", ""))
        ttk.Entry(cfg_frame, textvariable=self.var_files, width=42).grid(row=1, column=1, sticky="we", **pad)
        ttk.Button(cfg_frame, text="浏览…", command=self._pick_files).grid(row=1, column=2, **pad)

        ttk.Label(cfg_frame, text="输出目录：").grid(row=2, column=0, sticky="w", **pad)
        self.var_outdir = tk.StringVar(value=self.cfg.get("out_dir", "output"))
        ttk.Entry(cfg_frame, textvariable=self.var_outdir, width=42).grid(row=2, column=1, sticky="we", **pad)
        ttk.Button(cfg_frame, text="浏览…", command=self._pick_outdir).grid(row=2, column=2, **pad)

        ttk.Label(cfg_frame, text="默认订阅源：").grid(row=3, column=0, sticky="w", **pad)
        self.var_source = tk.StringVar(value=source_label(str(self.cfg.get("source_mode", "auto"))))
        ttk.Combobox(
            cfg_frame,
            textvariable=self.var_source,
            values=[label for label, _ in SOURCE_CHOICES],
            state="readonly",
            width=34,
        ).grid(row=3, column=1, sticky="w", **pad)
        ttk.Label(cfg_frame, text="（订阅地址为空时生效）", foreground="#888").grid(
            row=3, column=2, sticky="w", **pad
        )

        port_frame = ttk.Frame(cfg_frame)
        port_frame.grid(row=4, column=0, columnspan=3, sticky="w", **pad)
        ttk.Label(port_frame, text="SOCKS 端口：").pack(side="left")
        self.var_socks = tk.StringVar(value=str(self.cfg.get("socks_port", 1080)))
        ttk.Entry(port_frame, textvariable=self.var_socks, width=7).pack(side="left", padx=(0, 12))
        ttk.Label(port_frame, text="HTTP 端口：").pack(side="left")
        self.var_http = tk.StringVar(value=str(self.cfg.get("http_port", 7890)))
        ttk.Entry(port_frame, textvariable=self.var_http, width=7).pack(side="left", padx=(0, 12))
        ttk.Label(port_frame, text="Web 面板端口：").pack(side="left")
        self.var_ui = tk.StringVar(value=str(self.cfg.get("ui_port", 8765)))
        ttk.Entry(port_frame, textvariable=self.var_ui, width=7).pack(side="left")

        self.var_sys = tk.BooleanVar(value=bool(self.cfg.get("system_proxy", True)))
        self.var_ui_on = tk.BooleanVar(value=bool(self.cfg.get("enable_ui", True)))
        self.var_fast = tk.BooleanVar(value=bool(self.cfg.get("skip_proxy_test", False)))
        chk_frame = ttk.Frame(cfg_frame)
        chk_frame.grid(row=5, column=0, columnspan=3, sticky="w", **pad)
        ttk.Checkbutton(chk_frame, text="启动时自动开启系统代理（停止时自动还原）", variable=self.var_sys).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(chk_frame, text="同时启动 Web 管理面板", variable=self.var_ui_on).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(chk_frame, text="快速模式（仅 TCP 粗筛，不测真实延迟）", variable=self.var_fast).pack(side="left")

        cfg_frame.columnconfigure(1, weight=1)

        # 操作按钮区
        act_frame = ttk.LabelFrame(self.root, text="操作（点击按钮执行）")
        act_frame.pack(fill="x", padx=10, pady=4)
        self.buttons: dict[str, ttk.Button] = {}
        actions = [
            ("抓取筛选", "1. 抓取订阅并筛选可用节点", self._action_fetch),
            ("一键启动", "2. 一键启动代理（筛选+启动+系统代理+Web面板）", self._action_start),
            ("停止", "3. 停止代理服务（自动还原系统代理）", self._action_stop),
            ("系统代理", "4. 开/关 系统代理（对已运行实例即时生效）", self._action_system_proxy),
            ("状态", "5. 查看服务状态", self._action_status),
            ("重载", "6. 重载代理配置", self._action_reload),
            ("打开面板", "7. 浏览器打开 Web 管理面板", self._action_open_ui),
            ("打开文件夹", "8. 打开输出文件夹", self._action_open_folder),
        ]
        for i, (key, text, cmd) in enumerate(actions):
            r, c = divmod(i, 2)
            b = ttk.Button(act_frame, text=text, command=cmd, style="Accent.TButton" if key in ("一键启动",) else "")
            b.grid(row=r, column=c, sticky="we", padx=6, pady=5)
            self.buttons[key] = b
        ttk.Button(act_frame, text="💾 保存当前设置", command=self._action_save).grid(
            row=(len(actions) + 1) // 2, column=0, columnspan=2, sticky="we", padx=6, pady=5
        )
        act_frame.columnconfigure(0, weight=1)
        act_frame.columnconfigure(1, weight=1)

        # 状态行
        self.var_status = tk.StringVar(value="就绪")
        ttk.Label(self.root, textvariable=self.var_status, foreground="#1a73e8").pack(anchor="w", padx=12)

        # 日志区
        log_frame = ttk.LabelFrame(self.root, text="运行日志")
        log_frame.pack(fill="both", expand=True, padx=10, pady=8)
        log_head = ttk.Frame(log_frame)
        log_head.pack(side="top", fill="x")
        self.var_loginfo = tk.StringVar(value=f"最多保留 {MAX_LOG_LINES} 行（先进先出）")
        ttk.Label(log_head, textvariable=self.var_loginfo, foreground="#888").pack(side="left", padx=4)
        ttk.Button(log_head, text="清空日志", command=self._clear_log).pack(side="right", padx=4)
        ttk.Button(log_head, text="复制日志", command=self._copy_log_all).pack(side="right", padx=4)
        self.txt_log = tk.Text(log_frame, height=14, font=("Consolas", 9), state="disabled", bg="#1e1e1e", fg="#d4d4d4")
        self.txt_log.pack(side="left", fill="both", expand=True)
        # 只读但允许鼠标选中/复制：按下时临时切到 normal，松开后延迟恢复 disabled。
        # （disabled 的 Text 在 Tk 里选不中文字，导致日志里的下载地址无法复制）
        self.txt_log.bind("<Button-1>", self._log_select_begin)
        self.txt_log.bind("<ButtonRelease-1>", self._log_select_end)
        self._log_menu = tk.Menu(self.root, tearoff=0)
        self._log_menu.add_command(label="复制选中", command=self._copy_log_selection)
        self._log_menu.add_command(label="复制全部日志", command=self._copy_log_all)
        self._log_menu.add_separator()
        self._log_menu.add_command(label="清空日志", command=self._clear_log)
        for seq in ("<Button-3>", "<Button-2>", "<Control-Button-1>"):
            self.txt_log.bind(seq, self._show_log_menu)
        sb = ttk.Scrollbar(log_frame, command=self.txt_log.yview)
        sb.pack(side="right", fill="y")
        self.txt_log.config(yscrollcommand=sb.set)

    # ---------------- 配置读写 ----------------
    def _collect_config(self) -> dict:
        return {
            "sub_urls": self.txt_urls.get("1.0", "end").strip(),
            "sub_files": self.var_files.get().strip(),
            "out_dir": self.var_outdir.get().strip() or "output",
            "socks_port": int(self.var_socks.get() or 1080),
            "http_port": int(self.var_http.get() or 7890),
            "ui_port": int(self.var_ui.get() or 8765),
            "system_proxy": self.var_sys.get(),
            "enable_ui": self.var_ui_on.get(),
            "skip_proxy_test": self.var_fast.get(),
            "source_mode": source_code(self.var_source.get()),
        }

    def _pick_files(self) -> None:
        path = filedialog.askopenfilename(title="选择订阅文件", filetypes=[("所有文件", "*.*")])
        if path:
            cur = self.var_files.get().strip()
            self.var_files.set((cur + "|" + path).strip("|"))

    def _pick_outdir(self) -> None:
        path = filedialog.askdirectory(title="选择输出目录")
        if path:
            self.var_outdir.set(path)

    def _action_save(self) -> None:
        try:
            self.cfg = self._collect_config()
            save_config(self.cfg)
            messagebox.showinfo("已保存", f"设置已保存到：\n{CONFIG_FILE}")
        except Exception as exc:
            messagebox.showerror("保存失败", str(exc))

    # ---------------- 日志显示 ----------------
    def _append_log(self, text: str) -> None:
        self.txt_log.config(state="normal")
        self.txt_log.insert("end", text)
        # 超过上限按先进先出删除最旧的行，避免长时间运行内存/卡顿
        try:
            total = int(self.txt_log.index("end-1c").split(".")[0])
        except (ValueError, tk.TclError):
            total = 0
        if total > MAX_LOG_LINES:
            self.txt_log.delete("1.0", f"{total - MAX_LOG_LINES + 1}.0")
            total = MAX_LOG_LINES
        self.txt_log.see("end")
        # 用户正在拖选日志时保持 normal，否则 selection 会被打断
        if not self._log_selecting:
            self.txt_log.config(state="disabled")
        if total:
            self.var_loginfo.set(f"已显示 {total} 行（上限 {MAX_LOG_LINES}，先进先出）")

    def _clear_log(self) -> None:
        self.txt_log.config(state="normal")
        self.txt_log.delete("1.0", "end")
        self.txt_log.config(state="disabled")
        self.var_loginfo.set(f"最多保留 {MAX_LOG_LINES} 行（先进先出）")

    # ---------------- 日志复制 ----------------
    def _log_select_begin(self, _event=None) -> None:
        self._log_selecting = True
        self.txt_log.config(state="normal")

    def _log_select_end(self, _event=None) -> None:
        self._log_selecting = False
        # 延迟恢复只读：让松开鼠标后的 Cmd/Ctrl+C 仍能命中选中内容
        self.root.after(300, self._log_restore_readonly)

    def _log_restore_readonly(self) -> None:
        if not self._log_selecting:
            self.txt_log.config(state="disabled")

    def _show_log_menu(self, event) -> str:
        try:
            self._log_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._log_menu.grab_release()
        return "break"

    def _set_clipboard(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

    def _copy_log_selection(self) -> None:
        try:
            text = self.txt_log.get("sel.first", "sel.last")
        except tk.TclError:
            text = ""
        if not text:
            self.var_status.set("请先用鼠标选中要复制的日志文本")
            return
        self._set_clipboard(text)
        self.var_status.set(f"已复制 {len(text)} 个字符")

    def _copy_log_all(self) -> None:
        text = self.txt_log.get("1.0", "end-1c")
        self._set_clipboard(text)
        self.var_status.set(f"已复制全部日志（{len(text.splitlines())} 行）")

    def _poll_log(self) -> None:
        chunks: list[str] = []
        try:
            while True:
                chunks.append(self.log_queue.get_nowait())
        except queue.Empty:
            pass
        if chunks:
            self._append_log("".join(chunks))
        # 处理后台线程投递的 UI 事件（状态栏、弹窗、恢复按钮、托盘菜单）
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "status":
                    self.var_status.set(payload)
                elif kind == "error":
                    label, exc = payload
                    messagebox.showerror(f"{label} 失败", str(exc))
                elif kind == "enable_buttons":
                    self._set_buttons_state("normal")
                elif kind == "tray_show":
                    self._restore_window()
                elif kind == "tray_open_ui":
                    self._restore_window()
                    self._action_open_ui()
                elif kind == "tray_exit_stop":
                    self._tray_exit(stop_proxy=True)
                elif kind == "tray_exit_keep":
                    self._tray_exit(stop_proxy=False)
        except queue.Empty:
            pass
        self.root.after(120, self._poll_log)

    def _log(self, msg: str) -> None:
        self.log_queue.put(msg + "\n")

    # ---------------- 后台执行 ----------------
    def _run(self, label: str, target) -> None:
        if self._running:
            messagebox.showwarning("请稍候", "已有任务正在执行，请等待完成。")
            return
        self._running = True
        self._run_label = label
        self._run_started = time.time()
        self._next_beat = 2.0
        self._set_buttons_state("disabled")
        self.var_status.set(f"⏳ {label} 中… 已用 0s")
        self._log(f"\n===== {label}  开始于 {time.strftime('%H:%M:%S')} =====")
        self._log("正在执行，请稍候…（下方持续输出进度，按钮变灰属正常，不是卡死）")

        def worker():
            redirector = _LogRedirector(self.log_queue)
            old_stdout, old_stderr = sys.stdout, sys.stderr
            sys.stdout = redirector
            sys.stderr = redirector
            t0 = time.time()
            try:
                target()
                elapsed = time.time() - t0
                self.log_queue.put(f"\n[完成] {label}，用时 {elapsed:.1f}s\n")
                self.events.put(("status", f"✅ {label} 完成（{elapsed:.1f}s）"))
            except Exception as exc:
                elapsed = time.time() - t0
                self.log_queue.put(f"\n[失败] {label}: {exc}（用时 {elapsed:.1f}s）\n")
                self.events.put(("error", (label, exc)))
                self.events.put(("status", f"❌ {label} 失败（{elapsed:.1f}s）"))
            finally:
                sys.stdout, sys.stderr = old_stdout, old_stderr
                self._running = False
                self.events.put(("enable_buttons", None))

        threading.Thread(target=worker, daemon=True).start()
        self.root.after(200, self._tick)

    def _tick(self) -> None:
        """任务运行期间刷新状态栏的已用时间，并每 3 秒打一条心跳日志。"""
        if not self._running:
            return
        elapsed = time.time() - self._run_started
        self.var_status.set(f"⏳ {self._run_label} 中… 已用 {elapsed:.0f}s")
        if elapsed >= self._next_beat:
            self._log(f"  …仍在运行「{self._run_label}」（已用 {elapsed:.0f}s）")
            self._next_beat = elapsed + 4
        self.root.after(250, self._tick)

    def _set_buttons_state(self, state: str) -> None:
        for b in self.buttons.values():
            b.config(state=state)

    # ---------------- 系统托盘 ----------------
    def _init_tray(self) -> None:
        """按平台初始化：Windows 用 pystray 托盘；macOS 用原生菜单栏 + Dock。"""
        sysname = platform.system()
        if sysname == "Darwin":
            self._init_macos_menu()
            return
        if sysname != "Windows":
            self._tray_available = False
            self._log("[托盘] 当前平台不使用系统托盘。")
            return
        try:
            import pystray
            from PIL import Image, ImageDraw
        except Exception as exc:
            self._tray = None
            self._tray_available = False
            self._log(f"[托盘] 不可用（{exc}），关闭窗口将询问是否退出。")
            return
        try:
            image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
            draw = ImageDraw.Draw(image)
            draw.ellipse((4, 4, 60, 60), fill=(45, 120, 220, 255))
            draw.ellipse((22, 22, 42, 42), fill=(255, 255, 255, 255))
            menu = pystray.Menu(
                pystray.MenuItem(
                    "显示主窗口",
                    lambda: self.events.put(("tray_show", None)),
                    default=True,
                ),
                pystray.MenuItem(
                    "打开 Web 面板",
                    lambda: self.events.put(("tray_open_ui", None)),
                ),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem(
                    "停止代理并退出",
                    lambda: self.events.put(("tray_exit_stop", None)),
                ),
                pystray.MenuItem(
                    "退出（代理继续运行）",
                    lambda: self.events.put(("tray_exit_keep", None)),
                ),
            )
            icon = pystray.Icon("freeproxysync", image, "代理服务面板", menu)
            self._tray = icon
            self._tray_available = True
            threading.Thread(target=icon.run, daemon=True, name="tray").start()
            self._log("[托盘] 已启用：关闭窗口会最小化到系统托盘，右键托盘图标可退出。")
        except Exception as exc:
            self._tray = None
            self._tray_available = False
            self._log(f"[托盘] 初始化失败（{exc}），关闭窗口将询问是否退出。")

    def _init_macos_menu(self) -> None:
        """macOS：顶部菜单栏加「代理」菜单，用 Dock 最小化代替系统托盘。"""
        try:
            menubar = tk.Menu(self.root)
            proxy_menu = tk.Menu(menubar, tearoff=0)
            proxy_menu.add_command(label="显示主窗口", command=self._restore_window)
            proxy_menu.add_command(label="打开 Web 面板", command=self._action_open_ui)
            proxy_menu.add_separator()
            proxy_menu.add_command(label="停止代理并退出", command=lambda: self._tray_exit(True))
            proxy_menu.add_command(label="退出（代理继续运行）", command=lambda: self._tray_exit(False))
            menubar.add_cascade(label="代理", menu=proxy_menu)
            self.root.config(menu=menubar)
            # 点击 Dock 图标恢复窗口；Cmd+Q 走确认退出
            self.root.createcommand("tk::mac::ReopenApplication", self._restore_window)
            self.root.createcommand("tk::mac::Quit", self._quit_dialog)
            self._tray_available = True
            self._log("[托盘] macOS 菜单栏已启用：关闭窗口会最小化到 Dock。")
        except Exception as exc:
            self._tray_available = False
            self._log(f"[托盘] macOS 菜单栏初始化失败（{exc}），关闭窗口将询问是否退出。")

    def _restore_window(self) -> None:
        try:
            self.root.deiconify()
            self.root.lift()
            self.root.focus_force()
        except Exception:
            pass

    def _tray_exit(self, stop_proxy: bool) -> None:
        """从托盘菜单执行真正的退出。"""
        if self._running:
            messagebox.showwarning("任务进行中", "有任务正在执行，请等待完成后再退出。")
            self._restore_window()
            return
        if stop_proxy:
            self.var_status.set("正在停止代理并还原系统代理…")
            try:
                self.root.update_idletasks()
            except Exception:
                pass
            try:
                ps.stop_local_proxy(Path(self._collect_config()["out_dir"]))
            except Exception as exc:
                messagebox.showerror("停止失败", str(exc))
                return
        if self._tray is not None:
            try:
                self._tray.stop()
            except Exception:
                pass
            self._tray = None
        self.root.destroy()

    def _serve_running(self) -> bool:
        """代理服务是否在运行：状态文件优先，其次看端口是否被 xray 占用。"""
        cfg = self._collect_config()
        status = ps._load_status(Path(cfg["out_dir"]))
        if status:
            pid = status.get("pid")
            if pid and ps._is_process_alive(pid):
                return True
        try:
            port = int(cfg["socks_port"])
        except (TypeError, ValueError):
            return False
        owner = ps._port_owner_pid("127.0.0.1", port)
        return bool(owner and "xray" in (ps._pid_process_name(owner) or ""))

    def _selfheal_check(self) -> None:
        """启动自愈：系统代理指向本工具端口、但代理服务没运行 → 提示关闭系统代理。"""
        if self._running:
            self.root.after(1500, self._selfheal_check)
            return
        try:
            cur = ps.get_system_proxy()
        except Exception as exc:
            self._log(f"[自愈] 读取系统代理失败: {exc}")
            return
        if not cur.get("enabled"):
            return
        server = cur.get("server") or ""
        cfg = self._collect_config()
        ports = [str(cfg.get("socks_port")), str(cfg.get("http_port"))]
        # 只有当系统代理确实指向本工具的端口时才处理，避免动到别的代理软件
        if not any(p and p != "None" and f":{p}" in server for p in ports):
            return
        if self._serve_running():
            return
        if messagebox.askyesno(
            "检测到残留的系统代理",
            f"系统代理已开启并指向 {server}，\n但代理服务当前并未运行。\n\n"
            "这会导致浏览器无法上网。\n是否立即关闭系统代理（恢复直连）？",
        ):
            if ps.set_system_proxy(False):
                self._log("[自愈] 已关闭残留的系统代理，恢复直连。")
            else:
                self._log("[自愈] 关闭系统代理失败，请手动到系统设置中关闭。")
        else:
            self._log("[自愈] 已保留当前系统代理（浏览器可能无法上网）。")

    # ---------------- 关闭窗口 ----------------
    def _on_close(self) -> None:
        """关闭窗口 → 最小化到 Dock（macOS）/ 系统托盘（Windows）；否则询问退出。"""
        if self._running:
            messagebox.showwarning("任务进行中", "有任务正在执行，请等待完成后再关闭。")
            return
        if platform.system() == "Darwin":
            self.root.iconify()
            self._log("[托盘] 已最小化到 Dock；点击 Dock 图标或菜单栏「代理」可恢复。")
            return
        if self._tray_available:
            self.root.withdraw()
            self._log("[托盘] 已最小化到系统托盘；双击托盘图标可恢复窗口，右键可退出。")
            return
        out_dir = Path(self._collect_config()["out_dir"])
        running = self._serve_running()
        if not running:
            self.root.destroy()
            return
        choice = messagebox.askyesnocancel(
            "关闭启动器",
            "代理服务仍在后台运行。请选择：\n\n"
            "『是』：停止代理并退出（会还原系统代理）\n"
            "『否』：仅关闭窗口，代理继续在后台运行\n"
            "『取消』：不关闭",
        )
        if choice is None:
            return
        if choice:
            self.var_status.set("正在停止代理并还原系统代理…")
            try:
                self.root.update_idletasks()
            except Exception:
                pass
            try:
                ps.stop_local_proxy(out_dir)  # 默认会还原系统代理
            except Exception as exc:
                messagebox.showerror("停止失败", str(exc))
                return
        self.root.destroy()

    def _quit_dialog(self) -> None:
        """macOS 的 Cmd+Q / 菜单退出：先确认是否停止代理再退出。"""
        if self._running:
            messagebox.showwarning("任务进行中", "有任务正在执行，请等待完成后再退出。")
            self._restore_window()
            return
        self._restore_window()
        if not self._serve_running():
            self._tray_exit(stop_proxy=False)
            return
        choice = messagebox.askyesnocancel(
            "退出",
            "代理服务仍在后台运行。请选择：\n\n"
            "『是』：停止代理并退出（会还原系统代理）\n"
            "『否』：退出，代理继续在后台运行\n"
            "『取消』：不退出",
        )
        if choice is None:
            return
        self._tray_exit(stop_proxy=bool(choice))

    # ---------------- 各操作 ----------------
    def _build_fetch_argv(self, with_serve: bool = False) -> list[str]:
        cfg = self._collect_config()
        argv: list[str] = []
        for url in cfg["sub_urls"].splitlines():
            url = url.strip()
            if url:
                argv += ["-u", url]
        for f in cfg["sub_files"].split("|"):
            f = f.strip()
            if f and Path(f).exists():
                argv += ["-f", f]
        argv += ["-o", cfg["out_dir"], "--source", cfg["source_mode"]]
        if cfg["skip_proxy_test"]:
            argv.append("--skip-proxy-test")
        if with_serve:
            argv += [
                "--serve",
                "--serve-socks", str(cfg["socks_port"]),
                "--serve-http", str(cfg["http_port"]),
                "--serve-host", "127.0.0.1",
                "--serve-force",
            ]
            if cfg["system_proxy"]:
                argv.append("--serve-system-proxy")
        return argv

    def _action_fetch(self) -> None:
        argv = self._build_fetch_argv(with_serve=False)
        if not argv:
            self._log("未配置订阅地址或文件，无需执行。")
            return

        def do():
            self._log("→ 抓取订阅并逐个检测节点…")
            ps.main(argv)
        self._run("抓取筛选", do)

    def _action_start(self) -> None:
        cfg = self._collect_config()
        argv = self._build_fetch_argv(with_serve=True)

        def do():
            self._log("→ 步骤1/2：抓取订阅、筛选可用节点并启动本地代理…")
            code = ps.main(argv)
            if code == 0 and cfg["enable_ui"]:
                self._log("→ 步骤2/2：启动 Web 管理面板…")
                self._start_webui(cfg)
            elif code != 0:
                self._log(f"→ 代理启动未成功（返回码 {code}）")
        self._run("一键启动", do)

    def _webui_worker(self, cfg: dict) -> None:
        try:
            ps.run_webui(Path(cfg["out_dir"]), port=cfg["ui_port"])
        except Exception as e:
            self._log(f"[WebUI 异常] {e}")

    def _start_webui(self, cfg: dict) -> None:
        host = "127.0.0.1"
        port = int(cfg["ui_port"])
        url = f"http://{host}:{port}/"
        # 端口已被监听：说明已有 webui（本进程或其它进程）在跑，直接复用
        if not ps._is_port_free(host, port):
            self._log(f"Web 管理面板已在运行（端口 {port} 已监听），直接打开。")
            webbrowser.open(url)
            return
        # 本进程的 webui 线程已在跑
        if self._webui_thread and self._webui_thread.is_alive():
            self._log("Web 管理面板已在运行。")
            webbrowser.open(url)
            return
        self._log(f"正在启动 Web 管理面板（端口 {port}）…")
        self._webui_thread = threading.Thread(
            target=self._webui_worker, args=(cfg,), daemon=True
        )
        self._webui_thread.start()
        # 等待端口真正就绪（最多 5 秒），避免日志显示已启动但实际没起来
        for _ in range(25):
            time.sleep(0.2)
            if not ps._is_port_free(host, port):
                self._log(f"Web 管理面板已启动: {url}")
                webbrowser.open(url)
                return
        self._log(
            f"Web 管理面板启动失败：端口 {port} 未就绪。"
            "请查看上方日志中的 [WebUI 异常]（通常是端口被占用或 Flask 未安装）。"
        )

    def _action_stop(self) -> None:
        cfg = self._collect_config()

        def do():
            self._log("→ 正在停止代理服务（并还原系统代理）…")
            ps.main(["--serve-stop", "-o", cfg["out_dir"]])
        self._run("停止代理", do)

    def _action_system_proxy(self) -> None:
        cfg = self._collect_config()
        status = ps._load_status(Path(cfg["out_dir"]))
        if not status:
            messagebox.showinfo("提示", "请先启动代理服务，再开关系统代理。")
            return
        # 切换：当前已开启则关闭，否则开启（对已运行实例即时生效，不重启 xray）
        target = not ps.get_system_proxy().get("enabled", False)

        def do():
            res = ps.apply_system_proxy(Path(cfg["out_dir"]), target)
            st = res.get("state", {})
            if res.get("ok"):
                print(
                    f"系统代理已{'开启' if target else '关闭'}："
                    f"ProxyEnable={st.get('enabled')}, "
                    f"ProxyServer={st.get('server') or '(空)'}"
                )
                if target:
                    print("  浏览器/系统流量现在会走 127.0.0.1:7890（HTTP）/ :1080（SOCKS）")
                else:
                    print("  已还原系统代理到开启前状态")
            else:
                print(f"系统代理操作失败：{res.get('error', '未知错误')}")

        self._run("系统代理", do)

    def _action_status(self) -> None:
        cfg = self._collect_config()

        def do():
            self._log("→ 读取服务运行状态…")
            ps.main(["--serve-status", "-o", cfg["out_dir"]])
        self._run("查看状态", do)

    def _action_reload(self) -> None:
        cfg = self._collect_config()

        def do():
            self._log("→ 正在重载配置（重启 Xray：等待旧进程退出并重新监听端口）…")
            ok = ps.reload_local_proxy(Path(cfg["out_dir"]))
            print("重载成功" if ok else "重载失败：请先启动代理服务")
        self._run("重载配置", do)

    def _action_open_ui(self) -> None:
        cfg = self._collect_config()
        # 若 serve 未运行，提示先启动（webui 脱离 serve 启动意义不大）
        status = ps._load_status(Path(cfg["out_dir"]))
        if not status:
            if not messagebox.askyesno("未运行", "代理服务未运行，是否先一键启动？"):
                return
            self._action_start()
            return
        # serve 在运行：确保 webui 已启动（未启动则自动拉起），再打开浏览器
        self._start_webui(cfg)

    def _action_open_folder(self) -> None:
        cfg = self._collect_config()
        out = (BASE_DIR / cfg["out_dir"]).resolve()
        out.mkdir(parents=True, exist_ok=True)
        try:
            os.startfile(str(out))  # type: ignore[attr-defined]
        except Exception as exc:
            messagebox.showerror("打开失败", str(exc))


_INSTANCE_MUTEX = None  # Windows 互斥体句柄，进程退出时由系统释放
_INSTANCE_LOCK = None   # POSIX 文件锁句柄，须保持引用


def _acquire_single_instance() -> bool:
    """保证只运行一个启动器：Windows 用命名互斥体，macOS/Linux 用文件锁。"""
    global _INSTANCE_MUTEX, _INSTANCE_LOCK
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        handle = kernel32.CreateMutexW(None, False, "Local\\FreeProxySyncLauncher")
        if not handle:
            return True
        if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(ctypes.c_void_p(handle))
            return False
        _INSTANCE_MUTEX = ctypes.c_void_p(handle)
        return True

    # macOS / Linux：对用户临时目录下的锁文件加非阻塞排他锁。
    # flock 随进程退出自动释放，残留的锁文件不会造成"假占用"。
    import fcntl
    import tempfile

    lock_path = Path(tempfile.gettempdir()) / f"freeproxysync-launcher-{os.getuid()}.lock"
    try:
        handle = open(lock_path, "a+")
    except OSError:
        return True
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return False
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()))
    handle.flush()
    _INSTANCE_LOCK = handle
    return True


def _show_already_running() -> None:
    msg = (
        "检测到已有一个启动器实例在运行。\n"
        "如果窗口已最小化，请从任务栏/Dock 或系统托盘恢复。"
    )
    if os.name == "nt":
        try:
            from ctypes import windll
            windll.user32.MessageBoxW(0, msg, "FreeProxySync", 0x30)
            return
        except Exception:
            pass
    try:
        root = tk.Tk()
        root.withdraw()
        messagebox.showwarning("FreeProxySync", msg)
        root.destroy()
    except Exception:
        pass


def main() -> int:
    if not _acquire_single_instance():
        _show_already_running()
        return 1
    root = tk.Tk()
    try:
        # Windows 高 DPI 适配
        from ctypes import windll
        windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    LauncherApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        import traceback
        err = traceback.format_exc()
        # pythonw 无控制台：写崩溃日志 + 弹窗
        try:
            (BASE_DIR / "launcher_crash.log").write_text(err, encoding="utf-8")
        except Exception:
            pass
        try:
            messagebox.showerror("启动失败", f"{exc}\n\n详见 launcher_crash.log")
        except Exception:
            pass
        raise
