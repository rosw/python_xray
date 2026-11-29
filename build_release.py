# -*- coding: utf-8 -*-
"""按平台打包干净的发布 zip。

只收集发布必需文件，自动排除 .venv / output / __pycache__ / launcher_config.json 等
运行时生成物（其中 output 与 launcher_config.json 可能包含订阅凭据，绝不能打包）。

用法：
    python build_release.py                          # 打包 windows / macos / linux
    python build_release.py --version 1.2.0
    python build_release.py --targets windows,linux
    python build_release.py --out release            # 自定义输出目录
    python build_release.py --list                   # 只查看会打包哪些文件
"""
from __future__ import annotations

import argparse
import hashlib
import zipfile
from pathlib import Path

DEFAULT_VERSION = "1.0.0"
ROOT = Path(__file__).resolve().parent

# 各平台共用的源码与文档
COMMON_FILES = ["proxy_sync.py", "README.md", "LICENSE"]

# Xray 资源（与可执行文件同目录，geo 数据用于国内直连分流）
BIN_ASSETS = ["geoip.dat", "geosite.dat", "LICENSE"]

TARGETS = {
    "windows": {
        "files": ["launcher.py", "启动代理.cmd", "初始化环境.cmd"],
        "xray_candidates": ["xray.exe", "xray-windows-amd64.exe", "xray-windows-arm64.exe"],
        "xray_arcname": "bin/xray.exe",
        "posix": False,
    },
    "macos": {
        "files": ["launcher.py", "启动代理.command", "初始化环境.command", "macOS-首次运行说明.txt"],
        "xray_candidates": ["xray", "xray-darwin-arm64", "xray-darwin-amd64"],
        "xray_arcname": "bin/xray",
        "posix": True,
    },
    "linux": {
        "files": ["proxy.sh", "初始化环境.sh"],
        "xray_candidates": ["xray", "xray-linux-amd64", "xray-linux-arm64"],
        "xray_arcname": "bin/xray",
        "posix": True,
    },
}

# 固定时间戳，保证多次打包内容一致
ZIP_DATE = (2020, 1, 1, 0, 0, 0)


def _add(zf: zipfile.ZipFile, src: Path, arcname: str, executable: bool = False) -> None:
    """写入文件，并为 POSIX 目标保留可执行权限（解压后 .sh/.command/xray 可直接运行）。"""
    info = zipfile.ZipInfo(arcname, ZIP_DATE)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix，便于记录权限
    info.external_attr = (0o100755 if executable else 0o100644) << 16
    zf.writestr(info, src.read_bytes())


def _resolve_xray(target: str) -> Path | None:
    for name in TARGETS[target]["xray_candidates"]:
        p = ROOT / "bin" / name
        if p.is_file():
            return p
    return None


def _plan(target: str) -> tuple[list[tuple[Path, str, bool]], Path | None, list[str]]:
    """返回 (待写入文件列表, xray 源文件, 缺失提示)。"""
    cfg = TARGETS[target]
    items: list[tuple[Path, str, bool]] = []
    warnings: list[str] = []

    for name in COMMON_FILES + cfg["files"]:
        src = ROOT / name
        if not src.is_file():
            raise SystemExit(f"[错误] 缺少发布必需文件: {name}")
        executable = cfg["posix"] and name.endswith((".sh", ".command"))
        items.append((src, name, executable))

    xray = _resolve_xray(target)
    if xray is not None:
        items.append((xray, cfg["xray_arcname"], cfg["posix"]))
    else:
        warnings.append(
            f"未找到 {target} 的 Xray 可执行文件（查找: "
            f"{', '.join('bin/' + n for n in cfg['xray_candidates'])}），"
            "该包首次启动将尝试自动下载。"
        )

    for name in BIN_ASSETS:
        src = ROOT / "bin" / name
        if src.is_file():
            items.append((src, f"bin/{name}", False))
        else:
            warnings.append(f"缺少 bin/{name}（国内直连分流/合规声明需要它）。")

    return items, xray, warnings


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(target: str, version: str, out_dir: Path) -> Path:
    items, xray, warnings = _plan(target)
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"FreeProxySync-{version}-{target}.zip"

    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for src, arcname, executable in items:
            _add(zf, src, arcname, executable)

    size_mb = out.stat().st_size / 1024 / 1024
    print(f"\n[OK] {out.name}  {size_mb:.1f} MB  sha256={_sha256(out)}")
    for src, arcname, executable in items:
        note = " (来自 " + src.name + ")" if arcname.startswith("bin/xray") and src.name != arcname.split("/")[-1] else ""
        print(f"   + {arcname}{' [可执行]' if executable else ''}{note}")
    for msg in warnings:
        print(f"   ! {msg}")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="按平台打包干净的发布 zip")
    ap.add_argument("--version", default=DEFAULT_VERSION, help=f"版本号（默认 {DEFAULT_VERSION}）")
    ap.add_argument("--targets", default="windows,macos,linux", help="逗号分隔：windows,macos,linux")
    ap.add_argument("--out", default="dist", help="输出目录（默认 dist）")
    ap.add_argument("--list", action="store_true", help="只列出将打包的文件，不生成 zip")
    args = ap.parse_args()

    targets = [t.strip().lower() for t in args.targets.split(",") if t.strip()]
    unknown = [t for t in targets if t not in TARGETS]
    if unknown:
        raise SystemExit(f"[错误] 未知平台: {', '.join(unknown)}（可选: {', '.join(TARGETS)}）")

    if args.list:
        for target in targets:
            items, xray, warnings = _plan(target)
            print(f"\n=== {target} ===")
            for src, arcname, executable in items:
                print(f"   {arcname}{' [可执行]' if executable else ''}")
            for msg in warnings:
                print(f"   ! {msg}")
        return

    out_dir = (ROOT / args.out) if not Path(args.out).is_absolute() else Path(args.out)
    print(f"打包版本 {args.version} -> {out_dir}")
    for target in targets:
        build(target, args.version, out_dir)
    print(f"\n完成：共 {len(targets)} 个包，输出目录 {out_dir}")


if __name__ == "__main__":
    main()