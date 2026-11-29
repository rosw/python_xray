#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""proxy_sync.py - 代理订阅抓取 / 解析 / 有效性检测 / 输出可用列表。

流程:
  1. 抓取订阅地址(或本地文件)，自动识别 base64 编码的订阅内容;
  2. 解析 vmess / vless / trojan / ss / socks / http 链接，或先将 Clash YAML
     proxies 列表转换为上述 URI 格式;
  3. 一级检测: TCP 端口连通性粗筛(快速淘汰不可达节点);
  4. 二级检测: 调用 Xray-core 为每个节点建立本地 SOCKS 入口，
     实际访问测试地址(gstatic generate_204)验证可用性并测量延迟;
  5. 输出 output/proxies.txt、output/proxies_base64.txt、output/report.json；
     失败节点写入 output/invalid_YYYY-MM-DD.txt，当天再次运行时按配置指纹跳过。

URI 订阅仅依赖 Python 标准库；解析 Clash YAML 需要 PyYAML。
Xray-core 会在首次运行时自动下载到 bin/ 目录。

用法示例:
  python proxy_sync.py
  python proxy_sync.py -u https://example.com/sub.txt -o output
  python proxy_sync.py -f local_sub.txt --skip-tcp
  python proxy_sync.py -u https://clashnodefree.com/sub/clash.yml
  python proxy_sync.py --xray bin/xray.exe --test-timeout 10
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import copy
import hashlib
import ipaddress
import json
import locale
import os
import platform
import random
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_SUB_URL = (
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt"
)

FREECLASHNODE_BASE = "https://node.freeclashnode.com/uploads"


def default_sub_urls(day: datetime | None = None) -> list[str]:
    """freeclashnode 每日更新：{YYYY}/{MM}/{i}-{YYYYMMDD}.txt（i = 0..4）。"""
    moment = day or datetime.now()
    return [
        f"{FREECLASHNODE_BASE}/{moment:%Y}/{moment:%m}/{index}-{moment:%Y%m%d}.txt"
        for index in range(5)
    ]

# (host, port, path, use_tls) 依次尝试，任一成功即视为有效
TEST_TARGETS = (
    ("www.gstatic.com", 443, "/generate_204", True),
    ("cp.cloudflare.com", 443, "/generate_204", True),
    ("connectivitycheck.gstatic.com", 80, "/generate_204", False),
)

SUPPORTED_SCHEMES = ("vmess", "vless", "trojan", "ss", "socks", "socks5", "http")
UNSUPPORTED_HINTS = ("ssr", "hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg", "juicity")

XRAY_RELEASE_URL = "https://github.com/XTLS/Xray-core/releases/latest/download"

# GEO 分流数据（geoip.dat / geosite.dat）数据源：Loyalsoldier 维护的规则库。
# jsDelivr CDN 国内可直连；GitHub 源作为回退（走后自动镜像）。
GEO_PKG_API = "https://data.jsdelivr.com/v1/package/gh/Loyalsoldier/v2ray-rules-dat"
GEO_GH_API = "https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest"
GEO_CDN_TMPL = "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@{ver}/{name}"
GEO_GH_TMPL = (
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/{ver}/{name}"
)


try:
    from flask import Flask, jsonify, request, send_file  # noqa: F401
    _FLASK_AVAILABLE = True
except ImportError:
    _FLASK_AVAILABLE = False


# Windows 下用 pythonw 运行时没有控制台，若子进程不带此标志会弹出黑色命令行窗口
# （tasklist/netstat/taskkill/xray -test 等短命令会一闪而过）。统一用该标志隐藏。
_CREATE_NO_WINDOW = (
    getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
)


# --------------------------------------------------------------------------- #
# 基础工具
# --------------------------------------------------------------------------- #
def log(msg: str = "") -> None:
    print(msg, flush=True)


def _decode_proc(data: bytes) -> str:
    """容错解码子进程输出。

    Windows 上 tasklist/taskkill 等输出为系统默认编码（中文系统是 GBK），
    若按 UTF-8 解码会在 subprocess 内部 reader 线程抛 UnicodeDecodeError。
    这里先按系统编码解，不可解的字节用 replace 兜底，绝不抛异常。
    """
    if not data:
        return ""
    enc = locale.getpreferredencoding(False) or "utf-8"
    try:
        return data.decode(enc, errors="replace")
    except (LookupError, TypeError):
        return data.decode("utf-8", errors="replace")


def b64_decode(data: str) -> bytes:
    """解码 base64 / base64url，容忍缺失 padding。"""
    s = "".join(data.split())
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def _looks_like_clash(text: str) -> bool:
    return bool(re.search(r"(?m)^proxies\s*:", text))


def maybe_unescape_subscription(text: str) -> str:
    """订阅内容可能是 base64，解码后若是 URI 列表或 Clash YAML 则采用。"""
    if "://" in text or _looks_like_clash(text):
        return text
    try:
        decoded = b64_decode(text).decode("utf-8", "replace")
    except Exception:
        return text
    return decoded if "://" in decoded or _looks_like_clash(decoded) else text


def split_host_port(value: str) -> tuple[str, int]:
    value = value.strip().rstrip("/")
    if value.startswith("["):  # IPv6: [::1]:443
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":")
        return host, _to_int(port)
    if value.count(":") > 1:  # 裸 IPv6，无端口
        return value, 0
    host, _, port = value.rpartition(":")
    return host, _to_int(port)


def _to_int(value, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _as_bool(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def query_dict(query: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in urllib.parse.parse_qsl(query, keep_blank_values=True):
        result[key.lower()] = value
    return result


def short_error(exc: BaseException) -> str:
    text = str(exc) or exc.__class__.__name__
    return text.replace("\n", " ")[:160]


# --------------------------------------------------------------------------- #
# 数据结构
# --------------------------------------------------------------------------- #
@dataclass
class Node:
    raw: str
    scheme: str
    host: str = ""
    port: int = 0
    name: str = ""
    outbound: dict | None = None
    parse_error: str = ""
    key: str = ""
    stage: str = "parsed"  # parsed / unsupported / tcp_dead / dead / alive
    latency: float | None = None
    detail: str = ""


@dataclass
class Summary:
    fetched: int = 0
    parsed: int = 0
    unsupported: int = 0
    invalid: int = 0
    parse_failed: int = 0
    skipped_invalid: int = 0
    tcp_checked: int = 0
    tcp_alive: int = 0
    proxy_checked: int = 0
    alive: int = 0
    protocols: dict[str, dict[str, int]] = field(default_factory=dict)

    def bump(self, scheme: str, key: str) -> None:
        bucket = self.protocols.setdefault(scheme, {"total": 0, "alive": 0})
        bucket[key] += 1


# --------------------------------------------------------------------------- #
# 链接解析 -> Xray outbound
# --------------------------------------------------------------------------- #
def _transport(
    net: str,
    host_header: str,
    path: str,
    header_type: str = "none",
    service_name: str = "",
) -> dict:
    net = (net or "tcp").lower()
    if net in ("tcp", "raw"):
        if header_type.lower() == "http":
            request = {"path": [path or "/"]}
            if host_header:
                request["headers"] = {"Host": [host_header]}
            return {"network": "tcp", "tcpSettings": {"header": {"type": "http", "request": request}}}
        return {"network": "tcp"}
    if net == "ws":
        ws: dict = {"path": path or "/"}
        if host_header:
            ws["headers"] = {"Host": host_header}
        return {"network": "ws", "wsSettings": ws}
    if net in ("h2", "http"):
        http_settings: dict = {"path": path or "/"}
        if host_header:
            http_settings["host"] = [host_header]
        return {"network": "http", "httpSettings": http_settings}
    if net == "grpc":
        return {"network": "grpc", "grpcSettings": {"serviceName": service_name or path or ""}}
    if net in ("kcp", "mkcp"):
        return {"network": "kcp", "kcpSettings": {"header": {"type": header_type or "none"}}}
    if net == "quic":
        return {
            "network": "quic",
            "quicSettings": {"security": "none", "key": "", "header": {"type": header_type or "none"}},
        }
    if net in ("xhttp", "splithttp"):
        xhttp: dict = {"path": path or "/"}
        if host_header:
            xhttp["host"] = host_header
        return {"network": "xhttp", "xhttpSettings": xhttp}
    if net == "httpupgrade":
        return {"network": "httpupgrade", "httpupgradeSettings": {"path": path or "/", "host": host_header or ""}}
    return {"network": net}


def _security(
    kind: str,
    sni: str,
    alpn: str,
    fp: str,
    pbk: str | None = None,
    sid: str | None = None,
    host_header: str = "",
    spx: str | None = None,
    allow_insecure: bool = False,
) -> dict:
    kind = (kind or "none").lower()
    if kind in ("tls", "xtls"):
        tls: dict = {}
        server_name = sni or host_header
        if server_name:
            tls["serverName"] = server_name
        if alpn:
            tls["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
        if fp:
            tls["fingerprint"] = fp
        if allow_insecure:
            tls["allowInsecure"] = True
        return {"security": "tls", "tlsSettings": tls}
    if kind == "reality":
        return {
            "security": "reality",
            "realitySettings": {
                "serverName": sni or host_header or "",
                "fingerprint": fp or "chrome",
                "publicKey": pbk or "",
                "shortId": sid or "",
                "spiderX": spx or "/",
            },
        }
    return {"security": "none"}


def _outbound_vmess(uri: str) -> tuple[dict | None, str]:
    body = uri[len("vmess://"):].split("#", 1)[0]
    try:
        data = json.loads(b64_decode(body).decode("utf-8", "replace"))
    except Exception as exc:
        return None, f"vmess 解码失败: {short_error(exc)}"

    host = str(data.get("add") or "").strip()
    port = _to_int(data.get("port"))
    uuid = str(data.get("id") or "").strip()
    if not host or not port or not uuid:
        return None, "vmess 缺少 add/port/id"

    net = str(data.get("net") or "tcp")
    host_header = str(data.get("host") or "")
    path = str(data.get("path") or "/")
    header_type = str(data.get("type") or "none")
    tls_flag = str(data.get("tls") or "").lower()
    stream = _transport(net, host_header, path, header_type, str(data.get("path") or ""))
    if tls_flag in ("tls", "reality", "true", "1"):
        stream.update(
            _security(
                "reality" if tls_flag == "reality" else "tls",
                str(data.get("sni") or ""),
                str(data.get("alpn") or ""),
                str(data.get("fp") or ""),
                data.get("pbk"),
                data.get("sid"),
                host_header,
                allow_insecure=_as_bool(data.get("allowInsecure")),
            )
        )

    outbound = {
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [
                        {
                            "id": uuid,
                            "alterId": _to_int(data.get("aid"), 0),
                            "security": str(data.get("scy") or "auto"),
                        }
                    ],
                }
            ]
        },
        "streamSettings": stream,
    }
    return outbound, ""


def _outbound_vless(uri: str) -> tuple[dict | None, str]:
    parsed = urllib.parse.urlsplit(uri)
    q = query_dict(parsed.query)
    host = parsed.hostname or ""
    port = parsed.port or 0
    uuid = urllib.parse.unquote(parsed.username or "")
    if not host or not port or not uuid:
        return None, "vless 缺少 id/host/port"

    stream = _transport(
        q.get("type") or "tcp",
        q.get("host", ""),
        q.get("path", "/"),
        q.get("headertype", "none"),
        q.get("servicename", ""),
    )
    stream.update(
        _security(
            q.get("security", "none"),
            q.get("sni", ""),
            q.get("alpn", ""),
            q.get("fp", ""),
            q.get("pbk"),
            q.get("sid"),
            q.get("host", ""),
            q.get("spx"),
            allow_insecure=_as_bool(q.get("allowinsecure")),
        )
    )

    user: dict = {"id": uuid, "encryption": q.get("encryption") or "none"}
    if q.get("flow"):
        user["flow"] = q["flow"]

    outbound = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
        "streamSettings": stream,
    }
    return outbound, ""


def _outbound_trojan(uri: str) -> tuple[dict | None, str]:
    parsed = urllib.parse.urlsplit(uri)
    q = query_dict(parsed.query)
    host = parsed.hostname or ""
    port = parsed.port or 0
    password = urllib.parse.unquote(parsed.username or "")
    if not host or not port or not password:
        return None, "trojan 缺少 password/host/port"

    stream = _transport(
        q.get("type") or "tcp",
        q.get("host", ""),
        q.get("path", "/"),
        q.get("headertype", "none"),
        q.get("servicename", ""),
    )
    stream.update(
        _security(
            q.get("security") or "tls",
            q.get("sni", ""),
            q.get("alpn", ""),
            q.get("fp", ""),
            q.get("pbk"),
            q.get("sid"),
            q.get("host", ""),
            q.get("spx"),
            allow_insecure=_as_bool(q.get("allowinsecure")),
        )
    )

    outbound = {
        "protocol": "trojan",
        "settings": {"servers": [{"address": host, "port": port, "password": password}]},
        "streamSettings": stream,
    }
    return outbound, ""


def _outbound_ss(uri: str) -> tuple[dict | None, str]:
    body = uri[len("ss://"):]
    body, _, fragment = body.partition("#")
    if "?" in body:
        body, _, query = body.partition("?")
        if "plugin" in query_dict(query):
            return None, "ss 含 plugin，暂不支持"

    if "@" in body:
        userinfo, _, hostport = body.rpartition("@")
        decoded = urllib.parse.unquote(userinfo)
        if ":" not in decoded:
            try:
                decoded = b64_decode(userinfo).decode("utf-8", "replace")
            except Exception:
                return None, "ss 用户信息解码失败"
        method, _, password = decoded.partition(":")
        host, port = split_host_port(hostport)
    else:
        try:
            decoded = b64_decode(body).decode("utf-8", "replace")
        except Exception as exc:
            return None, f"ss 解码失败: {short_error(exc)}"
        creds, _, hostport = decoded.rpartition("@")
        method, _, password = creds.partition(":")
        host, port = split_host_port(hostport)

    if not host or not port or not method:
        return None, "ss 缺少 method/host/port"

    outbound = {
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{"address": host, "port": port, "method": method, "password": password}]
        },
    }
    return outbound, ""


def _outbound_socks(uri: str, scheme: str) -> tuple[dict | None, str]:
    parsed = urllib.parse.urlsplit(uri)
    host = parsed.hostname or ""
    port = parsed.port or 1080
    if not host:
        return None, f"{scheme} 缺少 host"
    server: dict = {"address": host, "port": port}
    if parsed.username:
        server["users"] = [
            {
                "user": urllib.parse.unquote(parsed.username),
                "pass": urllib.parse.unquote(parsed.password or ""),
            }
        ]
    protocol = "socks" if scheme.startswith("socks") else "http"
    return {"protocol": protocol, "settings": {"servers": [server]}}, ""


PARSERS = {
    "vmess": _outbound_vmess,
    "vless": _outbound_vless,
    "trojan": _outbound_trojan,
    "ss": _outbound_ss,
}


def parse_proxy_uri(uri: str) -> Node:
    scheme = uri.split("://", 1)[0].strip().lower()
    node = Node(raw=uri, scheme=scheme)

    if scheme in ("socks5", "socks", "http", "https"):
        outbound, error = _outbound_socks(uri, scheme)
        node.scheme = "socks" if scheme.startswith("socks") else "http"
    elif scheme in PARSERS:
        outbound, error = PARSERS[scheme](uri)
    else:
        node.outbound = None
        node.parse_error = f"不支持的协议: {scheme}"
        node.stage = "unsupported"
        return node

    if outbound is None:
        node.parse_error = error
        node.stage = "parse_failed"
        return node

    node.outbound = outbound
    node.host, node.port = _extract_host_port(outbound)
    node.name = _extract_name(uri)
    node.key = f"{node.scheme}|{node.host.lower()}|{node.port}|{_cred_fingerprint(outbound)}"
    return node


def _extract_host_port(outbound: dict) -> tuple[str, int]:
    settings = outbound.get("settings", {})
    for field_name in ("vnext", "servers"):
        servers = settings.get(field_name) or []
        if servers:
            return str(servers[0].get("address") or ""), _to_int(servers[0].get("port"))
    return "", 0


def _cred_fingerprint(outbound: dict) -> str:
    """用于去重：同一服务端 + 同一凭据视为重复节点。"""
    text = json.dumps(outbound.get("settings", {}), sort_keys=True, ensure_ascii=False)
    return text


def _extract_name(uri: str) -> str:
    fragment = uri.split("#", 1)[1] if "#" in uri else ""
    return urllib.parse.unquote(fragment).strip()


# --------------------------------------------------------------------------- #
# 当日失效缓存
# --------------------------------------------------------------------------- #
def proxy_fingerprint(node: Node) -> str:
    """完整 outbound 的稳态指纹，不包含 URI 中的节点显示名称。"""
    text = json.dumps(node.outbound or {}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_invalid_cache(path: Path) -> dict[str, str]:
    """读取当日失效 URI，返回 指纹 -> 原始 URI。"""
    if not path.exists():
        return {}
    cache: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        uri = line.strip()
        if not uri or uri.startswith(("#", "//", ";")):
            continue
        node = parse_proxy_uri(uri)
        if node.outbound is not None:
            cache[proxy_fingerprint(node)] = uri
    return cache


def record_invalid(cache: dict[str, str], node: Node) -> bool:
    if node.outbound is None:
        return False
    fingerprint = proxy_fingerprint(node)
    if fingerprint in cache:
        return False
    cache[fingerprint] = node.raw
    return True


def save_invalid_cache(path: Path, cache: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [cache[fingerprint] for fingerprint in sorted(cache)]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


# --------------------------------------------------------------------------- #
# Clash YAML -> URI，之后复用 URI -> Xray outbound 的解析流程
# --------------------------------------------------------------------------- #
def _clash_endpoint(proxy: dict) -> tuple[str, int, str]:
    server = str(proxy.get("server") or "").strip()
    port = _to_int(proxy.get("port"))
    if not server or not 1 <= port <= 65535:
        raise ValueError("缺少有效的 server/port")
    uri_host = f"[{server}]" if ":" in server and not server.startswith("[") else server
    return server, port, uri_host


def _clash_transport(proxy: dict) -> dict[str, str]:
    network = str(proxy.get("network") or "tcp").lower()
    result = {"network": network, "host": "", "path": "", "serviceName": ""}
    ws_options = proxy.get("ws-opts") or {}
    if network == "ws" and isinstance(ws_options, dict):
        headers = ws_options.get("headers") or {}
        if isinstance(headers, dict):
            result["host"] = str(headers.get("Host") or headers.get("host") or "")
        result["path"] = str(ws_options.get("path") or "/")
    elif network in ("h2", "http"):
        h2_options = proxy.get("h2-opts") or {}
        if isinstance(h2_options, dict):
            hosts = h2_options.get("host") or []
            if isinstance(hosts, list):
                result["host"] = str(hosts[0]) if hosts else ""
            else:
                result["host"] = str(hosts)
            result["path"] = str(h2_options.get("path") or "/")
    elif network == "grpc":
        grpc_options = proxy.get("grpc-opts") or {}
        if isinstance(grpc_options, dict):
            result["serviceName"] = str(
                grpc_options.get("grpc-service-name") or grpc_options.get("serviceName") or ""
            )
    return result


def _clash_alpn(proxy: dict) -> str:
    alpn = proxy.get("alpn") or []
    return ",".join(str(item) for item in alpn) if isinstance(alpn, list) else str(alpn)


def _clash_uri(
    scheme: str,
    userinfo: str,
    host: str,
    port: int,
    name: str,
    params: dict[str, object] | None = None,
) -> str:
    query = urllib.parse.urlencode(
        [(key, value) for key, value in (params or {}).items() if value not in (None, "")]
    )
    auth = f"{userinfo}@" if userinfo else ""
    suffix = f"?{query}" if query else ""
    fragment = f"#{urllib.parse.quote(name, safe='')}" if name else ""
    return f"{scheme}://{auth}{host}:{port}{suffix}{fragment}"


def clash_proxy_to_uri(proxy: dict) -> str:
    """把一个 Clash proxies 字典转换为通用代理 URI。"""
    proxy_type = str(proxy.get("type") or "").strip().lower()
    _, port, host = _clash_endpoint(proxy)
    name = str(proxy.get("name") or "")
    transport = _clash_transport(proxy)

    if proxy_type == "ss":
        if proxy.get("plugin") or proxy.get("plugin-opts"):
            raise ValueError("ss plugin 无法由 Xray 直接转换")
        cipher = str(proxy.get("cipher") or "")
        password = str(proxy.get("password") or "")
        if not cipher or not password:
            raise ValueError("ss 缺少 cipher/password")
        userinfo = base64.urlsafe_b64encode(f"{cipher}:{password}".encode("utf-8")).decode("ascii").rstrip("=")
        return _clash_uri("ss", userinfo, host, port, name)

    if proxy_type == "vmess":
        reality = proxy.get("reality-opts") or {}
        tls_enabled = _as_bool(proxy.get("tls"))
        data = {
            "v": "2",
            "ps": name,
            "add": str(proxy.get("server") or ""),
            "port": str(port),
            "id": str(proxy.get("uuid") or ""),
            "aid": str(_to_int(proxy.get("alterId"))),
            "scy": str(proxy.get("cipher") or "auto"),
            "net": transport["network"],
            "type": "none",
            "host": transport["host"],
            "path": transport["serviceName"] if transport["network"] == "grpc" else transport["path"],
            "tls": "reality" if reality else ("tls" if tls_enabled else ""),
            "sni": str(proxy.get("servername") or proxy.get("sni") or ""),
            "alpn": _clash_alpn(proxy),
            "fp": str(proxy.get("client-fingerprint") or ""),
            "allowInsecure": _as_bool(proxy.get("skip-cert-verify")),
        }
        if isinstance(reality, dict) and reality:
            data["pbk"] = str(reality.get("public-key") or "")
            data["sid"] = str(reality.get("short-id") or "")
        encoded = base64.b64encode(
            json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        return f"vmess://{encoded}"

    if proxy_type in ("vless", "trojan"):
        reality = proxy.get("reality-opts") or {}
        security = "reality" if reality else ("tls" if _as_bool(proxy.get("tls")) else "none")
        if proxy_type == "trojan" and not reality:
            security = "tls"  # Trojan 默认使用 TLS
        params: dict[str, object] = {
            "type": transport["network"],
            "security": security,
            "sni": str(proxy.get("servername") or proxy.get("sni") or ""),
            "host": transport["host"],
            "path": transport["path"],
            "serviceName": transport["serviceName"],
            "fp": str(proxy.get("client-fingerprint") or ""),
            "alpn": _clash_alpn(proxy),
            "allowInsecure": "1" if _as_bool(proxy.get("skip-cert-verify")) else "",
        }
        if proxy_type == "vless":
            params["encryption"] = str(proxy.get("encryption") or "none")
            params["flow"] = str(proxy.get("flow") or "")
            userinfo = urllib.parse.quote(str(proxy.get("uuid") or ""), safe="")
        else:
            userinfo = urllib.parse.quote(str(proxy.get("password") or ""), safe="")
        if isinstance(reality, dict) and reality:
            params["pbk"] = str(reality.get("public-key") or "")
            params["sid"] = str(reality.get("short-id") or "")
        return _clash_uri(proxy_type, userinfo, host, port, name, params)

    if proxy_type in ("socks5", "socks", "http"):
        if _as_bool(proxy.get("tls")):
            raise ValueError(f"{proxy_type} over TLS 暂不支持转换")
        username = str(proxy.get("username") or "")
        password = str(proxy.get("password") or "")
        userinfo = ""
        if username:
            userinfo = urllib.parse.quote(username, safe="")
            if password:
                userinfo += ":" + urllib.parse.quote(password, safe="")
        return _clash_uri(proxy_type, userinfo, host, port, name)

    raise ValueError(f"Clash 协议 {proxy_type or '未知'} 暂不支持转换")


def clash_to_uris(text: str) -> list[str]:
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError(
            '解析 Clash YAML 需要 PyYAML，请先执行: python -m pip install "PyYAML>=6,<7"'
        ) from exc

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Clash YAML 解析失败: {short_error(exc)}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("proxies"), list):
        raise ValueError("Clash YAML 中未找到 proxies 列表")

    proxies = data["proxies"]
    uris: list[str] = []
    errors: list[str] = []
    for index, proxy in enumerate(proxies, 1):
        if not isinstance(proxy, dict):
            errors.append(f"第 {index} 项不是节点字典")
            continue
        try:
            uris.append(clash_proxy_to_uri(proxy))
        except (TypeError, ValueError) as exc:
            errors.append(f"{proxy.get('name') or index}: {exc}")

    log(f"  Clash 转换: {len(proxies)} 个节点 -> {len(uris)} 条 URI，跳过 {len(errors)}")
    for error in errors[:3]:
        log(f"    [跳过] {error}")
    if len(errors) > 3:
        log(f"    ... 另有 {len(errors) - 3} 个节点未转换")
    return uris


# --------------------------------------------------------------------------- #
# 配置静态校验：提前剔除会让 Xray 整批加载失败的节点
# --------------------------------------------------------------------------- #
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^[0-9a-f]{32}$",
    re.IGNORECASE,
)
VMESS_SECURITY = {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"}
SS_METHODS = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
    "xchacha20-poly1305",
    "xchacha20-ietf-poly1305",
    "none",
    "plain",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}


def _is_local_address(host: str) -> bool:
    """Xray 只允许 vless 明文连接本机/内网地址。"""
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return host.strip().lower() in ("localhost",)
    return ip.is_private or ip.is_loopback or ip.is_link_local


def validate_node(node: Node) -> str:
    """返回空字符串表示通过，否则返回剔除原因。"""
    outbound = node.outbound or {}
    protocol = outbound.get("protocol")
    settings = outbound.get("settings") or {}
    stream = outbound.get("streamSettings") or {}

    if protocol in ("vless", "vmess"):
        try:
            server = settings["vnext"][0]
            user = server["users"][0]
        except (KeyError, IndexError, TypeError):
            return "节点结构不完整"
        if not UUID_RE.match(str(user.get("id", ""))):
            return "id 不是合法 UUID"
        if protocol == "vless":
            security = stream.get("security", "none")
            if security == "none":
                if not _is_local_address(node.host):
                    return "vless 明文(无 TLS)仅允许内网地址，Xray 拒绝加载"
                if user.get("flow"):
                    return "vless flow 需要 TLS/Reality"
            if security == "reality" and not (stream.get("realitySettings") or {}).get("publicKey"):
                return "Reality 缺少 publicKey"
        else:
            cipher = str(user.get("security", "auto")).lower()
            if cipher not in VMESS_SECURITY:
                return f"vmess 加密方式不受支持: {cipher}"
    elif protocol == "shadowsocks":
        try:
            method = str(settings["servers"][0].get("method", "")).lower()
        except (KeyError, IndexError):
            return "节点结构不完整"
        if method not in SS_METHODS:
            return f"ss 加密方式不受支持: {method}"
    return ""


# --------------------------------------------------------------------------- #
# 抓取
# --------------------------------------------------------------------------- #
# GitHub 在国内常被阻断，下载发布包/原始文件时按顺序尝试这些加速镜像。
# 前缀 + 完整原地址即镜像地址；可用环境变量 PROXY_SYNC_MIRRORS 覆盖（逗号分隔）。
DEFAULT_GITHUB_MIRRORS = (
    "https://gh-proxy.com/",
    "https://gh-proxy.org/",
    "https://ghfast.top/",
    "https://ghproxy.net/",
    "https://gh.llkk.cc/",
    "https://github.moeyy.xyz/",
)


def github_mirror_prefixes() -> list[str]:
    raw = os.environ.get("PROXY_SYNC_MIRRORS", "")
    items = raw.split(",") if raw.strip() else list(DEFAULT_GITHUB_MIRRORS)
    return [item.strip().rstrip("/") + "/" for item in items if item.strip()]


def _mirror_urls(url: str) -> list[str]:
    """给 raw.githubusercontent.com / github.com 地址生成镜像地址列表。"""
    parsed = urllib.parse.urlsplit(url)
    mirrors: list[str] = []
    if parsed.hostname == "raw.githubusercontent.com":
        parts = [part for part in parsed.path.split("/") if part]
        if len(parts) >= 4:
            owner, repo, ref, rest = parts[0], parts[1], parts[2], "/".join(parts[3:])
            mirrors.append(f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{ref}/{rest}")
    elif parsed.hostname != "github.com":
        return []
    mirrors += [f"{prefix}{url}" for prefix in github_mirror_prefixes()]
    return mirrors


def _detect_local_http_proxy() -> str | None:
    """若本机 7890 端口由 xray 监听，返回可用的 HTTP 代理地址。"""
    try:
        owner = _port_owner_pid("127.0.0.1", 7890)
        if owner and "xray" in (_pid_process_name(owner) or ""):
            return "http://127.0.0.1:7890"
    except Exception:
        pass
    return None


def _ssl_context() -> ssl.SSLContext:
    """优先使用 certifi 的 CA 证书包，避免系统根证书过期导致误报。"""
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _open_text(url: str, timeout: float, proxy_url: str | None, verify: bool = True) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "proxy-sync/1.0"})
    handlers: list[urllib.request.BaseHandler] = []
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    if verify:
        handlers.append(urllib.request.HTTPSHandler(context=_ssl_context()))
    else:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    opener = urllib.request.build_opener(*handlers)
    with opener.open(request, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def fetch_text(url: str, timeout: float = 10.0, proxy_url: str | None = None) -> str:
    """下载文本；直连/镜像都失败时，自动改走本地代理重试一次。

    某些镜像（如 ghproxy.net）证书可能过期，这里不会因单个镜像失败而整体失败。
    """
    candidates = [url] + _mirror_urls(url)
    errors: list[str] = []

    def attempt(via: str | None) -> str | None:
        for candidate in candidates:
            try:
                text = _open_text(candidate, timeout, via)
            except Exception as exc:
                errors.append(f"{candidate}{'（代理）' if via else ''}: {short_error(exc)}")
                if candidate == url and len(candidates) > 1:
                    log(f"  [直连失败] {short_error(exc)}，尝试镜像 ...")
                continue
            if candidate != url:
                log(f"  [镜像] {candidate}{'（代理）' if via else ''}")
            return text
        return None

    text = attempt(proxy_url)
    if text is None and not proxy_url:
        detected = _detect_local_http_proxy()
        if detected:
            log(f"  [重试] 直连与镜像均失败，改走本地代理 {detected} ...")
            text = attempt(detected)
    if text is not None:
        return text
    raise XrayError("下载失败（直连与镜像均不可用）: " + "; ".join(errors[-4:]))


def load_sources(urls: list[str], files: list[str], timeout: float,
                 proxy_url: str | None = None) -> tuple[list[str], list[str]]:
    """返回 (原始行列表, 来源标签列表)。"""
    lines: list[str] = []
    sources: list[str] = []
    for url in urls:
        try:
            text = fetch_text(url, timeout, proxy_url)
            text = maybe_unescape_subscription(text)
            count = _extend_lines(lines, text)
        except Exception as exc:
            log(f"  [失败] {url} -> {short_error(exc)}")
            continue
        sources.append(url)
        log(f"  [OK] {url} -> {count} 行")

    for file_path in files:
        path = Path(file_path)
        if not path.exists():
            log(f"  [失败] 本地文件不存在: {file_path}")
            continue
        try:
            text = maybe_unescape_subscription(path.read_text(encoding="utf-8", errors="replace"))
            count = _extend_lines(lines, text)
        except Exception as exc:
            log(f"  [失败] {file_path} -> {short_error(exc)}")
            continue
        sources.append(str(path))
        log(f"  [OK] {file_path} -> {count} 行")
    return lines, sources


def _extend_lines(lines: list[str], text: str) -> int:
    if _looks_like_clash(text):
        converted = clash_to_uris(text)
        lines.extend(converted)
        return len(converted)

    added = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue
        lines.append(line)
        added += 1
    return added


# --------------------------------------------------------------------------- #
# 一级检测：TCP 连通性
# --------------------------------------------------------------------------- #
def tcp_alive(host: str, port: int, timeout: float) -> bool:
    if not host or not port:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def run_tcp_stage(nodes: list[Node], timeout: float, workers: int) -> list[Node]:
    if not nodes:
        return []
    alive: list[Node] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(tcp_alive, n.host, n.port, timeout): n for n in nodes}
        for future in concurrent.futures.as_completed(futures):
            node = futures[future]
            try:
                ok = future.result()
            except Exception:
                ok = False
            if ok:
                node.stage = "tcp_alive"
                alive.append(node)
            else:
                node.stage = "tcp_dead"
                node.detail = "TCP 不可达"
    return alive


# --------------------------------------------------------------------------- #
# 二级检测：经 Xray 真实代理测试
# --------------------------------------------------------------------------- #
class XrayError(RuntimeError):
    pass


def xray_asset_name() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "windows":
        if machine in ("arm64", "aarch64"):
            return "Xray-windows-arm64-v8a.zip"
        if machine in ("x86", "i386", "i686"):
            return "Xray-windows-32.zip"
        return "Xray-windows-64.zip"
    if system == "linux":
        if machine in ("arm64", "aarch64"):
            return "Xray-linux-arm64-v8a.zip"
        if machine in ("armv7l", "armv6l"):
            return "Xray-linux-arm32-v7a.zip"
        return "Xray-linux-64.zip"
    if system == "darwin":
        return "Xray-macos-arm64-v8a.zip" if machine == "arm64" else "Xray-macos-64.zip"
    raise XrayError(f"不支持自动下载 Xray 的平台: {system}/{machine}")


def ensure_xray(explicit: str | None, cache_dir: Path) -> Path:
    exe_name = "xray.exe" if os.name == "nt" else "xray"
    if explicit:
        candidate = Path(explicit)
        if not candidate.exists():
            raise XrayError(f"--xray 指定的文件不存在: {explicit}")
        return candidate

    found = shutil.which("xray")
    if found:
        return Path(found)

    cached = cache_dir / exe_name
    if cached.exists():
        return cached

    asset = xray_asset_name()
    url = f"{XRAY_RELEASE_URL}/{asset}"
    cache_dir.mkdir(parents=True, exist_ok=True)
    archive = cache_dir / asset
    log(f"  下载 Xray-core: {url}")
    try:
        _download(url, archive)
    except Exception as exc:
        raise XrayError(
            f"下载 Xray-core 失败: {short_error(exc)}\n"
            f"  请手动下载 {url}\n"
            f"  解压后将 {exe_name} 放到 {cache_dir} 目录，或用 --xray 指定路径;\n"
            f"  也可以加 --skip-proxy-test 仅做 TCP 检测。"
        ) from exc

    with zipfile.ZipFile(archive) as zf:
        zf.extractall(cache_dir)
    archive.unlink(missing_ok=True)
    if not cached.exists():
        raise XrayError(f"解压后未找到 {exe_name}，请检查 {cache_dir}")
    if os.name != "nt":
        cached.chmod(0o755)
    log(f"  Xray 就绪: {cached}")
    return cached


def _default_xray_path() -> Path:
    """默认 Xray 可执行文件路径：Windows 为 bin/xray.exe，Linux/macOS 为 bin/xray。"""
    name = "xray.exe" if os.name == "nt" else "xray"
    p = Path("bin") / name
    if p.exists():
        return p
    alt = Path(__file__).resolve().parent / "bin" / name
    return alt if alt.exists() else p


def _download(url: str, dest: Path, timeout: float = 120.0) -> None:
    """GitHub Releases 在部分网络下不可直连，失败时依次走镜像，最后再试本地代理。"""
    candidates = [url] + _mirror_urls(url)
    # 单个镜像最多等 15s：不可用的镜像快速跳过，避免整体卡上几分钟
    per_timeout = min(timeout, 15.0)
    errors: list[str] = []

    def attempt(via: str | None) -> bool:
        for candidate in candidates:
            try:
                _download_once(candidate, dest, per_timeout, via)
                return True
            except Exception as exc:
                errors.append(f"{candidate}{'（代理）' if via else ''}: {short_error(exc)}")
                dest.unlink(missing_ok=True)
                if len(candidates) > 1:
                    log(f"  [下载失败] {candidate} -> {short_error(exc)}")
        return False

    if attempt(None):
        return
    detected = _detect_local_http_proxy()
    if detected:
        log(f"  [重试] 改走本地代理 {detected} ...")
        if attempt(detected):
            return
    raise XrayError("下载失败（直连与镜像均不可用）: " + "; ".join(errors[-4:]))


def _download_once(url: str, dest: Path, timeout: float, proxy_url: str | None = None) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "proxy-sync/1.0"})
    handlers = [urllib.request.HTTPSHandler(context=_ssl_context())]
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    opener = urllib.request.build_opener(*handlers)
    with opener.open(request, timeout=timeout) as response, dest.open("wb") as handle:
        total = _to_int(response.headers.get("Content-Length"), 0)
        done = 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            handle.write(chunk)
            done += len(chunk)
            if total and sys.stdout.isatty():
                percent = done * 100 // total
                print(f"\r  已下载 {percent}% ({done // 1024} KiB)", end="", flush=True)
    if total and sys.stdout.isatty():
        print()


def _free_ports(count: int) -> list[int]:
    ports: list[int] = []
    while len(ports) < count:
        port = random.randint(20000, 60000)
        if port in ports:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
        ports.append(port)
    return ports


def _is_port_free(host: str, port: int) -> bool:
    """端口是否空闲（没有进程在 LISTENING）。

    Windows 上不能用 socket.bind + SO_REUSEADDR 判断：SO_REUSEADDR 允许端口共享，
    若占用者也设了 SO_REUSEADDR，bind 会成功从而误报“空闲”。改用 netstat 查
    LISTENING 状态，权威且能拿到占用者 PID。
    """
    if os.name == "nt":
        return _port_owner_pid(host, port) is None
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, port))
        except OSError:
            return False
    return True


def _port_owner_pid(host: str, port: int) -> int | None:
    """返回正在 LISTENING host:port 的进程 PID（跨平台），查不到返回 None。

    用于端口占用时给出精准提示：是我们自己的 xray 没杀干净，还是别的程序占着。
    """
    if os.name == "nt":
        try:
            result = subprocess.run(
                ["netstat", "-ano", "-p", "TCP"],
                capture_output=True, timeout=6, creationflags=_CREATE_NO_WINDOW,
            )
        except Exception:
            return None
        target = f"{host}:{port}".lower()
        for line in _decode_proc(result.stdout).splitlines():
            parts = line.split()
            # Proto LocalAddr ForeignAddr State PID
            if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
                if parts[1].lower() == target:
                    try:
                        return int(parts[4])
                    except ValueError:
                        return None
        return None

    # POSIX
    try:
        if sys.platform == "linux":
            # ss 无需 root 即可看到当前用户进程的 pid
            result = subprocess.run(
                ["ss", "-ltnp", f"sport = :{port}"],
                capture_output=True, timeout=6,
            )
            for line in result.stdout.decode("utf-8", "replace").splitlines():
                if f":{port}" in line:
                    m = re.search(r"pid=(\d+)", line)
                    if m:
                        return int(m.group(1))
        # macOS 或 ss 不可用时回退 lsof
        result = subprocess.run(
            ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t"],
            capture_output=True, timeout=6,
        )
        for line in result.stdout.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line.isdigit():
                return int(line)
    except Exception:
        return None
    return None


def _pid_process_name(pid: int) -> str:
    """返回进程名（跨平台，小写），失败返回空串。用于判断端口占用者是不是 xray。"""
    if os.name == "nt":
        try:
            result = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                capture_output=True, timeout=3, creationflags=_CREATE_NO_WINDOW,
            )
        except Exception:
            return ""
        for line in _decode_proc(result.stdout).splitlines():
            parts = line.split()
            if parts and parts[0].lower().endswith(".exe"):
                return parts[0].lower()
        return ""
    try:
        result = subprocess.run(
            ["ps", "-p", str(pid), "-o", "comm="],
            capture_output=True, timeout=3,
        )
        out = result.stdout.decode("utf-8", "replace").strip()
        if out:
            return Path(out.splitlines()[0].strip()).name.lower()
    except Exception:
        pass
    return ""


# --------------------------------------------------------------------------- #
# 操作系统代理（Windows：注册表 + wininet 刷新通知）
# --------------------------------------------------------------------------- #
# wininet 通知常量
_INET_OPTION_SETTINGS_CHANGED = 39
_INET_OPTION_REFRESH = 37
_DEFAULT_PROXY_OVERRIDE = "<local>;localhost;127.*;192.168.*;10.*;172.16.*.*;::1;*.local"


def _refresh_system_proxy() -> None:
    """通知系统刷新代理设置，否则只改注册表不会立即生效。"""
    if os.name != "nt":
        return
    import ctypes
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(None, _INET_OPTION_SETTINGS_CHANGED, None, 0)
        wininet.InternetSetOptionW(None, _INET_OPTION_REFRESH, None, 0)
    except Exception:
        pass


def _proxy_platform() -> str:
    """当前平台标识：windows / darwin / linux / unsupported。"""
    if os.name == "nt":
        return "windows"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("linux"):
        return "linux"
    return "unsupported"


def _run_cmd(args: list[str], timeout: float = 8) -> tuple[int, str]:
    """运行命令，返回 (returncode, stdout)；异常返回 (127, "")。"""
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout)
        return result.returncode, result.stdout.decode("utf-8", "replace")
    except Exception:
        return 127, ""


# ---------------- Windows：注册表 + wininet ----------------
def _win_get_proxy() -> dict:
    import winreg
    path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path)
    except OSError:
        return {"enabled": False, "server": "", "override": "", "supported": True, "platform": "windows"}
    try:
        try:
            enabled = winreg.QueryValueEx(key, "ProxyEnable")[0] == 1
        except FileNotFoundError:
            enabled = False
        try:
            server = winreg.QueryValueEx(key, "ProxyServer")[0]
        except FileNotFoundError:
            server = ""
        try:
            override = winreg.QueryValueEx(key, "ProxyOverride")[0]
        except FileNotFoundError:
            override = ""
    finally:
        winreg.CloseKey(key)
    return {"enabled": enabled, "server": server, "override": override, "supported": True, "platform": "windows"}


def _win_set_proxy(
    enable: bool,
    socks_port: int | None = None,
    http_port: int | None = None,
    override: str | None = None,
) -> bool:
    import winreg
    path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE)
    except OSError:
        return False
    try:
        if enable:
            parts: list[str] = []
            if http_port:
                parts.append(f"http=127.0.0.1:{http_port}")
                parts.append(f"https=127.0.0.1:{http_port}")
            if socks_port:
                parts.append(f"socks=127.0.0.1:{socks_port}")
            if not parts:
                return False
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, ";".join(parts))
            winreg.SetValueEx(
                key, "ProxyOverride", 0, winreg.REG_SZ,
                override if override is not None else _DEFAULT_PROXY_OVERRIDE,
            )
        else:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    finally:
        winreg.CloseKey(key)
    _refresh_system_proxy()
    return True


def _win_restore_proxy(prev: dict) -> bool:
    import winreg
    path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE)
    except OSError:
        return False
    try:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1 if prev.get("enabled") else 0)
        if prev.get("server") is not None:
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, prev["server"])
        if prev.get("override") is not None:
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, prev["override"])
    finally:
        winreg.CloseKey(key)
    _refresh_system_proxy()
    return True


# ---------------- macOS：networksetup ----------------
def _darwin_services() -> list[str]:
    """列出启用的网络服务名（跳过标题行和带 * 的已停用服务）。"""
    _, out = _run_cmd(["networksetup", "-listallnetworkservices"])
    services: list[str] = []
    for line in out.splitlines():
        name = line.strip()
        if not name or name.startswith("An asterisk") or name.startswith("*"):
            continue
        services.append(name)
    return services


def _darwin_parse_proxy(text: str) -> dict:
    """解析 networksetup -getwebproxy 等输出：Enabled/Server/Port。"""
    kv = dict(re.findall(r"^(\w+):\s*(.*)$", text, re.M))
    return {
        "enabled": kv.get("Enabled", "").strip().lower() == "yes",
        "server": kv.get("Server", "").strip(),
        "port": kv.get("Port", "").strip(),
    }


def _darwin_get_proxy() -> dict:
    code, out = _run_cmd(["scutil", "--proxy"])
    if code != 0:
        return {"enabled": False, "server": "", "override": "", "supported": True, "platform": "darwin"}
    kv = dict(re.findall(r"^\s*(\w+)\s*:\s*(\S+)\s*$", out, re.M))
    parts: list[str] = []
    if kv.get("HTTPEnable") == "1" and kv.get("HTTPProxy"):
        parts.append(f"http={kv['HTTPProxy']}:{kv.get('HTTPPort', '')}")
    if kv.get("HTTPSEnable") == "1" and kv.get("HTTPSProxy"):
        parts.append(f"https={kv['HTTPSProxy']}:{kv.get('HTTPSPort', '')}")
    if kv.get("SOCKSEnable") == "1" and kv.get("SOCKSProxy"):
        parts.append(f"socks={kv['SOCKSProxy']}:{kv.get('SOCKSPort', '')}")
    return {
        "enabled": bool(parts),
        "server": ";".join(parts),
        "override": "",
        "supported": True,
        "platform": "darwin",
    }


def _darwin_set_proxy(
    enable: bool,
    socks_port: int | None = None,
    http_port: int | None = None,
    override: str | None = None,
) -> bool:
    services = _darwin_services()
    if not services:
        return False
    ok = True
    for svc in services:
        if enable:
            if http_port:
                for cmd in (
                    ["networksetup", "-setwebproxy", svc, "127.0.0.1", str(http_port)],
                    ["networksetup", "-setsecurewebproxy", svc, "127.0.0.1", str(http_port)],
                    ["networksetup", "-setwebproxystate", svc, "on"],
                    ["networksetup", "-setsecurewebproxystate", svc, "on"],
                ):
                    code, _ = _run_cmd(cmd)
                    ok = ok and code == 0
            if socks_port:
                for cmd in (
                    ["networksetup", "-setsocksfirewallproxy", svc, "127.0.0.1", str(socks_port)],
                    ["networksetup", "-setsocksfirewallproxystate", svc, "on"],
                ):
                    code, _ = _run_cmd(cmd)
                    ok = ok and code == 0
        else:
            for cmd in (
                ["networksetup", "-setwebproxystate", svc, "off"],
                ["networksetup", "-setsecurewebproxystate", svc, "off"],
                ["networksetup", "-setsocksfirewallproxystate", svc, "off"],
            ):
                code, _ = _run_cmd(cmd)
                ok = ok and code == 0
    return ok


def _darwin_snapshot() -> dict:
    services: list[dict] = []
    for svc in _darwin_services():
        services.append({
            "name": svc,
            "web": _darwin_parse_proxy(_run_cmd(["networksetup", "-getwebproxy", svc])[1]),
            "secure": _darwin_parse_proxy(_run_cmd(["networksetup", "-getsecurewebproxy", svc])[1]),
            "socks": _darwin_parse_proxy(_run_cmd(["networksetup", "-getsocksfirewallproxy", svc])[1]),
        })
    return {"platform": "darwin", "services": services}


def _darwin_restore_proxy(prev: dict) -> bool:
    services = prev.get("services") or []
    if not services:
        return _darwin_set_proxy(False)
    for item in services:
        svc = item.get("name")
        if not svc:
            continue
        for key, set_cmd, state_cmd in (
            ("web", "-setwebproxy", "-setwebproxystate"),
            ("secure", "-setsecurewebproxy", "-setsecurewebproxystate"),
            ("socks", "-setsocksfirewallproxy", "-setsocksfirewallproxystate"),
        ):
            st = item.get(key) or {}
            if st.get("server") and st.get("port"):
                _run_cmd(["networksetup", set_cmd, svc, st["server"], st["port"]])
            _run_cmd(["networksetup", state_cmd, svc, "on" if st.get("enabled") else "off"])
    return True


# ---------------- Linux：GNOME gsettings ----------------
def _linux_gnome_available() -> bool:
    code, _ = _run_cmd(["gsettings", "get", "org.gnome.system.proxy", "mode"], timeout=5)
    return code == 0


def _gs_get(schema: str, key: str) -> str:
    code, out = _run_cmd(["gsettings", "get", schema, key], timeout=5)
    return out.strip().strip("'\"") if code == 0 else ""


def _gs_set(schema: str, key: str, value: str) -> bool:
    code, _ = _run_cmd(["gsettings", "set", schema, key, value], timeout=5)
    return code == 0


def _linux_get_proxy() -> dict:
    if not _linux_gnome_available():
        return {"enabled": False, "server": "", "override": "", "supported": False, "platform": "linux"}
    mode = _gs_get("org.gnome.system.proxy", "mode")
    parts: list[str] = []
    if mode == "manual":
        h = _gs_get("org.gnome.system.proxy.http", "host")
        p = _gs_get("org.gnome.system.proxy.http", "port")
        hs = _gs_get("org.gnome.system.proxy.https", "host") or h
        ps = _gs_get("org.gnome.system.proxy.https", "port") or p
        if h and p and p != "0":
            parts.append(f"http={h}:{p}")
            if hs and ps:
                parts.append(f"https={hs}:{ps}")
        sh = _gs_get("org.gnome.system.proxy.socks", "host")
        sp = _gs_get("org.gnome.system.proxy.socks", "port")
        if sh and sp and sp != "0":
            parts.append(f"socks={sh}:{sp}")
    return {
        "enabled": mode == "manual" and bool(parts),
        "server": ";".join(parts),
        "override": "",
        "supported": True,
        "platform": "linux",
    }


def _linux_set_proxy(
    enable: bool,
    socks_port: int | None = None,
    http_port: int | None = None,
    override: str | None = None,
) -> bool:
    if not _linux_gnome_available():
        return False
    if not enable:
        return _gs_set("org.gnome.system.proxy", "mode", "none")
    ok = True
    if http_port:
        ok = _gs_set("org.gnome.system.proxy.http", "host", "127.0.0.1") and ok
        ok = _gs_set("org.gnome.system.proxy.http", "port", str(http_port)) and ok
        ok = _gs_set("org.gnome.system.proxy.https", "host", "127.0.0.1") and ok
        ok = _gs_set("org.gnome.system.proxy.https", "port", str(http_port)) and ok
    if socks_port:
        ok = _gs_set("org.gnome.system.proxy.socks", "host", "127.0.0.1") and ok
        ok = _gs_set("org.gnome.system.proxy.socks", "port", str(socks_port)) and ok
    ok = _gs_set("org.gnome.system.proxy", "mode", "manual") and ok
    return ok


def _linux_snapshot() -> dict:
    return {
        "platform": "linux",
        "mode": _gs_get("org.gnome.system.proxy", "mode"),
        "http": {
            "host": _gs_get("org.gnome.system.proxy.http", "host"),
            "port": _gs_get("org.gnome.system.proxy.http", "port"),
        },
        "https": {
            "host": _gs_get("org.gnome.system.proxy.https", "host"),
            "port": _gs_get("org.gnome.system.proxy.https", "port"),
        },
        "socks": {
            "host": _gs_get("org.gnome.system.proxy.socks", "host"),
            "port": _gs_get("org.gnome.system.proxy.socks", "port"),
        },
    }


def _linux_restore_proxy(prev: dict) -> bool:
    for kind, schema in (
        ("http", "org.gnome.system.proxy.http"),
        ("https", "org.gnome.system.proxy.https"),
        ("socks", "org.gnome.system.proxy.socks"),
    ):
        st = prev.get(kind) or {}
        if st.get("host"):
            _gs_set(schema, "host", str(st["host"]))
        if st.get("port") and str(st["port"]) != "0":
            _gs_set(schema, "port", str(st["port"]))
    mode = prev.get("mode") or "none"
    return _gs_set("org.gnome.system.proxy", "mode", mode)


# ---------------- 统一入口 ----------------
def get_system_proxy() -> dict:
    """读取当前系统代理设置（Windows / macOS / Linux GNOME）。"""
    plat = _proxy_platform()
    if plat == "windows":
        return _win_get_proxy()
    if plat == "darwin":
        return _darwin_get_proxy()
    if plat == "linux":
        return _linux_get_proxy()
    return {"enabled": False, "server": "", "override": "", "supported": False, "platform": "unsupported"}


def _snapshot_system_proxy() -> dict:
    """为"停止时还原"记录的平台专属快照。"""
    plat = _proxy_platform()
    if plat == "darwin":
        return _darwin_snapshot()
    if plat == "linux":
        return _linux_snapshot()
    return get_system_proxy()


def set_system_proxy(
    enable: bool,
    socks_port: int | None = None,
    http_port: int | None = None,
    override: str | None = None,
) -> bool:
    """设置/清除系统代理（按平台分派）。成功返回 True。"""
    plat = _proxy_platform()
    if plat == "windows":
        return _win_set_proxy(enable, socks_port, http_port, override)
    if plat == "darwin":
        return _darwin_set_proxy(enable, socks_port, http_port, override)
    if plat == "linux":
        return _linux_set_proxy(enable, socks_port, http_port, override)
    return False


def _restore_system_proxy_state(prev: dict) -> bool:
    """把系统代理还原到之前的快照状态（按快照里的 platform 分发）。"""
    if not prev:
        return set_system_proxy(False)
    plat = prev.get("platform") or "windows"
    if plat == "darwin":
        return _darwin_restore_proxy(prev)
    if plat == "linux":
        return _linux_restore_proxy(prev)
    return _win_restore_proxy(prev)


# --------------------------------------------------------------------------- #
# 本地 Xray 全局代理服务
# --------------------------------------------------------------------------- #
# 缓存文件
SERVE_WHITELIST = "serve_whitelist.txt"  # 可直连的外网域名/IP/网段（直连）
SERVE_BLACKLIST = "serve_blacklist.txt"  # 必须走代理的外网域名/IP/网段
SERVE_PROBES = "serve_probes.json"       # 最近一次直连探测结果


def _cache_path(out_dir: Path, name: str) -> Path:
    return out_dir / name


def _load_list_file(path: Path) -> list[str]:
    """加载每行一个条目的列表文件，跳过空行和注释。"""
    if not path.exists():
        return []
    result: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        item = line.strip()
        if not item or item.startswith(("#", "//", ";")):
            continue
        result.append(item)
    return result


def _save_list_file(path: Path, items: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# 自动生成：可直连的外网域名/IP/CIDR",
        "# 每条一行，支持精确域名(example.com)、子域通配(*.example.com)、IP 和 CIDR",
        "",
    ] + items
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _split_domains_and_ips(items: list[str]) -> tuple[list[str], list[str]]:
    """把用户输入的白/黑名单分成 Xray domain 规则和 ip 规则两部分。"""
    domains: list[str] = []
    ips: list[str] = []
    for item in items:
        if "/" in item or _looks_like_ip(item):  # CIDR 或裸 IP
            ips.append(item)
        else:
            domains.append(item)
    return domains, ips


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def generate_serve_config(
    nodes: list[Node],
    socks_port: int,
    http_port: int | None,
    host: str,
    out_dir: Path,
    log_level: str = "info",
) -> dict:
    """构建带智能分流的本地代理配置。

    路由顺序（从上到下匹配，命中即生效）：
      1. geoip:private → freedom（内网/本机直连）
      2. geoip:cn      → freedom（中国 IP 直连）
      3. 白名单        → freedom（用户标记为可直连的外网目标）
      4. 黑名单        → balancer auto（用户标记为必须代理的外网目标）
      5. 其余外网      → balancer auto

    所有有效节点都放进 outbounds（tag 为 p0、p1…，按 latency 升序）。
    有节点时启用 Xray 原生 observatory + balancer(leastPing)：
    每 10s 探测各节点延迟，自动选择延迟最低的可用节点；某节点持续探测失败会被
    自动排除出选择，无需重启进程即可实现故障转移（相当于「失败即暂停」）。
    """
    out_dir = out_dir.resolve()
    whitelist = _load_list_file(_cache_path(out_dir, SERVE_WHITELIST))
    blacklist = _load_list_file(_cache_path(out_dir, SERVE_BLACKLIST))

    sorted_nodes = sorted(nodes, key=lambda n: (n.latency if n.latency is not None else float("inf")))

    outbounds: list[dict] = []
    for index, node in enumerate(sorted_nodes):
        tag = f"p{index}"
        outbound = copy.deepcopy(node.outbound or {})
        outbound["tag"] = tag
        outbounds.append(outbound)

    # 直连出站固定走 IPv4：本机 IPv6 不可用时，freedom 解析出公网 IPv6 会卡到超时
    outbounds.append({
        "tag": "direct",
        "protocol": "freedom",
        "sockopt": {"domainStrategy": "UseIPv4"},
    })
    outbounds.append({"tag": "block", "protocol": "blackhole"})

    has_proxy = bool(sorted_nodes)
    # 有代理节点时，用 Xray 原生 balancer(leastPing) + observatory 做自动故障转移：
    # observatory 每 10s 探测每个 pX 节点，balancer 总是选延迟最低的「可用」节点，
    # 某个节点探测失败会被自动排除，无需重启/杀进程。
    proxy_route: dict = (
        {"balancerTag": "auto"} if has_proxy else {"outboundTag": "direct"}
    )

    rules: list[dict] = []
    # 1. 内网直连
    rules.append({"type": "field", "ip": "geoip:private", "outboundTag": "direct"})

    # 2. 白名单：用户显式要求直连的（可覆盖后面的国内直连规则）
    w_domains, w_ips = _split_domains_and_ips(whitelist)
    if w_domains:
        rules.append({"type": "field", "domain": w_domains, "outboundTag": "direct"})
    if w_ips:
        rules.append({"type": "field", "ip": w_ips, "outboundTag": "direct"})

    # 3. 黑名单：用户显式要求走代理的（可覆盖国内直连规则）
    b_domains, b_ips = _split_domains_and_ips(blacklist)
    if b_domains:
        rules.append({"type": "field", "domain": b_domains, **proxy_route})
    if b_ips:
        rules.append({"type": "field", "ip": b_ips, **proxy_route})

    # 4. 国内域名直连：geosite:cn 域名库 + 所有 .cn 后缀。
    #    关键：域名请求在 AsIs 策略下不会被解析成 IP，仅靠 ip:geoip:cn 匹配不到
    #    域名，因此必须用域名规则（geosite）来判断国内，否则国内网站也会走隧道。
    rules.append({
        "type": "field",
        "domain": ["geosite:cn", "regexp:.*\\.cn$"],
        "outboundTag": "direct",
    })
    # 5. 国内 IP 直连（配合 IPIfNonMatch：域名未命中域名规则时会解析 IP 再匹配）
    rules.append({"type": "field", "ip": ["geoip:cn"], "outboundTag": "direct"})

    # 6. 其余外网走代理（balancer 自动选当前最优可用节点）
    rules.append({"type": "field", "network": "tcp,udp", **proxy_route})

    inbounds: list[dict] = [
        {
            "tag": "socks-in",
            "listen": host,
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        }
    ]
    if http_port is not None:
        inbounds.append(
            {
                "tag": "http-in",
                "listen": host,
                "port": http_port,
                "protocol": "http",
            }
        )

    routing: dict = {
        # IPIfNonMatch：域名规则未命中时，解析成 IP 再按 geoip 规则判断，
        # 让「国内 IP 直连」也能对以域名形式访问的目标生效。
        "domainStrategy": "IPIfNonMatch",
        "rules": rules,
    }
    config: dict = {
        "log": {"loglevel": log_level},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": routing,
    }
    if has_proxy:
        # 原生观测器：每 10s 通过各节点探测 probeUrl，探测失败/超时的节点自动不参与选择。
        # 探测地址必须选「国内直连不通、只能靠代理」的网站：以前用 www.gstatic.com，
        # 它在国内多数网络可直连，只做国内中转的假节点也能探测成功，于是被 leastPing
        # 一直选中，浏览器访问 google 时反而超时。改用 google 的 204 作为探针。
        config["observatory"] = {
            "subjectSelector": ["p"],
            "probeUrl": "https://www.google.com/generate_204",
            "probeInterval": "10s",
            "enableConcurrency": True,
        }
        routing["balancers"] = [
            {
                "tag": "auto",
                "selector": ["p"],
                "strategy": {"type": "leastPing"},
                # 所有节点都被探测判死时回退直连，避免整条出口直接报错
                "fallbackTag": "direct",
            }
        ]
    return config


def _status_path(out_dir: Path) -> Path:
    return out_dir / "serve_status.json"


def _load_status(out_dir: Path) -> dict | None:
    path = _status_path(out_dir)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _last_test_time(out_dir: Path) -> str:
    """最近一次节点测速时间（ISO），优先 report.json 的 generated_at。"""
    report = out_dir / "report.json"
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
        value = data.get("generated_at")
        if isinstance(value, str) and value:
            return value
    except (OSError, json.JSONDecodeError):
        pass
    proxies = out_dir / "proxies.txt"
    try:
        ts = proxies.stat().st_mtime
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
    except OSError:
        return ""


def _is_process_alive(pid: int) -> bool:
    if os.name == "nt":
        # Windows 上 os.kill(pid, 0) 不可靠，用 tasklist 查
        # 注意：不能用 text=True——tasklist 输出是 GBK，text 模式按 UTF-8 解码
        # 会让 subprocess 内部 reader 线程抛 UnicodeDecodeError 且无法被外层捕获。
        try:
            result = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}"],
                capture_output=True, timeout=3, creationflags=_CREATE_NO_WINDOW,
            )
            return f" {pid} " in _decode_proc(result.stdout)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, OSError):
        return False
    return True


def start_local_proxy(
    alive: list[Node],
    out_dir: Path,
    xray_path: Path,
    socks_port: int,
    http_port: int | None,
    host: str = "127.0.0.1",
    force: bool = False,
    foreground: bool = False,
    system_proxy: bool = False,
) -> int:
    """启动本地 Xray 代理，返回 PID；配置/日志/状态均写入 out_dir。

    system_proxy=True 时，启动后自动开启系统代理（指向本 serve 端口），
    并把开启前的系统代理状态快照进 status，供停止时还原。
    """
    out_dir = out_dir.resolve()
    xray_path = xray_path.resolve()
    status_path = _status_path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    existing = _load_status(out_dir)
    if existing and not force and _is_process_alive(existing.get("pid", 0)):
        pid = existing["pid"]
        log(f"  已有实例在运行(pid={pid})，如需重启请加 --serve-force")
        # 已有实例在跑，但用户要求管理系统代理且之前没管理过 → 现在补上
        if system_proxy and not existing.get("system_proxy_managed"):
            _enable_and_mark_system_proxy(out_dir, status_path, existing, socks_port, http_port)
        return pid
    if existing and _is_process_alive(existing.get("pid", 0)):
        # 即将重新接管：若本次不管理系统代理，则还原旧实例的快照；若管理，则不还原（稍后重设）
        stop_local_proxy(out_dir, restore_system_proxy=not system_proxy)

    if not alive:
        raise XrayError("没有有效节点可供启动本地代理")

    if not _is_port_free(host, socks_port):
        owner = _port_owner_pid(host, socks_port)
        hint = f"（占用者 PID={owner}）" if owner else ""
        raise XrayError(f"SOCKS 端口 {host}:{socks_port} 已被占用{hint}")
    if http_port is not None and not _is_port_free(host, http_port):
        owner = _port_owner_pid(host, http_port)
        hint = f"（占用者 PID={owner}）" if owner else ""
        raise XrayError(f"HTTP 端口 {host}:{http_port} 已被占用{hint}")

    config = generate_serve_config(alive, socks_port, http_port, host, out_dir=out_dir)
    config_path = (out_dir / "serve_config.json").resolve()
    log_path = (out_dir / "serve_xray.log").resolve()
    config_path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")

    log_handle = log_path.open("wb")
    # 确保 Xray 能定位 geoip.dat / geosite.dat（与 xray.exe 同目录），
    # 否则国内分流规则无法加载，所有流量都会落到兜底代理。
    env = os.environ.copy()
    env["XRAY_LOCATION_ASSET"] = str(xray_path.parent)
    kwargs: dict = {
        "stdout": log_handle,
        "stderr": subprocess.STDOUT,
        "cwd": str(out_dir),
        "env": env,
    }
    if os.name == "nt":
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP 让 Xray 完全脱离 Python 进程组，
        # 再加 CREATE_NO_WINDOW 确保不会弹出控制台窗口
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | _CREATE_NO_WINDOW
        )
        kwargs["close_fds"] = True
    else:
        kwargs["start_new_session"] = True
    if foreground:
        kwargs["stdout"] = None
        kwargs["stderr"] = None

    try:
        process = subprocess.Popen([str(xray_path), "run", "-c", str(config_path)], **kwargs)
    except OSError as exc:
        raise XrayError(f"Xray 启动失败: {short_error(exc)}") from exc

    # 等端口就绪
    exited_early = False
    deadline = time.time() + 10
    pending = {socks_port}
    if http_port is not None:
        pending.add(http_port)
    while time.time() < deadline and pending:
        if process.poll() is not None:
            exited_early = True
            break
        try:
            with socket.create_connection((host, min(pending)), timeout=0.5):
                pending.clear()
        except OSError:
            time.sleep(0.2)

    if exited_early:
        log_handle.close()
        log(f"  Xray 启动后立即退出，日志见 {log_path}")
        return 0

    pid = process.pid
    # 与 generate_serve_config 相同的排序，保证 tag pN 指向正确的节点
    sorted_nodes = sorted(
        alive, key=lambda n: (n.latency if n.latency is not None else float("inf"))
    )
    tag_map = {
        f"p{i}": {
            "name": n.name or n.host,
            "scheme": n.scheme,
            "host": n.host,
            "port": n.port,
            "latency": n.latency,
        }
        for i, n in enumerate(sorted_nodes)
    }
    status_data: dict = {
        "pid": pid,
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "socks": f"{host}:{socks_port}",
        "http": f"{host}:{http_port}" if http_port is not None else None,
        "host": host,
        "socks_port": socks_port,
        "http_port": http_port,
        "config": str(config_path),
        "log": str(log_path),
        "node_count": len(alive),
        "alive_raw": [n.raw for n in alive],
        "alive_nodes": [
            {
                "raw": n.raw,
                "scheme": n.scheme,
                "host": n.host,
                "port": n.port,
                "name": n.name,
                "latency": n.latency,
            }
            for n in alive
        ],
        "tag_map": tag_map,
        "xray": str(xray_path),
    }
    if system_proxy:
        _enable_and_mark_system_proxy(out_dir, status_path, status_data, socks_port, http_port)
    else:
        status_path.write_text(
            json.dumps(status_data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    return pid


def _enable_and_mark_system_proxy(
    out_dir: Path,
    status_path: Path,
    status_data: dict,
    socks_port: int,
    http_port: int | None,
) -> None:
    """快照当前系统代理 → 写入我们的配置 → 把快照和 managed 标记存进 status。"""
    prev = get_system_proxy()
    if not prev.get("supported"):
        log(f"  系统代理自动开关在当前平台不可用，已跳过({_proxy_platform()})")
        status_data["system_proxy_managed"] = False
        status_path.write_text(
            json.dumps(status_data, ensure_ascii=False, indent=2), encoding="utf-8",
        )
        return
    parts: list[str] = []
    if http_port:
        parts.append(f"http=127.0.0.1:{http_port}")
        parts.append(f"https=127.0.0.1:{http_port}")
    if socks_port:
        parts.append(f"socks=127.0.0.1:{socks_port}")
    snapshot = _snapshot_system_proxy()
    ok = set_system_proxy(True, socks_port=socks_port, http_port=http_port)
    status_data["system_proxy_managed"] = bool(ok)
    status_data["system_proxy_prev"] = snapshot if ok else None
    status_path.write_text(
        json.dumps(status_data, ensure_ascii=False, indent=2), encoding="utf-8",
    )
    if ok:
        log(f"  系统代理: 已开启 ({';'.join(parts) or '无可用端口'})")
    else:
        log(f"  系统代理: 开启失败")


def apply_system_proxy(
    out_dir: Path, enable: bool, override: str | None = None
) -> dict:
    """对已运行的 serve 实例开启/关闭系统代理，并同步 managed 标记与快照。

    供 Web UI 和 GUI 调用：无需重启 xray，立即生效。
    - enable=True：把系统代理指向本实例的 socks/http 端口；首次开启时快照
      当前系统代理状态，写入 serve_status.json（system_proxy_prev / managed），
      供停止时还原。
    - enable=False：还原到开启前的快照（无快照则直接禁用），并清除 managed 标记。
    返回 {"ok": bool, "state": 当前系统代理状态}。
    """
    status_path = _status_path(out_dir)
    status = _load_status(out_dir) or {}
    if not status.get("pid"):
        return {"ok": False, "error": "没有运行中的 serve 实例"}
    if enable:
        socks = status.get("socks_port")
        http = status.get("http_port") or None
        if not socks and not http:
            return {"ok": False, "error": "serve 实例无可用代理端口"}
        # 尚未管理过时，快照当前系统代理状态，供之后还原
        prev = status.get("system_proxy_prev")
        if prev is None:
            prev = _snapshot_system_proxy()
        ok = set_system_proxy(True, socks_port=socks, http_port=http, override=override)
        status["system_proxy_managed"] = bool(ok)
        if ok:
            status["system_proxy_prev"] = prev
    else:
        prev = status.get("system_proxy_prev")
        ok = _restore_system_proxy_state(prev) if prev else set_system_proxy(False)
        status["system_proxy_managed"] = False
    status_path.write_text(
        json.dumps(status, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return {"ok": bool(ok), "state": get_system_proxy()}


def stop_local_proxy(out_dir: Path, restore_system_proxy: bool = True) -> bool:
    """停止本地 Xray 代理。

    restore_system_proxy=True（默认）时，若本实例曾自动开启系统代理，
    会把系统代理还原到开启前的快照状态，避免破坏用户原有配置。
    reload 场景传 False，避免重启过程中闪烁。
    """
    status = _load_status(out_dir)
    if not status:
        return False
    pid = status.get("pid", 0)
    if os.name == "nt":
        # 不能只看 taskkill 返回码：/F 只是发了终止信号，进程（尤其有活跃连接
        # 的 xray）可能还没真正退出，端口也没释放。先优雅终止进程树，等它真死，
        # 不退再强杀，最后确认进程确实消失。
        def _gone() -> bool:
            return not _is_process_alive(pid)

        subprocess.run(
            ["taskkill", "/T", "/PID", str(pid)],
            capture_output=True, creationflags=_CREATE_NO_WINDOW,
        )
        for _ in range(20):  # 最多 ~3 秒优雅退出
            if _gone():
                break
            time.sleep(0.15)
        if not _gone():
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True, creationflags=_CREATE_NO_WINDOW,
            )
        for _ in range(40):  # 最多再等 ~6 秒确认退出
            if _gone():
                break
            time.sleep(0.15)
        killed = _gone()
        if not killed:
            log(f"  警告: 进程 {pid} 未能被终止，端口可能仍被占用")
    else:
        killed = False
        if _is_process_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            for _ in range(25):
                if not _is_process_alive(pid):
                    break
                time.sleep(0.2)
            if _is_process_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            killed = True

    # 还原系统代理到开启前的快照（仅当本实例管理过且调用方要求还原）
    if restore_system_proxy and status.get("system_proxy_managed"):
        prev = status.get("system_proxy_prev")
        if _restore_system_proxy_state(prev):
            log("  系统代理: 已还原到开启前状态")
        else:
            log("  系统代理: 还原失败，请手动检查系统代理设置")

    _status_path(out_dir).unlink(missing_ok=True)
    return killed


def reload_local_proxy(out_dir: Path) -> bool:
    """重写 serve_config.json 并重启 Xray（Xray 26+ 无热重载 API）。"""
    status = _load_status(out_dir)
    if not status:
        return False
    alive_raw = status.get("alive_raw") or []
    xray_path = Path(status.get("xray") or "bin/xray")
    socks = status.get("socks_port", 1080)
    http = status.get("http_port")
    host = status.get("host", "127.0.0.1")

    nodes: list[Node] = []
    for uri in alive_raw:
        node = parse_proxy_uri(uri)
        if node.outbound is not None:
            nodes.append(node)

    config = generate_serve_config(nodes, socks, http, host, out_dir=out_dir)
    config_path = (out_dir / "serve_config.json").resolve()
    config_path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")

    pid = status.get("pid", 0)
    if _is_process_alive(pid):
        # reload 只重启进程，不还原系统代理（端口不变，ProxyServer 仍有效）
        stop_local_proxy(out_dir, restore_system_proxy=False)

    # 等端口释放再启动（Windows 上有活跃连接时端口释放可能较慢）
    for _ in range(80):
        socks_free = _is_port_free(host, socks)
        http_free = http is None or _is_port_free(host, http)
        if socks_free and http_free:
            break
        time.sleep(0.25)

    # 端口仍被占：诊断是谁占着，若是残留 xray 则补杀一次
    if not _is_port_free(host, socks) or (http is not None and not _is_port_free(host, http)):
        owner = _port_owner_pid(host, socks) or (http and _port_owner_pid(host, http))
        if owner and owner != pid and _is_process_alive(owner):
            name = _pid_process_name(owner)
            if "xray" in name:
                log(f"  端口仍被残留 xray(PID={owner}) 占用，补杀一次...")
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(owner)],
                    capture_output=True, creationflags=_CREATE_NO_WINDOW,
                )
                for _ in range(30):
                    if _is_port_free(host, socks):
                        break
                    time.sleep(0.25)
            else:
                log(f"  端口被其他程序占用: PID={owner} ({name})，无法自动释放，请关闭该程序或换端口")

    new_pid = start_local_proxy(
        alive=nodes, out_dir=out_dir, xray_path=xray_path.resolve(),
        socks_port=socks, http_port=http, host=host, force=True,
    )
    # reload 会重建 status，需保留「系统代理由本实例管理」的标记，否则之后停止不会还原
    if new_pid > 0 and status.get("system_proxy_managed"):
        st = _load_status(out_dir) or {}
        st["system_proxy_managed"] = True
        st["system_proxy_prev"] = status.get("system_proxy_prev")
        _status_path(out_dir).write_text(
            json.dumps(st, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    return new_pid > 0


def probe_direct_connectivity(
    targets: list[str],
    out_dir: Path,
    interval_seconds: int = 60,
    stop_event: threading.Event | None = None,
) -> None:
    """后台线程：周期性测试外网目标是否可直连，更新白/黑名单并 reload Xray。"""
    import urllib.request as _ur  # 线程内延迟引入

    out_dir = out_dir.resolve()
    last_whitelist: set[str] = set(_load_list_file(_cache_path(out_dir, SERVE_WHITELIST)))
    last_blacklist: set[str] = set(_load_list_file(_cache_path(out_dir, SERVE_BLACKLIST)))

    probe_urls = targets or ["https://cp.cloudflare.com/generate_204", "https://www.google.com/generate_204"]

    while stop_event is None or not stop_event.is_set():
        try:
            whitelist: set[str] = set(_load_list_file(_cache_path(out_dir, SERVE_WHITELIST)))
            blacklist: set[str] = set(_load_list_file(_cache_path(out_dir, SERVE_BLACKLIST)))

            reachable: list[str] = []
            unreachable: list[str] = []
            for url in probe_urls:
                host_name = urllib.parse.urlparse(url).hostname or ""
                if not host_name:
                    continue
                try:
                    with _ur.urlopen(url, timeout=4) as resp:
                        if resp.status < 500:
                            reachable.append(host_name)
                            continue
                except Exception:
                    pass
                unreachable.append(host_name)

            changed = False
            for host_name in reachable:
                if host_name not in whitelist:
                    whitelist.add(host_name)
                    blacklist.discard(host_name)
                    changed = True
            for host_name in unreachable:
                if host_name not in blacklist:
                    blacklist.add(host_name)
                    whitelist.discard(host_name)
                    changed = True

            if changed:
                _save_list_file(_cache_path(out_dir, SERVE_WHITELIST), sorted(whitelist))
                _save_list_file(_cache_path(out_dir, SERVE_BLACKLIST), sorted(blacklist))
                probe_state = {
                    "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "reachable": reachable,
                    "unreachable": unreachable,
                }
                _cache_path(out_dir, SERVE_PROBES).write_text(
                    json.dumps(probe_state, ensure_ascii=False, indent=2), encoding="utf-8"
                )
                log(f"  [探测] 直连={reachable} 不可直连={unreachable}，更新白/黑名单")
                try:
                    reload_local_proxy(out_dir)
                except Exception as exc:
                    log(f"  [探测] reload Xray 失败: {short_error(exc)}")

        except Exception as exc:
            log(f"  [探测] 出错: {short_error(exc)}")

        # 重新读状态看是否该停
        if stop_event is not None and stop_event.wait(interval_seconds):
            break
        if stop_event is None:
            time.sleep(interval_seconds)


def _pick_serve_host(host_arg: str, status: dict | None) -> str:
    return status.get("host", host_arg) if status else host_arg


def _serialize_nodes(nodes: list[Node]) -> list[dict]:
    return [
        {
            "raw": n.raw, "scheme": n.scheme, "host": n.host, "port": n.port,
            "name": n.name, "latency": n.latency,
        }
        for n in nodes
    ]


# --------------------------------------------------------------------------- #
# GEO 分流数据更新（geoip.dat / geosite.dat）
# --------------------------------------------------------------------------- #
def _geo_asset_dir(out_dir: Path) -> Path:
    """geoip.dat / geosite.dat 所在目录（与 xray 可执行文件同目录）。"""
    status = _load_status(out_dir) or {}
    xray_str = status.get("xray")
    xp = Path(xray_str) if xray_str else _default_xray_path()
    if not xp.exists():
        xp = _default_xray_path()
    return xp.resolve().parent


def _fmt_geo_version(ver: str | None) -> str | None:
    """把 202611262204 这类版本串格式化为 2026-11-26 22:04。"""
    if not ver or len(ver) < 8 or not ver[:8].isdigit():
        return None
    y, m, d = ver[0:4], ver[4:6], ver[6:8]
    if len(ver) >= 12 and ver[8:12].isdigit():
        return f"{y}-{m}-{d} {ver[8:10]}:{ver[10:12]}"
    return f"{y}-{m}-{d}"


def _geo_local_info(asset_dir: Path, meta: dict) -> dict:
    def _mtime(name: str) -> str | None:
        p = asset_dir / name
        if not p.exists():
            return None
        try:
            return datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
        except OSError:
            return None

    return {
        "geoip_mtime": _mtime("geoip.dat"),
        "geosite_mtime": _mtime("geosite.dat"),
        "version": meta.get("version"),
        "updated_at": meta.get("updated_at"),
        "date": _fmt_geo_version(meta.get("version")),
    }


def _urlopen_geo(url: str, timeout: float, proxy_url: str | None):
    req = urllib.request.Request(url, headers={"User-Agent": "proxy-sync/1.0"})
    if proxy_url:
        handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    else:
        handler = urllib.request.ProxyHandler({})  # 忽略环境变量代理，强制直连
    opener = urllib.request.build_opener(
        handler, urllib.request.HTTPSHandler(context=_ssl_context())
    )
    return opener.open(req, timeout=timeout)


def _geo_remote_info(timeout: float = 12.0, proxy_url: str | None = None) -> dict:
    """查询远端最新 GEO 版本。

    有本地代理时优先走代理（GitHub 多数网络下被墙，直连会超时）；
    无代理时尝试 jsDelivr 版本 API（国内通常可直连）。
    """
    attempts: list[tuple[str, str | None, str]] = []
    if proxy_url:
        attempts.append((GEO_GH_API, proxy_url, "github-via-proxy"))
        attempts.append((GEO_PKG_API, proxy_url, "jsdelivr-via-proxy"))
    attempts.append((GEO_PKG_API, None, "jsdelivr-direct"))
    errors: list[str] = []
    for url, proxy, tag in attempts:
        try:
            with _urlopen_geo(url, timeout, proxy) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if tag.startswith("github"):
                ver = (data.get("tag_name") or "").strip() or None
            else:
                versions = data.get("versions") or []
                ver = versions[0] if versions else None
            if not ver:
                raise ValueError("未返回版本号")
            return {"version": ver, "date": _fmt_geo_version(ver), "source": tag}
        except Exception as exc:
            errors.append(f"{tag}: {short_error(exc)}")
    raise XrayError("获取远端 GEO 版本失败（可先启动代理再试）: " + "; ".join(errors))


def _geo_download_via(url: str, dest: Path, timeout: float, proxy_url: str | None) -> None:
    with _urlopen_geo(url, timeout, proxy_url) as resp, dest.open("wb") as fh:
        shutil.copyfileobj(resp, fh)
    if dest.stat().st_size < 1024:
        raise ValueError("下载文件过小，可能不是有效 dat")


def _geo_download(
    name: str, version: str, dest: Path, timeout: float, proxy_url: str | None
) -> None:
    gh = GEO_GH_TMPL.format(ver=version, name=name)
    cdn = [
        GEO_CDN_TMPL.format(ver=version, name=name),
        GEO_CDN_TMPL.format(ver=version, name=name).replace(
            "cdn.jsdelivr.net", "testingcf.jsdelivr.net"
        ),
        GEO_CDN_TMPL.format(ver=version, name=name).replace(
            "cdn.jsdelivr.net", "fastly.jsdelivr.net"
        ),
    ]
    last: Exception | None = None
    # 1) 有代理：优先走代理的 GitHub 源（最稳定），失败再走代理的 jsDelivr
    if proxy_url:
        for url in [gh] + cdn:
            try:
                _geo_download_via(url, dest, timeout, proxy_url)
                return
            except Exception as exc:
                last = exc
                dest.unlink(missing_ok=True)
    # 2) 无代理：jsDelivr 直连（轮询多个 CDN 节点，短超时）
    for url in cdn:
        try:
            _geo_download_via(url, dest, min(timeout, 45), None)
            return
        except Exception as exc:
            last = exc
            dest.unlink(missing_ok=True)
    # 3) 最后尝试 GitHub 源（_download 会自动加 ghproxy 镜像）
    try:
        _download(gh, dest, timeout=min(timeout, 120))
        if dest.exists() and dest.stat().st_size >= 1024:
            return
    except Exception as exc:
        last = exc
    dest.unlink(missing_ok=True)
    raise XrayError(f"下载 {name} 失败: {short_error(last) if last else '未知错误'}")


def _os_replace_retry(src: Path, dst: Path, tries: int = 12) -> None:
    """Windows 上文件可能被占用，带重试地原子替换。"""
    for i in range(tries):
        try:
            os.replace(src, dst)
            return
        except OSError:
            if i == tries - 1:
                raise
            time.sleep(0.25)


def refresh_geo_assets(out_dir: Path, force: bool = False) -> dict:
    """检查并刷新 geoip.dat / geosite.dat。

    已是最新且非 force 时返回 updated=False，不下载任何文件。
    更新后若 Xray 正在运行，会重启以加载新数据（保留系统代理标记）。
    """
    out_dir = out_dir.resolve()
    status = _load_status(out_dir) or {}
    asset_dir = _geo_asset_dir(out_dir)
    meta_path = out_dir / "geo_meta.json"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        meta = {}
    local_before = _geo_local_info(asset_dir, meta)

    # 变量探测本地是否需要代理（直连 jsDelivr 通常即可）
    proxy_url = None
    http_port = status.get("http_port")
    host = status.get("host", "127.0.0.1")
    if http_port and not _is_port_free(host, http_port):
        proxy_url = f"http://{host}:{http_port}"

    remote = _geo_remote_info(proxy_url=proxy_url)

    if not force and meta.get("version") and meta["version"] == remote["version"]:
        return {
            "ok": True, "updated": False,
            "version": remote["version"], "date": remote["date"],
            "local": local_before, "remote": remote,
            "message": f"已是最新（{remote['date']}），无需刷新",
        }

    temps: dict[str, Path] = {}
    try:
        for name in ("geoip.dat", "geosite.dat"):
            tmp = asset_dir / (name + ".tmp")
            _geo_download(name, remote["version"], tmp, timeout=180, proxy_url=proxy_url)
            temps[name] = tmp
    except Exception:
        for tmp in temps.values():
            tmp.unlink(missing_ok=True)
        raise

    was_running = bool(status.get("pid") and _is_process_alive(status["pid"]))
    if was_running:
        # 文件被 xray 占用时无法替换，先停（不还原系统代理）
        stop_local_proxy(out_dir, restore_system_proxy=False)
    try:
        for name, tmp in temps.items():
            _os_replace_retry(tmp, asset_dir / name)
    finally:
        for tmp in temps.values():
            tmp.unlink(missing_ok=True)

    meta = {
        "version": remote["version"],
        "date": remote["date"],
        "updated_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S"),
        "source": "jsDelivr(Loyalsoldier/v2ray-rules-dat)",
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    restarted = False
    if was_running:
        nodes = []
        for uri in status.get("alive_raw") or []:
            node = parse_proxy_uri(uri)
            if node.outbound is not None:
                nodes.append(node)
        if nodes:
            xray_path = Path(status.get("xray")) if status.get("xray") else _default_xray_path()
            new_pid = start_local_proxy(
                nodes, out_dir, xray_path.resolve(),
                status.get("socks_port", 1080), status.get("http_port"),
                status.get("host", "127.0.0.1"), force=True,
            )
            if new_pid > 0 and status.get("system_proxy_managed"):
                st = _load_status(out_dir) or {}
                st["system_proxy_managed"] = True
                st["system_proxy_prev"] = status.get("system_proxy_prev")
                _status_path(out_dir).write_text(
                    json.dumps(st, ensure_ascii=False, indent=2), encoding="utf-8"
                )
            restarted = new_pid > 0

    return {
        "ok": True, "updated": True,
        "version": remote["version"], "date": remote["date"],
        "local": _geo_local_info(asset_dir, meta), "remote": remote,
        "restarted": restarted,
        "message": f"已更新到 {remote['date']}" + ("，Xray 已重启加载新数据" if restarted else ""),
    }


def run_webui(out_dir: Path, port: int = 8765) -> None:
    """启动 Flask 最小 Web UI：查看/编辑白黑名单、查看节点状态、触发 reload。"""
    if not _FLASK_AVAILABLE:
        raise XrayError(
            "Web UI 需要 Flask: python -m pip install Flask"
        )
    out_dir = out_dir.resolve()
    app = Flask(f"proxy_sync_{out_dir.name}")

    def _ui_page() -> str:
        return """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>FreeProxySync 代理服务</title>
<style>
:root{--bg:#f5f6f8;--card:#fff;--line:#e6e8eb;--text:#1f2328;--muted:#6b7280;--brand:#1a73e8;--ok:#16a34a;--warn:#d97706;--err:#dc2626;--radius:12px}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",Helvetica,Arial,sans-serif;font-size:14px}
.wrap{max-width:1080px;margin:0 auto;padding:20px 18px 48px}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px}
h1{font-size:20px;margin:0;font-weight:650}
h2{font-size:15px;margin:0 0 10px;font-weight:600}
.pill{font-size:12px;padding:4px 10px;border-radius:999px;background:#e5e7eb;color:#374151}
.pill.on{background:#dcfce7;color:#166534}
.pill.off{background:#fee2e2;color:#991b1b}
.tabs{position:sticky;top:10px;z-index:20;display:flex;gap:4px;padding:6px;margin-bottom:18px;background:rgba(255,255,255,.88);backdrop-filter:blur(10px);border:1px solid var(--line);border-radius:999px;box-shadow:0 6px 20px rgba(15,23,42,.08);overflow-x:auto}
.tab{border:0;background:transparent;color:#4b5563;padding:8px 16px;border-radius:999px;cursor:pointer;font-size:13px;white-space:nowrap;transition:.15s}
.tab:hover{background:#f0f2f5}
.tab.active{background:var(--brand);color:#fff;box-shadow:0 2px 10px rgba(26,115,232,.35)}
.tabpane{display:none}
.tabpane.active{display:block;animation:fade .16s ease}
@keyframes fade{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:16px;margin-bottom:16px;box-shadow:0 1px 2px rgba(15,23,42,.04)}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.row+.row{margin-top:10px}
.spread{justify-content:space-between}
.muted{color:var(--muted);font-size:12px}
button{background:var(--brand);color:#fff;border:0;padding:8px 16px;border-radius:8px;cursor:pointer;font-size:13px;transition:.15s}
button:hover{filter:brightness(.94)}
button.secondary{background:#5f6368}
button.danger{background:var(--err)}
button.small{padding:6px 12px;font-size:12px}
input,select{font:inherit;border:1px solid #d7dbe0;border-radius:8px;padding:7px 10px;background:#fff;color:inherit}
input:focus,select:focus,textarea:focus{outline:2px solid rgba(26,115,232,.25);border-color:var(--brand)}
textarea{width:100%;height:170px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;line-height:1.5;border:1px solid #d7dbe0;border-radius:8px;padding:10px;resize:vertical}
.statusbox{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px}
.kv{display:flex;justify-content:space-between;gap:10px;padding:8px 10px;background:#f8fafc;border:1px solid #eef1f4;border-radius:8px;font-size:13px}
.kv b{font-weight:600;color:#111827;text-align:right;word-break:break-all}
details{margin-top:10px}
summary{cursor:pointer;color:var(--muted);font-size:12px}
pre.raw{background:#0f172a;color:#cbd5e1;padding:12px;border-radius:8px;font-size:12px;overflow:auto;margin:8px 0 0;max-height:260px}
.node{display:flex;justify-content:space-between;gap:10px;padding:8px 2px;border-bottom:1px solid #f1f3f5;font-size:13px}
.node:last-child{border-bottom:0}
.tag{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;margin-right:6px}
.tag-proxy{background:#e3f2fd;color:#1565c0}
.tag-direct{background:#e8f5e9;color:#2e7d32}
.tag-block{background:#ffebee;color:#c62828}
.ok{color:var(--ok)}.warn{color:var(--warn)}.err{color:var(--err)}
.tablewrap{max-height:340px;overflow:auto;border:1px solid #f1f3f5;border-radius:8px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #f1f3f5;white-space:nowrap}
th{position:sticky;top:0;background:#fafbfc;color:var(--muted);font-weight:600;z-index:1}
tbody tr:hover{background:#fafbfc}
.logpre{height:360px;overflow:auto;background:#0f172a;color:#d4d4d4;padding:10px;border-radius:8px;font-size:12px;margin:10px 0 0;white-space:pre-wrap;word-break:break-all;line-height:1.45}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.grid2>.card{margin-bottom:0}
.empty{padding:16px;text-align:center;color:var(--muted)}
code{background:#f1f3f5;padding:1px 5px;border-radius:4px;font-size:12px}
@media(max-width:820px){.grid2{grid-template-columns:1fr}.wrap{padding:14px 12px 40px}.tabs{top:4px}}
</style></head><body>
<div class="wrap">
<header>
  <div><h1>FreeProxySync</h1><div class="muted">本地代理 · 智能分流 · 实时观测</div></div>
  <span id="runpill" class="pill">检测中…</span>
</header>

<nav class="tabs" id="tabs">
  <button class="tab" data-tab="overview">概览</button>
  <button class="tab" data-tab="requests">请求通道</button>
  <button class="tab" data-tab="logs">日志监控</button>
  <button class="tab" data-tab="routing">分流与节点</button>
  <button class="tab" data-tab="settings">系统与数据</button>
</nav>

<section class="tabpane" id="tab-overview">
  <div class="card">
    <div class="row spread"><h2 style="margin:0">运行状态</h2>
      <div class="row"><button class="small" onclick="reloadCfg()">重载配置</button>
      <button class="small danger" onclick="stop()">停止代理</button></div></div>
    <div id="status" class="statusbox"><div class="empty">加载中…</div></div>
  </div>
  <div class="card">
    <h2>分流说明</h2>
    <p class="muted" style="margin:0;line-height:1.8">
      国内域名/IP 默认直连（geosite:cn、geoip:cn），其余流量经负载均衡自动选择延迟最低且可用的节点。<br>
      白名单强制直连、黑名单强制走代理，保存后自动 reload。
    </p>
  </div>
</section>

<section class="tabpane" id="tab-requests">
  <div class="card">
    <div class="row spread"><h2 style="margin:0">请求通道</h2><span class="muted">每 2 秒刷新</span></div>
    <p class="muted" style="margin:6px 0 10px">实时解析代理访问日志，确认某个网站此刻经过哪个节点。</p>
    <div class="tablewrap"><table>
      <thead><tr><th>时间</th><th>目标</th><th>入口</th><th>通道</th><th>节点</th></tr></thead>
      <tbody id="reqbody"><tr><td colspan="5" class="muted">加载中…</td></tr></tbody>
    </table></div>
  </div>
</section>

<section class="tabpane" id="tab-logs">
  <div class="card">
    <div class="row spread"><h2 style="margin:0">日志监控</h2>
      <div class="row">
        <select id="logfile" onchange="logReset()"></select>
        <label class="muted"><input type="checkbox" id="logfollow" checked> 自动跟随</label>
        <button class="small secondary" onclick="logReset()">重新加载</button>
        <span class="muted" id="logstat"></span>
      </div></div>
    <pre id="logview" class="logpre"></pre>
  </div>
</section>

<section class="tabpane" id="tab-routing">
  <div class="card">
    <h2>有效节点</h2>
    <div id="nodes"><div class="empty">加载中…</div></div>
  </div>
  <div class="grid2">
    <div class="card">
      <h2>白名单（强制直连）</h2>
      <p class="muted" style="margin:0 0 8px">每行一条域名/IP/CIDR，保存后自动重载</p>
      <textarea id="whitelist" placeholder="example.com&#10;1.2.3.4&#10;10.0.0.0/8"></textarea>
      <div class="row" style="margin-top:10px"><button class="small" onclick="saveList('whitelist')">保存白名单</button></div>
    </div>
    <div class="card">
      <h2>黑名单（强制走代理）</h2>
      <p class="muted" style="margin:0 0 8px">每行一条域名/IP/CIDR，保存后自动重载</p>
      <textarea id="blacklist" placeholder="google.com&#10;8.8.8.8"></textarea>
      <div class="row" style="margin-top:10px"><button class="small" onclick="saveList('blacklist')">保存黑名单</button></div>
    </div>
  </div>
</section>

<section class="tabpane" id="tab-settings">
  <div class="card">
    <h2>系统代理</h2>
    <div id="sysproxy" class="muted">加载中…</div>
    <div class="row" style="margin-top:10px">
      <button class="small" onclick="sysProxy(true)">开启系统代理</button>
      <button class="small secondary" onclick="sysProxy(false)">关闭系统代理</button>
    </div>
    <div class="row" style="margin-top:10px">
      <span class="muted">绕过列表（ProxyOverride）</span>
      <input id="override" style="flex:1;min-width:220px" value="&lt;local&gt;;localhost;127.*;192.168.*;10.*;172.16.*.*;::1;*.local">
    </div>
  </div>
  <div class="card">
    <div class="row spread"><h2 style="margin:0">GEO 分流数据</h2><span class="muted">geoip.dat / geosite.dat</span></div>
    <div id="geoinfo" class="muted" style="margin-top:8px">加载中…</div>
    <div class="row" style="margin-top:10px">
      <button class="small" onclick="refreshGeo()">刷新 GEO 数据</button>
      <span class="muted">数据源：Loyalsoldier/v2ray-rules-dat</span>
    </div>
  </div>
</section>
</div>
<script>
async function get(path){const r=await fetch(path);return r.ok?r.json():null}
async function put(path,body){const r=await fetch(path,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({content:body})});return r.ok}
async function post(path){const r=await fetch(path,{method:'POST'});return r.ok}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function addr(host,port){if(!port)return '';const h=host||'127.0.0.1';return String(h).includes(':')?h:(h+':'+port)}
function fmtTime(s){if(!s)return '-';const d=new Date(s);if(isNaN(d.getTime()))return String(s);const p=n=>String(n).padStart(2,'0');return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`}
async function refresh(){
  const st=await get('/api/status');
  const box=document.getElementById('status');
  const pill=document.getElementById('runpill');
  const running=!!st&&!st.error;
  pill.className='pill '+(running?'on':'off');
  pill.textContent=running?'运行中':'未运行';
  if(!running){
    box.innerHTML='<div class="empty">代理未运行，可在启动器中一键启动</div>'
      +(st&&st.tested_at?`<div class="kv"><span>最近测速</span><b>${esc(fmtTime(st.tested_at))}</b></div>`:'');
  }else{
    const rows=[
      ['进程 PID',st.pid],
      ['启动时间',fmtTime(st.started_at)],
      ['最近测速',fmtTime(st.tested_at)],
      ['SOCKS',addr(st.socks,st.socks_port)||'-'],
      ['HTTP',addr(st.http,st.http_port)||'未启用'],
      ['节点数',st.node_count],
      ['系统代理',st.system_proxy_managed?'已接管（停止时还原）':'未接管'],
      ['配置文件',st.config],
      ['Xray',st.xray],
    ];
    box.innerHTML=rows.map(r=>`<div class="kv"><span>${esc(r[0])}</span><b>${esc(r[1]==null||r[1]===''?'-':r[1])}</b></div>`).join('')
      +`<details style="grid-column:1/-1"><summary>查看原始状态 JSON</summary><pre class="raw">${esc(JSON.stringify(st,null,2))}</pre></details>`;
  }
  const ns=await get('/api/nodes');
  document.getElementById('nodes').innerHTML=(ns||[]).map((n,i)=>
    `<div class="node"><span>#${i} <b>${esc(n.scheme)}</b> ${esc(n.host)}:${n.port}
      <span class="tag tag-proxy">代理 ${n.latency!=null?n.latency.toFixed(0)+'ms':'?'}</span></span>
      <span>${esc(n.name||'')}</span></div>`).join('')||'<div class="warn">无有效节点</div>';
  const w=await get('/api/whitelist');const b=await get('/api/blacklist');
  document.getElementById('whitelist').value=(w||[]).join('\\n');
  document.getElementById('blacklist').value=(b||[]).join('\\n');
  await refreshSysProxy();
}
async function refreshSysProxy(){
  const sp=await get('/api/system-proxy');
  if(!sp){document.getElementById('sysproxy').innerHTML='<span class="err">读取失败</span>';return}
  if(!sp.supported){document.getElementById('sysproxy').innerHTML='<span class="warn">当前系统不支持自动设置系统代理</span>';return}
  const badge=sp.enabled?'<span class="tag tag-direct">已开启</span>':'<span class="tag tag-block">已关闭</span>';
  const target=sp.server?esc(sp.server):'<span style="color:#999">未设置</span>';
  const ovr=sp.override?esc(sp.override):'';
  document.getElementById('sysproxy').innerHTML=
    `${badge} 当前 ProxyServer：<code>${target}</code><br>`+
    `<span style="font-size:12px;color:#888">本 serve 端口：SOCKS ${esc(sp.socks_target||'-')} / HTTP ${esc(sp.http_target||'未启用')}</span>`;
  if(ovr)document.getElementById('override').value=ovr;
}
async function sysProxy(enable){
  const body=JSON.stringify({enable:enable,override:document.getElementById('override').value});
  const r=await fetch('/api/system-proxy',{method:'POST',headers:{'Content-Type':'application/json'},body});
  const j=await r.json().catch(()=>({}));
  alert(j.ok?(enable?'系统代理已开启':'系统代理已关闭'):('操作失败：'+(j.error||'未知错误')));
  await refreshSysProxy();
}
async function saveList(name){const el=document.getElementById(name);const ok=await put('/api/'+name,el.value);alert(ok?'已保存并触发重载':'保存失败');await refresh()}
async function reloadCfg(){const ok=await post('/api/reload');alert(ok?'已重载':'重载失败');await refresh()}
async function stop(){const ok=await post('/api/stop');alert(ok?'已停止':'失败');await refresh()}
refresh();setInterval(refresh,30000);
// ---- 日志监控 ----
let logOffset=0, logName=null;
async function loadLogList(){
  const fs=await get('/api/logs')||[];
  const sel=document.getElementById('logfile');
  const cur=sel.value||logName;
  sel.innerHTML=fs.map(f=>`<option value="${esc(f.name)}">${esc(f.name)} (${(f.size/1024).toFixed(0)}KB)</option>`).join('')||'<option value="">(无 .log 文件)</option>';
  if(cur&&fs.some(f=>f.name===cur))sel.value=cur;
  logName=sel.value;
}
function logReset(){
  logOffset=0;logName=document.getElementById('logfile').value;
  document.getElementById('logview').textContent='';pollLog(true);
}
async function pollLog(initial){
  const pane=document.getElementById('tab-logs');
  if(!pane||!pane.classList.contains('active'))return;
  const name=document.getElementById('logfile').value;
  if(!name)return;
  if(name!==logName){logName=name;logOffset=0;document.getElementById('logview').textContent='';}
  const j=await get(`/api/logs/tail?name=${encodeURIComponent(name)}&offset=${logOffset}`);
  if(!j)return;
  if((j.offset||0)<logOffset){logOffset=0;}
  if(j.lines&&j.lines.length){
    const el=document.getElementById('logview');
    const atBottom=el.scrollTop+el.clientHeight>=el.scrollHeight-30;
    el.textContent+=j.lines.join('\\n')+'\\n';
    const lines=el.textContent.split('\\n');
    if(lines.length>4000)el.textContent=lines.slice(-3000).join('\\n');
    if((initial||document.getElementById('logfollow').checked)&&atBottom)el.scrollTop=el.scrollHeight;
  }
  logOffset=j.offset||0;
  document.getElementById('logstat').textContent=`共 ${((j.size||0)/1024).toFixed(0)}KB`;
}
// ---- 请求通道 ----
async function refreshRequests(){
  const j=await get('/api/requests');
  if(!j)return;
  const tb=document.getElementById('reqbody');
  const items=j.items||[];
  tb.innerHTML=items.map(it=>{
    const ch=it.outbound==='direct'?'直连':(it.outbound==='block'?'拦截':it.outbound);
    const cls=it.outbound==='direct'?'tag-direct':(it.outbound==='block'?'tag-block':'tag-proxy');
    return `<tr><td>${esc(it.time)}</td><td>${esc(it.host)}:${it.port}</td><td>${esc(it.inbound)}</td>`+
      `<td><span class="tag ${cls}">${esc(ch)}</span></td><td>${esc(it.node||'')}</td></tr>`;
  }).join('')||'<tr><td colspan="5" class="hint">暂无请求（代理日志级别需为 info）</td></tr>';
}
refreshRequests();
setInterval(refreshRequests,2000);
setInterval(()=>pollLog(false),1000);
// ---- GEO 数据 ----
async function loadGeo(){
  const g=await get('/api/geo');
  const el=document.getElementById('geoinfo');
  if(!g){el.innerHTML='<span class="err">读取失败</span>';return}
  const l=g.local||{}, r=g.remote;
  const badge=g.is_latest?'<span class="tag tag-direct">已是最新</span>':
    (r?'<span class="tag tag-proxy">有更新</span>':'<span class="tag tag-block">未知</span>');
  let html=`${badge} 本地版本：<code>${esc(l.version||'未知')}</code>`+
    (l.date?`（${esc(l.date)}）`:'')+`<br>`+
    `<span class="hint">geoip.dat：${esc(l.geoip_mtime||'缺失')} ｜ geosite.dat：${esc(l.geosite_mtime||'缺失')}</span>`;
  if(r){html+=`<br>远端最新：<b>${esc(r.date||r.version)}</b>`;}
  else if(g.remote_error){html+=`<br><span class="warn">远端检查失败：${esc(g.remote_error)}</span>`;}
  el.innerHTML=html;
}
async function refreshGeo(){
  const el=document.getElementById('geoinfo');
  el.innerHTML='<span class="warn">正在检查/下载 GEO 数据（约数 MB，请稍候）…</span>';
  try{
    const r=await fetch('/api/geo/refresh',{method:'POST'});
    const j=await r.json().catch(()=>({}));
    if(j.ok){alert(j.updated?('已更新：'+j.message):('已是最新，未刷新：'+(j.message||'')));}
    else{alert('刷新失败：'+(j.error||'未知错误'));}
  }catch(e){alert('刷新失败：'+e);}
  loadGeo();
}
loadGeo();
// ---- 标签页 ----
const TABS=['overview','requests','logs','routing','settings'];
function showTab(id,noPush){
  if(TABS.indexOf(id)<0)id='overview';
  document.querySelectorAll('.tab').forEach(b=>b.classList.toggle('active',b.dataset.tab===id));
  document.querySelectorAll('.tabpane').forEach(p=>p.classList.toggle('active',p.id==='tab-'+id));
  try{localStorage.setItem('ps_tab',id)}catch(e){}
  if(!noPush)history.replaceState(null,'','#'+id);
  if(id==='logs')loadLogList().then(()=>logReset());
  if(id==='settings'){refreshSysProxy();loadGeo();}
}
function initTabs(){
  document.querySelectorAll('.tab').forEach(b=>b.addEventListener('click',()=>showTab(b.dataset.tab)));
  const fromHash=location.hash.replace('#','');
  let saved='overview';
  try{saved=localStorage.getItem('ps_tab')||'overview'}catch(e){}
  showTab(TABS.indexOf(fromHash)>=0?fromHash:saved,true);
}
initTabs();
</script></body></html>"""

    @app.get("/")
    def root():
        return _ui_page()

    @app.get("/api/status")
    def api_status():
        st = _load_status(out_dir)
        if not st:
            return jsonify({"error": "not running", "tested_at": _last_test_time(out_dir)})
        st["tested_at"] = _last_test_time(out_dir)
        return jsonify(st)

    @app.get("/api/nodes")
    def api_nodes():
        st = _load_status(out_dir)
        if not st:
            return jsonify([])
        saved = st.get("alive_nodes")
        if saved:
            return jsonify(saved)
        # 兼容旧状态文件：URI 本身不含延迟，从 tag_map 按 (scheme, host, port) 补齐
        latencies = {}
        for info in (st.get("tag_map") or {}).values():
            latency = info.get("latency")
            if latency is not None:
                latencies[(info.get("scheme"), info.get("host"), info.get("port"))] = latency
        result = []
        for uri in st.get("alive_raw") or []:
            node = parse_proxy_uri(uri)
            result.append({
                "raw": uri, "scheme": node.scheme, "host": node.host,
                "port": node.port, "name": node.name,
                "latency": latencies.get((node.scheme, node.host, node.port)),
            })
        return jsonify(result)

    def _log_names() -> list[str]:
        names = [p.name for p in sorted(out_dir.glob("*.log"))]
        return names

    @app.get("/api/logs")
    def api_logs():
        files = []
        for name in _log_names():
            try:
                stt = (out_dir / name).stat()
            except OSError:
                continue
            files.append({"name": name, "size": stt.st_size, "mtime": stt.st_mtime})
        return jsonify(files)

    def _safe_log_path(name: str) -> Path | None:
        # 只允许 out_dir 下的 .log 文件名，防目录穿越
        if not name or "/" in name or "\\" in name or name.startswith("."):
            return None
        if not name.endswith(".log"):
            return None
        path = out_dir / name
        return path if path.exists() else None

    @app.get("/api/logs/tail")
    def api_logs_tail():
        name = request.args.get("name", "serve_xray.log")
        path = _safe_log_path(name)
        if path is None:
            return jsonify({"offset": 0, "lines": [], "size": 0, "missing": True})
        try:
            size = path.stat().st_size
            offset = int(request.args.get("offset", "0"))
        except (OSError, ValueError):
            return jsonify({"offset": 0, "lines": [], "size": 0})
        if offset < 0 or offset > size:
            offset = 0  # 日志被截断/轮转，从头再来
        max_bytes = 256 * 1024
        start = offset
        truncated = False
        if size - start > max_bytes:
            start = size - max_bytes
            truncated = True
        with path.open("rb") as f:
            f.seek(start)
            data = f.read()
        lines = _decode_proc(data).splitlines()
        if truncated and lines:
            lines = lines[1:]  # 丢弃可能被截断的首行
        return jsonify(
            {"offset": size, "lines": lines, "size": size, "truncated": truncated}
        )

    _ACCESS_RE = re.compile(
        r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})[.\d]* .*from (\S+) accepted "
        r"//([^\s:]+):(\d+) \[(\S+) -> ([^\]]+)\]"
    )

    @app.get("/api/requests")
    def api_requests():
        path = _safe_log_path("serve_xray.log")
        st = _load_status(out_dir) or {}
        tag_map = st.get("tag_map") or {}
        items: list[dict] = []
        if path is not None:
            try:
                with path.open("rb") as f:
                    f.seek(max(0, path.stat().st_size - 512 * 1024))
                    data = f.read()
            except OSError:
                data = b""
            for line in _decode_proc(data).splitlines():
                m = _ACCESS_RE.match(line)
                if not m:
                    continue
                ts, _src, host, port, inbound, outbound = m.groups()
                node = tag_map.get(outbound, {})
                items.append({
                    "time": ts[11:],  # HH:MM:SS
                    "host": host,
                    "port": int(port),
                    "inbound": inbound,
                    "outbound": outbound,
                    "node": node.get("name", ""),
                })
        items = items[-200:][::-1]  # 最新在前
        return jsonify({"items": items, "count": len(items)})

    def _list_get(name: str):
        return jsonify(_load_list_file(_cache_path(out_dir, name)))

    def _list_put(name: str):
        data = request.get_json(silent=True) or {}
        content = data.get("content", "")
        items = [l.strip() for l in content.splitlines() if l.strip() and not l.startswith(("#", "//", ";"))]
        _save_list_file(_cache_path(out_dir, name), items)
        try:
            reload_local_proxy(out_dir)
        except Exception as exc:
            log(f"  [WebUI] reload 失败: {exc}")
        return jsonify({"ok": True, "count": len(items)})

    @app.get("/api/whitelist")
    def whitelist_get():
        return _list_get(SERVE_WHITELIST)

    @app.put("/api/whitelist")
    def whitelist_put():
        return _list_put(SERVE_WHITELIST)

    @app.get("/api/blacklist")
    def blacklist_get():
        return _list_get(SERVE_BLACKLIST)

    @app.put("/api/blacklist")
    def blacklist_put():
        return _list_put(SERVE_BLACKLIST)

    @app.post("/api/reload")
    def api_reload():
        return jsonify({"ok": reload_local_proxy(out_dir)})

    @app.post("/api/stop")
    def api_stop():
        ok = stop_local_proxy(out_dir)
        return jsonify({"ok": ok})

    @app.get("/api/system-proxy")
    def api_sys_proxy_get():
        st = get_system_proxy()
        status = _load_status(out_dir)
        if status and st.get("supported"):
            st["socks_target"] = f"127.0.0.1:{status.get('socks_port')}"
            st["http_target"] = f"127.0.0.1:{status.get('http_port')}" if status.get("http_port") else None
        return jsonify(st)

    @app.post("/api/system-proxy")
    def api_sys_proxy_set():
        data = request.get_json(silent=True) or {}
        enable = bool(data.get("enable"))
        override = data.get("override")
        res = apply_system_proxy(out_dir, enable, override=override)
        if not res.get("ok") and res.get("error"):
            return jsonify(res), 400
        return jsonify(res)

    @app.get("/api/geo")
    def api_geo():
        asset_dir = _geo_asset_dir(out_dir)
        try:
            meta = json.loads((out_dir / "geo_meta.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta = {}
        local = _geo_local_info(asset_dir, meta)
        st = _load_status(out_dir) or {}
        host = st.get("host", "127.0.0.1")
        hp = st.get("http_port")
        proxy_url = f"http://{host}:{hp}" if hp and not _is_port_free(host, hp) else None
        remote = None
        err = None
        try:
            remote = _geo_remote_info(timeout=8.0, proxy_url=proxy_url)
        except Exception as exc:
            err = short_error(exc)
        is_latest = bool(
            remote and local.get("version") and local["version"] == remote["version"]
        )
        return jsonify(
            {"local": local, "remote": remote, "remote_error": err, "is_latest": is_latest}
        )

    @app.post("/api/geo/refresh")
    def api_geo_refresh():
        try:
            res = refresh_geo_assets(out_dir)
        except Exception as exc:
            return jsonify({"ok": False, "error": short_error(exc)}), 500
        return jsonify(res)

    log(f"  Web UI: http://127.0.0.1:{port}/")
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buffer = b""
    while len(buffer) < size:
        chunk = sock.recv(size - len(buffer))
        if not chunk:
            raise ConnectionError("连接被对端关闭")
        buffer += chunk
    return buffer


def socks_http_request(
    socks_port: int,
    target_host: str,
    target_port: int,
    path: str,
    use_tls: bool,
    timeout: float,
) -> int:
    """经本地 SOCKS5 入口访问目标地址，返回 HTTP 状态码。"""
    sock = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        if _recv_exact(sock, 2) != b"\x05\x00":
            raise ConnectionError("SOCKS 认证失败")

        host_bytes = target_host.encode("idna")
        sock.sendall(
            b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack(">H", target_port)
        )
        head = _recv_exact(sock, 4)
        if head[1] != 0:
            raise ConnectionError(f"SOCKS 连接失败，reply={head[1]}")
        address_type = head[3]
        if address_type == 1:
            _recv_exact(sock, 4 + 2)
        elif address_type == 3:
            _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
        elif address_type == 4:
            _recv_exact(sock, 16 + 2)

        if use_tls:
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=target_host)

        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            "User-Agent: Mozilla/5.0 (proxy-sync)\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        )
        sock.sendall(request.encode("ascii"))

        buffer = b""
        while b"\r\n" not in buffer:
            chunk = sock.recv(1024)
            if not chunk:
                break
            buffer += chunk
        if not buffer:
            raise ConnectionError("无响应")
        status_line = buffer.split(b"\r\n", 1)[0].decode("latin-1")
        parts = status_line.split(" ")
        if len(parts) < 2 or not parts[1].isdigit():
            raise ConnectionError(f"响应异常: {status_line[:60]}")
        return int(parts[1])
    finally:
        try:
            sock.close()
        except OSError:
            pass


def test_through_proxy(socks_port: int, timeout: float) -> tuple[bool, float | None, str]:
    last_error = "无可用测试目标"
    for host, port, path, use_tls in TEST_TARGETS:
        started = time.perf_counter()
        try:
            status = socks_http_request(socks_port, host, port, path, use_tls, timeout)
        except Exception as exc:
            last_error = short_error(exc)
            continue
        latency = (time.perf_counter() - started) * 1000
        if status in (200, 204):
            scheme = "https" if use_tls else "http"
            return True, round(latency, 1), f"HTTP {status} via {scheme}://{host}"
        last_error = f"HTTP {status} ({host})"
    return False, None, last_error


class XrayTester:
    def __init__(
        self,
        xray_path: Path,
        workdir: Path,
        test_timeout: float,
        batch_size: int,
        workers: int,
        keep_temp: bool = False,
    ) -> None:
        self.xray_path = xray_path.resolve()
        self.workdir = workdir
        self.test_timeout = test_timeout
        self.batch_size = batch_size
        self.workers = workers
        self.keep_temp = keep_temp

    def test(self, nodes: list[Node]) -> None:
        total = len(nodes)
        done = 0
        for start in range(0, total, self.batch_size):
            batch = nodes[start:start + self.batch_size]
            self._test_with_split(batch)
            done += len(batch)
            alive = sum(1 for n in nodes[:done] if n.stage == "alive")
            log(f"  进度 {done}/{total}，当前可用 {alive}")

    def _test_with_split(self, nodes: list[Node]) -> None:
        if not nodes:
            return
        if len(nodes) == 1:
            try:
                self._check_group(nodes)
                self._run_group(nodes)
            except XrayError as exc:
                nodes[0].stage = "dead"
                nodes[0].detail = f"Xray 无法加载该配置: {short_error(exc)}"
            return
        try:
            self._check_group(nodes)
            self._run_group(nodes)
        except XrayError:
            middle = len(nodes) // 2
            self._test_with_split(nodes[:middle])
            self._test_with_split(nodes[middle:])

    def _check_group(self, nodes: list[Node]) -> None:
        """用 xray -test 预检配置，避免个别非法节点拖垮整批。"""
        group_dir = self.workdir / f"check_{int(time.time() * 1000)}_{random.randint(1000, 9999)}"
        group_dir.mkdir(parents=True, exist_ok=True)
        config_path = group_dir / "config.json"
        config = self._build_config(nodes, [20000 + index for index in range(len(nodes))])
        config_path.write_text(json.dumps(config), encoding="utf-8")
        try:
            result = subprocess.run(
                [str(self.xray_path), "run", "-test", "-c", str(config_path)],
                cwd=str(group_dir),
                capture_output=True,
                timeout=30,
                creationflags=_CREATE_NO_WINDOW,
            )
        except subprocess.SubprocessError as exc:
            raise XrayError(f"预检失败: {short_error(exc)}") from exc
        finally:
            shutil.rmtree(group_dir, ignore_errors=True)
        if result.returncode != 0:
            output = (result.stdout + result.stderr).decode("utf-8", "replace")
            raise XrayError(output.strip().splitlines()[-1] if output.strip() else "配置预检失败")

    def _run_group(self, nodes: list[Node]) -> None:
        ports = _free_ports(len(nodes))
        group_dir = self.workdir / f"batch_{int(time.time() * 1000)}_{random.randint(1000, 9999)}"
        group_dir.mkdir(parents=True, exist_ok=True)
        config_path = group_dir / "config.json"
        log_path = group_dir / "xray.log"
        config_path.write_text(json.dumps(self._build_config(nodes, ports)), encoding="utf-8")

        with log_path.open("wb") as log_handle:
            process = subprocess.Popen(
                [str(self.xray_path), "run", "-c", str(config_path)],
                cwd=str(group_dir),
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )

        try:
            self._wait_ready(process, ports, log_path)
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(self.workers, len(nodes))) as executor:
                futures = {
                    executor.submit(test_through_proxy, port, self.test_timeout): node
                    for node, port in zip(nodes, ports)
                }
                for future in concurrent.futures.as_completed(futures):
                    node = futures[future]
                    try:
                        ok, latency, detail = future.result()
                    except Exception as exc:
                        ok, latency, detail = False, None, f"测试异常: {short_error(exc)}"
                    node.latency = latency
                    node.detail = detail
                    node.stage = "alive" if ok else "dead"
        finally:
            self._terminate(process)
            if not self.keep_temp:
                shutil.rmtree(group_dir, ignore_errors=True)

    def _wait_ready(self, process: subprocess.Popen, ports: list[int], log_path: Path) -> None:
        deadline = time.time() + 15
        pending = set(ports)
        while time.time() < deadline:
            if process.poll() is not None:
                raise XrayError(f"进程退出({process.returncode}): {_tail(log_path)}")
            for port in list(pending):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        pending.discard(port)
                except OSError:
                    continue
            if not pending:
                return
            time.sleep(0.1)
        raise XrayError(f"入口端口未就绪: {_tail(log_path)}")

    @staticmethod
    def _terminate(process: subprocess.Popen) -> None:
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    @staticmethod
    def _build_config(nodes: list[Node], ports: list[int]) -> dict:
        inbounds: list[dict] = []
        outbounds: list[dict] = []
        rules: list[dict] = []
        for index, (node, port) in enumerate(zip(nodes, ports)):
            inbound_tag = f"in-{index}"
            outbound_tag = f"out-{index}"
            inbounds.append(
                {
                    "tag": inbound_tag,
                    "listen": "127.0.0.1",
                    "port": port,
                    "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": False},
                }
            )
            outbound = copy.deepcopy(node.outbound or {})
            outbound["tag"] = outbound_tag
            outbounds.append(outbound)
            rules.append({"type": "field", "inboundTag": [inbound_tag], "outboundTag": outbound_tag})
        outbounds.append({"tag": "direct", "protocol": "freedom"})
        return {
            "log": {"loglevel": "none"},
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": {"domainStrategy": "AsIs", "rules": rules},
        }


def _tail(path: Path, lines: int = 3) -> str:
    try:
        content = path.read_text(encoding="utf-8", errors="replace").strip().splitlines()
    except OSError:
        return "无日志"
    tail = " | ".join(content[-lines:]) if content else "无日志"
    return tail[:300]


# --------------------------------------------------------------------------- #
# 输出
# --------------------------------------------------------------------------- #
def write_outputs(
    alive: list[Node],
    out_dir: Path,
    summary: Summary,
    sources: list[str],
    keep_unsupported: bool,
    extras: dict,
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    lines = [node.raw for node in alive]
    plain_path = out_dir / "proxies.txt"
    base64_path = out_dir / "proxies_base64.txt"
    report_path = out_dir / "report.json"

    plain_text = "\n".join(lines) + ("\n" if lines else "")
    plain_path.write_text(plain_text, encoding="utf-8")
    base64_path.write_text(
        base64.b64encode(plain_text.encode("utf-8")).decode("ascii") + "\n", encoding="utf-8"
    )

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": sources,
        "summary": {
            "fetched": summary.fetched,
            "parsed": summary.parsed,
            "unsupported": summary.unsupported,
            "invalid": summary.invalid,
            "parse_failed": summary.parse_failed,
            "skipped_invalid": summary.skipped_invalid,
            "tcp_checked": summary.tcp_checked,
            "tcp_alive": summary.tcp_alive,
            "proxy_checked": summary.proxy_checked,
            "alive": summary.alive,
        },
        "protocols": summary.protocols,
        "options": extras,
        "nodes": [
            {
                "name": node.name,
                "scheme": node.scheme,
                "host": node.host,
                "port": node.port,
                "latency_ms": node.latency,
                "status": node.stage,
                "detail": node.detail,
            }
            for node in alive
        ],
    }
    if keep_unsupported:
        report["unsupported_nodes"] = [
            {"scheme": n.scheme, "reason": n.parse_error, "raw": n.raw} for n in extras.get("_unsupported", [])
        ]
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"plain": plain_path, "base64": base64_path, "report": report_path}


def print_table(nodes: list[Node], top: int) -> None:
    shown = nodes[:top]
    if not shown:
        return
    log("")
    log(f"  {'#':>3}  {'延迟(ms)':>9}  {'协议':<7}  节点地址")
    for index, node in enumerate(shown, 1):
        latency = f"{node.latency:.0f}" if node.latency is not None else "-"
        log(f"  {index:>3}  {latency:>9}  {node.scheme:<7}  {node.host}:{node.port}")


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="抓取代理订阅 -> 解析 -> 两级有效性检测 -> 输出可用列表",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  python proxy_sync.py\n"
            "  python proxy_sync.py -u https://example.com/sub.txt -o output\n"
            "  python proxy_sync.py -f sub.txt --skip-tcp\n"
            "  python proxy_sync.py --skip-proxy-test --limit 200\n"
        ),
    )
    parser.add_argument("-u", "--url", action="append", default=[], help="订阅地址，可重复")
    parser.add_argument("-f", "--file", action="append", default=[], help="本地订阅文件，可重复")
    parser.add_argument(
        "--source",
        choices=("auto", "github", "daily"),
        default="auto",
        help="默认订阅源：auto=GitHub 不可用时切 freeclashnode；github=仅 GitHub；daily=仅 freeclashnode 当日文件",
    )
    parser.add_argument("-o", "--out-dir", default="output", help="输出目录，默认 output")
    parser.add_argument("--tcp-timeout", type=float, default=2.5, help="TCP 粗筛超时秒，默认 2.5")
    parser.add_argument("--test-timeout", type=float, default=8.0, help="代理测试超时秒，默认 8")
    parser.add_argument("--workers", type=int, default=64, help="并发线程数，默认 64")
    parser.add_argument("--batch-size", type=int, default=40, help="单次 Xray 进程承载节点数，默认 40")
    parser.add_argument("--limit", type=int, default=0, help="最多测试多少个节点(0 表示不限制)")
    parser.add_argument("--xray", default=None, help="Xray 可执行文件路径，默认自动下载")
    parser.add_argument(
        "--download-xray", action="store_true",
        help="只下载 Xray-core 到 bin/ 并退出（供初始化脚本调用）",
    )
    parser.add_argument("--skip-tcp", action="store_true", help="跳过 TCP 粗筛，直接做代理测试")
    parser.add_argument("--skip-proxy-test", action="store_true", help="只做 TCP 检测，不做真实代理测试")
    parser.add_argument("--keep-unsupported", action="store_true", help="保留无法检测的协议节点到输出")
    parser.add_argument("--no-sort", action="store_true", help="不按延迟排序")
    parser.add_argument("--top", type=int, default=10, help="控制台展示前 N 个节点，默认 10")
    parser.add_argument("--keep-temp", action="store_true", help="保留 Xray 临时配置目录")
    parser.add_argument("-q", "--quiet", action="store_true", help="减少输出")
    parser.add_argument("--serve", action="store_true", help="筛选完成后启动本地 Xray 全局代理服务")
    parser.add_argument("--serve-stop", action="store_true", help="停止本地代理服务并退出，不执行筛选")
    parser.add_argument("--serve-status", action="store_true", help="查看本地代理服务状态并退出")
    parser.add_argument("--serve-socks", type=int, default=1080, help="本地 SOCKS5 监听端口，默认 1080")
    parser.add_argument("--serve-http", type=int, default=7890, help="本地 HTTP 代理监听端口；传 0 则不启用 HTTP")
    parser.add_argument("--serve-host", default="127.0.0.1", help="本地代理监听地址，默认 127.0.0.1")
    parser.add_argument("--serve-force", action="store_true", help="已有实例运行时强制重启")
    parser.add_argument("--serve-foreground", action="store_true", help="前台运行，日志直接打印到控制台")
    parser.add_argument("--serve-probe", action="store_true", help="启动后台直连探测线程，自动更新白/黑名单")
    parser.add_argument("--serve-probe-interval", type=int, default=120, help="直连探测间隔秒，默认 120")
    parser.add_argument("--serve-probe-targets", default="https://cp.cloudflare.com/generate_204,https://www.google.com/generate_204", help="探测目标，逗号分隔 URL")
    parser.add_argument("--serve-ui", type=int, default=0, help="启动 Web UI 的端口(0 表示不启动)，默认 8765")
    parser.add_argument("--serve-system-proxy", action="store_true", help="serve 启动时自动开启系统代理，停止时自动还原（仅 Windows）")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    started = time.time()
    out_dir = Path(args.out_dir)

    # ---- 仅操作 serve 状态，不执行筛选 ----
    if args.download_xray:
        try:
            path = ensure_xray(args.xray, Path("bin"))
        except XrayError as exc:
            log(f"[错误] {exc}")
            return 3
        log(f"  使用 Xray: {path}")
        return 0

    if args.serve_status or args.serve_stop:
        status = _load_status(out_dir)
        if args.serve_stop:
            if not status:
                log(f"  未找到运行中的本地代理({out_dir})")
                return 0
            if stop_local_proxy(out_dir):
                log(f"  已停止本地代理(pid={status['pid']})")
            else:
                log(f"  进程已不存在，清理状态文件({out_dir})")
            return 0
        if args.serve_status:
            if not status:
                log(f"  未运行({out_dir})")
                return 0
            log(f"  PID: {status['pid']}")
            log(f"  节点数: {status['node_count']}")
            log(f"  地址: {status['socks']}")
            if status.get("http"):
                log(f"  HTTP: {status['http']}")
            log(f"  配置: {status['config']}")
            log(f"  日志: {status['log']}")
            log(f"  启动时间: {status['started_at']}")
            return 0

    explicit_sources = bool(args.url or args.file)
    if args.url:
        urls = args.url
    elif args.file:
        urls = []
    elif args.source == "daily":
        urls = default_sub_urls()
    else:
        urls = [DEFAULT_SUB_URL]
    invalid_path = out_dir / f"invalid_{datetime.now().date().isoformat()}.txt"
    invalid_cache = load_invalid_cache(invalid_path)
    initial_invalid_count = len(invalid_cache)

    log("=" * 66)
    log("代理订阅同步: 抓取 -> 解析 -> 检测 -> 输出")
    log("=" * 66)

    # 1. 抓取
    log("[1/5] 抓取订阅 ...")
    proxy_url = _detect_local_http_proxy()
    if proxy_url:
        log(f"  检测到本地代理 {proxy_url}，订阅下载将优先走代理")
    raw_lines, sources = load_sources(urls, args.file, timeout=10, proxy_url=proxy_url)
    if not raw_lines and not explicit_sources:
        if args.source == "auto":
            log("  默认源（GitHub）不可用，切换到 freeclashnode 当日节点 ...")
            raw_lines, sources = load_sources(
                default_sub_urls(), args.file, timeout=10, proxy_url=proxy_url
            )
        if not raw_lines and args.source in ("auto", "daily"):
            prev_day = datetime.now() - timedelta(days=1)
            log(f"  当日订阅为空，回退到前一日（{prev_day:%Y-%m-%d}）...")
            raw_lines, sources = load_sources(
                default_sub_urls(prev_day), args.file, timeout=10, proxy_url=proxy_url
            )
    if not raw_lines:
        log("未获取到任何订阅内容，退出。")
        return 2
    summary = Summary(fetched=len(raw_lines))
    log(f"  共 {len(raw_lines)} 行")

    # 2. 解析 + 去重 + 当日失效过滤
    log("[2/5] 解析节点链接 ...")
    nodes: list[Node] = []
    seen: set[str] = set()
    unsupported: list[Node] = []
    duplicates = 0
    for line in raw_lines:
        node = parse_proxy_uri(line)
        if node.stage == "unsupported":
            summary.unsupported += 1
            summary.bump(node.scheme, "total")
            unsupported.append(node)
            continue
        if node.stage == "parse_failed":
            summary.parse_failed += 1
            if not args.quiet and summary.parse_failed <= 5:
                log(f"  解析失败: {node.parse_error} <- {line[:60]}")
            continue
        if node.key in seen:
            duplicates += 1
            continue
        seen.add(node.key)
        if proxy_fingerprint(node) in invalid_cache:
            summary.skipped_invalid += 1
            continue
        reason = validate_node(node)
        if reason:
            node.stage = "invalid"
            summary.invalid += 1
            record_invalid(invalid_cache, node)
            if not args.quiet and summary.invalid <= 5:
                log(f"  配置无效: {reason} <- {line[:60]}")
            continue
        summary.bump(node.scheme, "total")
        nodes.append(node)
    summary.parsed = len(nodes)
    log(
        f"  可检测节点 {len(nodes)}，当日失效跳过 {summary.skipped_invalid}，"
        f"不支持协议 {summary.unsupported}，配置无效 {summary.invalid}，"
        f"解析失败 {summary.parse_failed}，重复 {duplicates}"
    )
    if not nodes and not summary.skipped_invalid:
        save_invalid_cache(invalid_path, invalid_cache)
        log(f"  当日失效列表: {invalid_path}（共 {len(invalid_cache)} 条）")
        log("没有可检测的节点，退出。")
        return 2

    if args.limit and len(nodes) > args.limit:
        nodes = nodes[: args.limit]
        log(f"  已按 --limit 截取前 {len(nodes)} 个节点")

    # 3. TCP 粗筛
    candidates = nodes
    if args.skip_tcp:
        log("[3/5] 跳过 TCP 粗筛")
    else:
        log(f"[3/5] TCP 连通性粗筛(并发 {args.workers}) ...")
        summary.tcp_checked = len(nodes)
        candidates = run_tcp_stage(nodes, args.tcp_timeout, args.workers)
        summary.tcp_alive = len(candidates)
        log(f"  存活 {len(candidates)} / 淘汰 {len(nodes) - len(candidates)}")

    for node in nodes:
        if node.stage == "tcp_dead":
            record_invalid(invalid_cache, node)

    # 4. 真实代理测试
    if args.skip_proxy_test:
        log("[4/5] 跳过真实代理测试(仅 TCP 结果)")
        alive = candidates
        summary.proxy_checked = 0
        summary.alive = len(alive)
    else:
        if not candidates:
            log("[4/5] 没有通过 TCP 粗筛的节点，跳过代理测试")
            alive = []
            summary.alive = 0
        else:
            log("[4/5] 准备 Xray-core ...")
            save_invalid_cache(invalid_path, invalid_cache)
            try:
                xray_path = ensure_xray(args.xray, Path("bin"))
            except XrayError as exc:
                log(f"  {exc}")
                return 3
            log(f"  真实代理测试: {len(candidates)} 个节点，批次 {args.batch_size} ...")
            workdir = Path(tempfile.mkdtemp(prefix="proxy_sync_"))
            try:
                tester = XrayTester(
                    xray_path=xray_path,
                    workdir=workdir,
                    test_timeout=args.test_timeout,
                    batch_size=args.batch_size,
                    workers=min(args.workers, 32),
                    keep_temp=args.keep_temp,
                )
                tester.test(candidates)
            finally:
                shutil.rmtree(workdir, ignore_errors=True)
            summary.proxy_checked = len(candidates)
            alive = [node for node in candidates if node.stage == "alive"]
            summary.alive = len(alive)

    if not args.no_sort:
        alive.sort(key=lambda n: (n.latency if n.latency is not None else float("inf")))

    for node in alive:
        summary.bump(node.scheme, "alive")

    for node in nodes:
        if node.stage == "dead":
            record_invalid(invalid_cache, node)
    save_invalid_cache(invalid_path, invalid_cache)
    invalid_added = len(invalid_cache) - initial_invalid_count

    # 5. 输出
    log("[5/5] 写出结果 ...")
    extras = {
        "limit": args.limit,
        "skip_tcp": args.skip_tcp,
        "skip_proxy_test": args.skip_proxy_test,
        "invalid_list": str(invalid_path),
        "invalid_list_records": len(invalid_cache),
        "invalid_list_added": invalid_added,
    }
    if args.keep_unsupported:
        alive = alive + unsupported
        extras["_unsupported"] = unsupported
    paths = write_outputs(
        alive=alive,
        out_dir=out_dir,
        summary=summary,
        sources=sources,
        keep_unsupported=args.keep_unsupported,
        extras=extras,
    )

    # 6. 可选: 启动本地代理服务
    if args.serve:
        log("[6/6] 启动本地 Xray 代理服务 ...")
        if not alive:
            log("  没有有效节点，无法启动代理服务")
        else:
            try:
                xray_bin = ensure_xray(args.xray, Path("bin"))
            except XrayError as exc:
                log(f"  {exc}")
                return 4
            http_port = args.serve_http if args.serve_http else None
            try:
                pid = start_local_proxy(
                    alive=alive,
                    out_dir=out_dir,
                    xray_path=xray_bin,
                    socks_port=args.serve_socks,
                    http_port=http_port,
                    host=args.serve_host,
                    force=args.serve_force,
                    foreground=args.serve_foreground,
                    system_proxy=args.serve_system_proxy,
                )
            except XrayError as exc:
                log(f"  {exc}")
                return 4
            if pid == 0:
                return 4
            log(f"  SOCKS5: {args.serve_host}:{args.serve_socks}")
            if http_port is not None:
                log(f"  HTTP  : {args.serve_host}:{http_port}")
            log(f"  状态  : python proxy_sync.py --serve-status -o {out_dir}")
            log(f"  停止  : python proxy_sync.py --serve-stop -o {out_dir}")

            # 后台直连探测线程
            if args.serve_probe:
                targets = [t.strip() for t in args.serve_probe_targets.split(",") if t.strip()]
                stop_event = threading.Event()
                thread = threading.Thread(
                    target=probe_direct_connectivity,
                    args=(targets, out_dir),
                    kwargs={"interval_seconds": args.serve_probe_interval, "stop_event": stop_event},
                    name="serve-probe",
                    daemon=True,
                )
                thread.start()
                log(f"  直连探测: 已启动 (间隔 {args.serve_probe_interval}s)")
                _PROBE_STOP_EVENT = stop_event  # 模块级引用，供信号处理
            else:
                _PROBE_STOP_EVENT = None

            # Web UI
            if args.serve_ui and args.serve_ui > 0:
                try:
                    run_webui(out_dir, port=args.serve_ui)
                    return 0  # Web UI 阻塞在 app.run()，到这里说明用户已停止
                except XrayError as exc:
                    log(f"  {exc}")

    # 统计
    alive_count = summary.alive if not args.keep_unsupported else len([n for n in alive if n.stage == "alive"])
    tested = summary.proxy_checked if summary.proxy_checked else summary.tcp_alive or len(nodes)
    rate = (alive_count / tested * 100) if tested else 0.0
    log("")
    log(f"  可用节点 {alive_count} / 已测 {tested} ({rate:.1f}%)")
    if summary.protocols:
        detail = "，".join(
            f"{scheme} {bucket['alive']}/{bucket['total']}"
            for scheme, bucket in sorted(summary.protocols.items(), key=lambda kv: -kv[1]["total"])
            if bucket["total"]
        )
        log(f"  协议分布(可用/总计): {detail}")
    if args.keep_unsupported and unsupported:
        log(f"  另有 {len(unsupported)} 个不支持协议节点被原样保留")
    print_table(alive, args.top)
    log("")
    log(f"  明文列表: {paths['plain']}")
    log(f"  base64 订阅: {paths['base64']}")
    log(f"  检测报告: {paths['report']}")
    log(
        f"  当日失效列表: {invalid_path}（新增 {invalid_added}，共 {len(invalid_cache)} 条；"
        f"本次跳过 {summary.skipped_invalid}）"
    )
    log(f"  总耗时 {time.time() - started:.1f}s")
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    raise SystemExit(main())
