#!/usr/bin/env python3
"""ACAgent official plugin: OpenAI & OpenAI-compatible API monitor.

Security design:
- Credentials are never read from inline plugin.config fields (since panel
  plugin config is visible to panel viewers). Only allowlisted host environment
  variables (OPENAI_*, ACAGENT_OPENAI_*, LLM_API_*, AI_API_*) or key references
  in $ACAGENT_PLUGIN_DATA/secrets.json (non-symlink, bounded size) are accepted.
- SSRF protection with DNS-pinned connections: resolves hostnames, validates
  every resolved IP against blocked ranges (cloud metadata / link-local always
  blocked; private/loopback blocked unless allow_private_endpoints is enabled),
  and dials the validated IP directly while preserving TLS SNI and Host header.
- HTTP redirects are disabled to prevent SSRF bypass and Authorization leakage.
- All discovered secret values and token-like patterns are redacted from errors.
- Pure Python 3 standard library, zero subprocess calls, bounded memory/runtime.
"""

from __future__ import annotations

import concurrent.futures
import datetime
import email.utils
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import sys
import threading
import time
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = 1
MAX_ENDPOINTS = 20
MAX_CONFIG_BYTES = 16 * 1024
MAX_SECRETS_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
MAX_MODELS_SAMPLE = 16
MAX_WORKERS = 4
GLOBAL_BUDGET_S = 38.0
DEFAULT_TIMEOUT_S = 12.0
DEFAULT_LATENCY_WARN_MS = 3000
DEFAULT_CERT_WARN_DAYS = 14
DEFAULT_MAX_TOKENS = 8
USER_AGENT = "acagent-openai-monitor/1.0.0"

ENV_NAME_RE = re.compile(r"^(OPENAI|ACAGENT_OPENAI|LLM_API|AI_API)_[A-Z0-9_]{1,48}$")
KEY_REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,48}$")
SLUG_RE = re.compile(r"[^a-z0-9-]+")
SECRET_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)[^\s\"'`,;]+"),
    re.compile(r"(?i)(api[-_]?key\s*[:=]\s*)[^\s\"'`,;]+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bsk-proj-[A-Za-z0-9_-]{8,}\b"),
)

# Networks that are ALWAYS blocked, even when allow_private_endpoints is True
# (cloud instance metadata, link-local, multicast, unspecified, broadcast).
ALWAYS_BLOCKED_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("fd00:ec2::/32"),
)

# Additional networks blocked by default unless allow_private_endpoints is True.
PRIVATE_BLOCKED_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("2001:db8::/32"),
)

PRIORITY_MODEL_PREFIXES = (
    "gpt-5",
    "gpt-4.1",
    "gpt-4o",
    "o4-",
    "o3-",
    "o1-",
    "gpt-4",
    "claude-",
    "deepseek-",
    "gemini-",
    "qwen",
    "llama",
)

REASONING_MODEL_RE = re.compile(r"^(o1|o3|o4|gpt-5)($|[-.])", re.IGNORECASE)


class SecretRedactor:
    """Thread-safe redactor that strips known secrets and key patterns."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._secrets: set[str] = set()

    def register(self, value: str) -> None:
        cleaned = value.strip()
        if len(cleaned) >= 6:
            with self._lock:
                self._secrets.add(cleaned)

    def scrub(self, text: str, max_len: int = 240) -> str:
        if not text:
            return ""
        out = str(text)
        with self._lock:
            secrets = sorted(self._secrets, key=len, reverse=True)
        for secret in secrets:
            if secret in out:
                out = out.replace(secret, "[REDACTED]")
        for pattern in SECRET_PATTERNS:
            if pattern.groups:
                out = pattern.sub(r"\1[REDACTED]", out)
            else:
                out = pattern.sub("[REDACTED]", out)
        out = " ".join(out.split())
        if len(out) > max_len:
            out = out[: max_len - 1] + "…"
        return out


REDACTOR = SecretRedactor()


class ProbeError(Exception):
    """Structured error raised during endpoint validation or probing."""

    def __init__(self, code: str, message: str, status: str = "down") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def clamp_float(value: Any, default: float, lo: float, hi: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return max(lo, min(hi, float(value)))


def clamp_int(value: Any, default: int, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return max(lo, min(hi, value))


def has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def make_slug(text: str, index: int) -> str:
    slug = SLUG_RE.sub("-", text.lower()).strip("-")[:32]
    return slug or f"endpoint-{index + 1}"


def normalize_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    # Strip IPv6 zone identifier if present (e.g. fe80::1%eth0)
    addr_str = raw_ip.split("%", 1)[0]
    ip = ipaddress.ip_address(addr_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def check_ip_allowed(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allow_private: bool,
) -> tuple[bool, str]:
    for net in ALWAYS_BLOCKED_NETS:
        if ip.version == net.version and ip in net:
            return False, f"目标地址 {ip} 属于禁止访问的链路本地/元数据或保留网段"
    if not allow_private:
        for net in PRIVATE_BLOCKED_NETS:
            if ip.version == net.version and ip in net:
                return (
                    False,
                    f"目标地址 {ip} 属于内网/回环网段（如监控自建网关请显式开启 allow_private_endpoints）",
                )
        if not ip.is_global:
            return False, f"目标地址 {ip} 非公网地址（已启用默认 SSRF 防护）"
    return True, ""


def resolve_and_validate_host(
    hostname: str,
    port: int,
    allow_private: bool,
) -> tuple[str, int]:
    """Resolve hostname and validate every returned IP against SSRF rules.

    Returns (pinned_ip_str, address_family).
    """
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ProbeError("dns_error", f"DNS 解析失败：{exc.strerror or exc}") from exc
    except OSError as exc:
        raise ProbeError("dns_error", f"DNS 解析异常：{exc}") from exc

    if not infos:
        raise ProbeError("dns_error", f"未解析到 {hostname} 的 IP 地址")

    candidates: list[tuple[str, int]] = []
    seen: set[str] = set()
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        raw_ip = str(sockaddr[0])
        if raw_ip in seen:
            continue
        seen.add(raw_ip)
        try:
            ip = normalize_ip(raw_ip)
        except ValueError as exc:
            raise ProbeError("ssrf_blocked", f"解析到无效 IP 地址：{raw_ip}") from exc
        ok, reason = check_ip_allowed(ip, allow_private)
        if not ok:
            raise ProbeError("ssrf_blocked", reason)
        candidates.append((raw_ip, family))

    # Prefer IPv4 first for predictable connectivity, then IPv6.
    candidates.sort(key=lambda item: 0 if item[1] == socket.AF_INET else 1)
    return candidates[0]


def format_host_header(hostname: str, port: int, scheme: str) -> str:
    host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    return host if port == default_port else f"{host}:{port}"


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-validated IP address directly."""

    def __init__(
        self,
        pinned_ip: str,
        port: int,
        timeout: float,
    ) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP while keeping SNI/cert validation."""

    def __init__(
        self,
        pinned_ip: str,
        server_hostname: str,
        port: int,
        timeout: float,
        ssl_context: ssl.SSLContext,
    ) -> None:
        super().__init__(
            pinned_ip,
            port=port,
            timeout=timeout,
            context=ssl_context,
        )
        self._pinned_ip = pinned_ip
        self._sni_hostname = server_hostname
        self._ssl_context = ssl_context
        self.tls_info: dict[str, Any] | None = None

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            tls_sock = self._ssl_context.wrap_socket(
                raw_sock,
                server_hostname=self._sni_hostname,
            )
        except Exception:
            raw_sock.close()
            raise
        self.sock = tls_sock
        self.tls_info = extract_tls_info(tls_sock, self._ssl_context.verify_mode != ssl.CERT_NONE)


def _flatten_dn(dn: Any) -> str:
    if not isinstance(dn, (list, tuple)):
        return ""
    parts: list[str] = []
    for rdn in dn:
        if not isinstance(rdn, (list, tuple)):
            continue
        for item in rdn:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                key, val = item
                if key in ("commonName", "organizationName"):
                    parts.append(str(val))
    return ", ".join(parts)


def extract_tls_info(sock: ssl.SSLSocket, verified: bool) -> dict[str, Any]:
    info: dict[str, Any] = {
        "verified": verified,
        "version": sock.version() or "",
    }
    cipher = sock.cipher()
    if cipher:
        info["cipher"] = cipher[0]
    cert = sock.getpeercert()
    if cert:
        subject = _flatten_dn(cert.get("subject"))
        issuer = _flatten_dn(cert.get("issuer"))
        if subject:
            info["subject"] = subject
        if issuer:
            info["issuer"] = issuer
        not_after = cert.get("notAfter")
        if isinstance(not_after, str) and not_after:
            try:
                ts = ssl.cert_time_to_seconds(not_after)
                dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
                days_rem = int((ts - time.time()) // 86400)
                info["not_after"] = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                info["days_remaining"] = days_rem
            except Exception:
                pass
    return info


def build_ssl_context(verify_tls: bool) -> ssl.SSLContext:
    if verify_tls:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def load_config() -> tuple[dict[str, Any], str | None]:
    cfg_path = os.environ.get("ACAGENT_PLUGIN_CONFIG", "").strip()
    if not cfg_path:
        return {}, None
    try:
        st = os.lstat(cfg_path)
        if not stat.S_ISREG(st.st_mode):
            return {}, "配置文件不是普通文件"
        if st.st_size > MAX_CONFIG_BYTES:
            return {}, f"配置文件超过 {MAX_CONFIG_BYTES} 字节上限"
        with open(cfg_path, "rb") as f:
            raw = f.read(MAX_CONFIG_BYTES + 1)
        if len(raw) > MAX_CONFIG_BYTES:
            return {}, f"配置文件超过 {MAX_CONFIG_BYTES} 字节上限"
        text = raw.decode("utf-8").strip()
        if not text:
            return {}, None
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            return {}, "插件配置必须是 JSON 对象"
        return parsed, None
    except Exception as exc:
        return {}, f"读取插件配置失败：{exc}"


def load_host_secrets() -> tuple[dict[str, str], list[str]]:
    """Load host-local secrets from $ACAGENT_PLUGIN_DATA/secrets.json safely."""
    warnings: list[str] = []
    data_dir = os.environ.get("ACAGENT_PLUGIN_DATA", "").strip()
    if not data_dir:
        return {}, warnings
    secrets_path = os.path.join(data_dir, "secrets.json")
    try:
        st = os.lstat(secrets_path)
    except FileNotFoundError:
        return {}, warnings
    except OSError as exc:
        warnings.append(f"无法检查密钥文件状态：{exc}")
        return {}, warnings

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        warnings.append("已拒绝加载 secrets.json：文件不能是符号链接或特殊文件")
        return {}, warnings
    if st.st_size > MAX_SECRETS_BYTES:
        warnings.append(f"已拒绝加载 secrets.json：文件大小超过 {MAX_SECRETS_BYTES} 字节上限")
        return {}, warnings
    if os.name == "posix" and (st.st_mode & 0o077) != 0:
        warnings.append("secrets.json 权限过宽，建议执行 chmod 600 仅保留属主读写权限")

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(secrets_path, flags)
    except OSError as exc:
        warnings.append(f"打开 secrets.json 失败：{exc}")
        return {}, warnings

    try:
        with os.fdopen(fd, "rb") as f:
            raw = f.read(MAX_SECRETS_BYTES + 1)
        if len(raw) > MAX_SECRETS_BYTES:
            warnings.append("secrets.json 超过大小上限")
            return {}, warnings
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            warnings.append("secrets.json 内容必须是 JSON 对象")
            return {}, warnings
        secrets: dict[str, str] = {}
        for k, v in parsed.items():
            if isinstance(k, str) and KEY_REF_RE.match(k) and isinstance(v, str) and v.strip():
                val = v.strip()
                secrets[k] = val
                REDACTOR.register(val)
        return secrets, warnings
    except Exception as exc:
        warnings.append(f"解析 secrets.json 失败：{exc}")
        return {}, warnings


def parse_int_header(headers: dict[str, str], key: str) -> int | None:
    raw = headers.get(key)
    if raw is None:
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def extract_rate_limits(headers: dict[str, str]) -> dict[str, Any] | None:
    lim_req = parse_int_header(headers, "x-ratelimit-limit-requests")
    rem_req = parse_int_header(headers, "x-ratelimit-remaining-requests")
    rst_req = headers.get("x-ratelimit-reset-requests", "").strip()
    lim_tok = parse_int_header(headers, "x-ratelimit-limit-tokens")
    rem_tok = parse_int_header(headers, "x-ratelimit-remaining-tokens")
    rst_tok = headers.get("x-ratelimit-reset-tokens", "").strip()

    if all(v is None for v in (lim_req, rem_req, lim_tok, rem_tok)) and not rst_req and not rst_tok:
        return None

    out: dict[str, Any] = {}
    if lim_req is not None:
        out["limit_requests"] = lim_req
    if rem_req is not None:
        out["remaining_requests"] = rem_req
    if rst_req:
        out["reset_requests"] = rst_req[:32]
    if lim_req and rem_req is not None and lim_req > 0:
        out["rpm_remaining_pct"] = round(max(0.0, min(100.0, (rem_req / lim_req) * 100.0)), 1)

    if lim_tok is not None:
        out["limit_tokens"] = lim_tok
    if rem_tok is not None:
        out["remaining_tokens"] = rem_tok
    if rst_tok:
        out["reset_tokens"] = rst_tok[:32]
    if lim_tok and rem_tok is not None and lim_tok > 0:
        out["tpm_remaining_pct"] = round(max(0.0, min(100.0, (rem_tok / lim_tok) * 100.0)), 1)
    return out


def extract_api_error(body: bytes, http_status: int) -> str:
    text = body.decode("utf-8", errors="replace").strip()
    if text:
        try:
            doc = json.loads(text)
            if isinstance(doc, dict):
                err = doc.get("error")
                if isinstance(err, dict):
                    parts = [
                        str(err.get(k))
                        for k in ("type", "code", "message")
                        if err.get(k)
                    ]
                    if parts:
                        return REDACTOR.scrub(" · ".join(parts))
                elif isinstance(err, str) and err:
                    return REDACTOR.scrub(err)
                msg = doc.get("message") or doc.get("detail")
                if isinstance(msg, str) and msg:
                    return REDACTOR.scrub(msg)
        except Exception:
            pass
    if http_status == 401:
        return "HTTP 401 未授权：请检查 API Key 是否有效"
    if http_status == 403:
        return "HTTP 403 拒绝访问：当前密钥无权访问该接口或模型"
    if http_status == 404:
        return "HTTP 404 接口或模型不存在"
    if http_status == 429:
        return "HTTP 429 触发速率限制或余额不足"
    if http_status >= 500:
        return f"HTTP {http_status} 上游服务异常"
    if text:
        return REDACTOR.scrub(f"HTTP {http_status}: {text}")
    return f"HTTP {http_status}"


def parse_retry_after(headers: dict[str, str]) -> int | None:
    raw = headers.get("retry-after", "").strip()
    if not raw:
        return None
    if raw.isdigit():
        return int(raw)
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return max(0, int(dt.timestamp() - time.time()))
    except Exception:
        return None


def sample_models(
    model_ids: list[str],
    expected_models: list[str],
    chat_model: str,
) -> list[str]:
    unique = sorted(set(m for m in model_ids if isinstance(m, str) and m))
    if len(unique) <= MAX_MODELS_SAMPLE:
        return unique
    chosen: list[str] = []
    chosen_set: set[str] = set()

    def add(m: str) -> None:
        if m and m not in chosen_set and len(chosen) < MAX_MODELS_SAMPLE:
            chosen.append(m)
            chosen_set.add(m)

    for m in expected_models:
        if m in unique:
            add(m)
    if chat_model and chat_model in unique:
        add(chat_model)
    for prefix in PRIORITY_MODEL_PREFIXES:
        for m in unique:
            if m.lower().startswith(prefix):
                add(m)
                if len(chosen) >= MAX_MODELS_SAMPLE:
                    return chosen
    for m in unique:
        add(m)
        if len(chosen) >= MAX_MODELS_SAMPLE:
            break
    return chosen


def open_pinned_connection(
    scheme: str,
    pinned_ip: str,
    hostname: str,
    port: int,
    timeout: float,
    verify_tls: bool,
) -> tuple[http.client.HTTPConnection, PinnedHTTPSConnection | None]:
    if scheme == "https":
        ctx = build_ssl_context(verify_tls)
        conn = PinnedHTTPSConnection(
            pinned_ip=pinned_ip,
            server_hostname=hostname,
            port=port,
            timeout=timeout,
            ssl_context=ctx,
        )
        return conn, conn
    return PinnedHTTPConnection(pinned_ip=pinned_ip, port=port, timeout=timeout), None


def http_request_json(
    scheme: str,
    pinned_ip: str,
    hostname: str,
    port: int,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
    verify_tls: bool,
) -> dict[str, Any]:
    started = time.monotonic()
    conn, https_conn = open_pinned_connection(
        scheme, pinned_ip, hostname, port, timeout, verify_tls
    )
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        truncated = len(raw) > MAX_RESPONSE_BYTES
        if truncated:
            raw = raw[:MAX_RESPONSE_BYTES]
        latency_ms = int(round((time.monotonic() - started) * 1000))
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return {
            "status": resp.status,
            "headers": resp_headers,
            "body": raw,
            "truncated": truncated,
            "latency_ms": latency_ms,
            "tls": https_conn.tls_info if https_conn else None,
        }
    except ssl.SSLCertVerificationError as exc:
        raise ProbeError("tls_verify_failed", f"TLS 证书校验失败：{exc.verify_message or exc}") from exc
    except ssl.SSLError as exc:
        raise ProbeError("tls_error", f"TLS 握手失败：{exc}") from exc
    except socket.timeout as exc:
        raise ProbeError("timeout", f"请求超时（>{timeout:.0f}s）") from exc
    except ConnectionRefusedError as exc:
        raise ProbeError("conn_refused", "连接被目标拒绝") from exc
    except OSError as exc:
        raise ProbeError("network_error", f"网络错误：{exc}") from exc
    finally:
        try:
            conn.close()
        except Exception:
            pass


def http_request_sse_chat(
    scheme: str,
    pinned_ip: str,
    hostname: str,
    port: int,
    path: str,
    headers: dict[str, str],
    body: bytes,
    timeout: float,
    verify_tls: bool,
) -> dict[str, Any]:
    """Stream /chat/completions via SSE to measure real TTFT and throughput."""
    started = time.monotonic()
    deadline = started + timeout
    conn, https_conn = open_pinned_connection(
        scheme, pinned_ip, hostname, port, timeout, verify_tls
    )
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}

        if resp.status != 200:
            err_body = resp.read(MAX_RESPONSE_BYTES)
            latency_ms = int(round((time.monotonic() - started) * 1000))
            return {
                "status": resp.status,
                "headers": resp_headers,
                "body": err_body,
                "latency_ms": latency_ms,
                "tls": https_conn.tls_info if https_conn else None,
            }

        ctype = resp_headers.get("content-type", "").lower()
        if "text/event-stream" not in ctype:
            # Gateway ignored stream=true and returned normal JSON.
            raw = resp.read(MAX_RESPONSE_BYTES)
            latency_ms = int(round((time.monotonic() - started) * 1000))
            return {
                "status": resp.status,
                "headers": resp_headers,
                "body": raw,
                "latency_ms": latency_ms,
                "is_sse": False,
                "tls": https_conn.tls_info if https_conn else None,
            }

        ttft_ms: int | None = None
        first_chunk_ms: int | None = None
        response_model = ""
        usage: dict[str, int] | None = None
        token_chunks = 0
        bytes_read = 0
        done = False

        while bytes_read < MAX_RESPONSE_BYTES and time.monotonic() < deadline:
            line = resp.readline(16384)
            if not line:
                break
            bytes_read += len(line)
            decoded = line.decode("utf-8", errors="replace").strip()
            if not decoded or decoded.startswith(":"):
                continue
            if not decoded.startswith("data:"):
                continue
            payload = decoded[5:].strip()
            if payload == "[DONE]":
                done = True
                break
            try:
                chunk = json.loads(payload)
            except Exception:
                continue
            if not isinstance(chunk, dict):
                continue
            now_ms = int(round((time.monotonic() - started) * 1000))
            if first_chunk_ms is None:
                first_chunk_ms = now_ms
            if not response_model and isinstance(chunk.get("model"), str):
                response_model = chunk["model"]
            if isinstance(chunk.get("usage"), dict):
                u = chunk["usage"]
                usage = {
                    k: int(u[k])
                    for k in ("prompt_tokens", "completion_tokens", "total_tokens")
                    if isinstance(u.get(k), int) and not isinstance(u.get(k), bool)
                } or usage
            choices = chunk.get("choices")
            if isinstance(choices, list) and choices:
                first = choices[0]
                if isinstance(first, dict):
                    delta = first.get("delta")
                    if isinstance(delta, dict):
                        content = delta.get("content") or delta.get("reasoning_content") or ""
                        if isinstance(content, str) and content:
                            token_chunks += 1
                            if ttft_ms is None:
                                ttft_ms = now_ms

        total_ms = int(round((time.monotonic() - started) * 1000))
        if ttft_ms is None:
            ttft_ms = first_chunk_ms
        return {
            "status": 200,
            "headers": resp_headers,
            "latency_ms": total_ms,
            "ttft_ms": ttft_ms,
            "response_model": response_model,
            "usage": usage,
            "token_chunks": token_chunks,
            "stream_done": done,
            "is_sse": True,
            "tls": https_conn.tls_info if https_conn else None,
        }
    except ssl.SSLCertVerificationError as exc:
        raise ProbeError("tls_verify_failed", f"TLS 证书校验失败：{exc.verify_message or exc}") from exc
    except ssl.SSLError as exc:
        raise ProbeError("tls_error", f"TLS 握手失败：{exc}") from exc
    except socket.timeout as exc:
        raise ProbeError("timeout", f"流式推理超时（>{timeout:.0f}s）") from exc
    except ConnectionRefusedError as exc:
        raise ProbeError("conn_refused", "连接被目标拒绝") from exc
    except OSError as exc:
        raise ProbeError("network_error", f"网络错误：{exc}") from exc
    finally:
        try:
            conn.close()
        except Exception:
            pass


def resolve_endpoint_key(
    ep: dict[str, Any],
    auth_type: str,
    host_secrets: dict[str, str],
) -> tuple[str, str, str | None]:
    """Return (api_key, key_source, error_msg)."""
    if ep.get("api_key"):
        raw_inline = str(ep.get("api_key"))
        REDACTOR.register(raw_inline)
        return (
            "",
            "rejected_inline",
            "安全策略已拒绝插件配置中的明文 api_key（面板配置对页面访客可见）。请改用 api_key_env（主机环境变量）或 api_key_ref（$ACAGENT_PLUGIN_DATA/secrets.json）。",
        )

    if auth_type == "none":
        return "", "none", None

    env_name = str(ep.get("api_key_env") or "").strip()
    key_ref = str(ep.get("api_key_ref") or "").strip()

    if env_name:
        if not ENV_NAME_RE.match(env_name):
            return (
                "",
                "invalid_env",
                f"环境变量名 {env_name!r} 不符合安全白名单（须以 OPENAI_ / ACAGENT_OPENAI_ / LLM_API_ / AI_API_ 开头且仅含大写字母、数字、下划线）",
            )
        val = os.environ.get(env_name, "").strip()
        if not val:
            return "", "env", f"主机未设置环境变量 {env_name}"
        if has_control_chars(val):
            return "", "env", f"环境变量 {env_name} 包含非法控制字符"
        REDACTOR.register(val)
        return val, "env", None

    if key_ref:
        if not KEY_REF_RE.match(key_ref):
            return (
                "",
                "invalid_ref",
                f"密钥引用名 {key_ref!r} 仅允许字母、数字、下划线与连字符（1-48 字符）",
            )
        val = host_secrets.get(key_ref, "")
        if not val:
            return "", "file", f"在 $ACAGENT_PLUGIN_DATA/secrets.json 中未找到密钥 {key_ref!r}"
        if has_control_chars(val):
            return "", "file", f"密钥 {key_ref!r} 包含非法控制字符"
        REDACTOR.register(val)
        return val, "file", None

    # Default fallback to OPENAI_API_KEY env var if neither specified
    default_val = os.environ.get("OPENAI_API_KEY", "").strip()
    if default_val and not has_control_chars(default_val):
        REDACTOR.register(default_val)
        return default_val, "env", None
    return (
        "",
        "missing",
        "未配置密钥：请设置 api_key_env（如 OPENAI_API_KEY）或 api_key_ref，或对本地无鉴权网关设置 auth_type: \"none\"",
    )


def build_base_headers(
    hostname: str,
    port: int,
    scheme: str,
    auth_type: str,
    api_key: str,
    organization: str,
    project: str,
) -> dict[str, str]:
    headers = {
        "Host": format_host_header(hostname, port, scheme),
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    if auth_type == "bearer" and api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    elif auth_type == "api-key" and api_key:
        headers["api-key"] = api_key
    if organization:
        headers["OpenAI-Organization"] = organization
    if project:
        headers["OpenAI-Project"] = project
    return headers


def probe_endpoint(
    ep: dict[str, Any],
    index: int,
    host_secrets: dict[str, str],
    global_deadline: float,
) -> dict[str, Any]:
    checked_at = int(time.time() * 1000)
    name = str(ep.get("name") or "").strip()[:64] or f"Endpoint {index + 1}"
    ep_id = make_slug(str(ep.get("id") or name), index)
    raw_base_url = str(ep.get("base_url") or "https://api.openai.com/v1").strip()
    probe_mode = str(ep.get("probe_mode") or "models").strip().lower()
    if probe_mode not in ("models", "chat", "chat_only"):
        probe_mode = "models"
    auth_type = str(ep.get("auth_type") or "bearer").strip().lower()
    if auth_type not in ("bearer", "api-key", "none"):
        auth_type = "bearer"

    allow_insecure_http = bool(ep.get("allow_insecure_http", False))
    allow_private = bool(ep.get("allow_private_endpoints", False))
    verify_tls = bool(ep.get("verify_tls", True))
    if not verify_tls and not allow_private:
        # Public internet endpoints must always verify TLS certificates.
        verify_tls = True

    timeout_s = clamp_float(ep.get("timeout_s"), DEFAULT_TIMEOUT_S, 2.0, 25.0)
    latency_warn_ms = clamp_int(ep.get("latency_warn_ms"), DEFAULT_LATENCY_WARN_MS, 100, 60000)
    cert_warn_days = clamp_int(ep.get("cert_warn_days"), DEFAULT_CERT_WARN_DAYS, 1, 365)
    chat_model = str(ep.get("model") or "").strip()[:128]
    stream = bool(ep.get("stream", True))
    max_tokens = clamp_int(ep.get("max_tokens"), DEFAULT_MAX_TOKENS, 1, 64)
    expected_models = [
        str(m).strip()[:128]
        for m in (ep.get("expected_models") if isinstance(ep.get("expected_models"), list) else [])
        if isinstance(m, str) and m.strip()
    ][:20]
    organization = str(ep.get("organization") or "").strip()[:128]
    project = str(ep.get("project") or "").strip()[:128]

    result: dict[str, Any] = {
        "id": ep_id,
        "name": name,
        "base_url": raw_base_url,
        "probe_mode": probe_mode,
        "status": "down",
        "status_reason": "",
        "http_status": 0,
        "latency_ms": None,
        "models_latency_ms": None,
        "chat_latency_ms": None,
        "ttft_ms": None,
        "tokens_per_sec": None,
        "models_count": None,
        "models_sample": [],
        "missing_models": [],
        "model_tested": chat_model or None,
        "response_model": None,
        "usage": None,
        "rate_limits": None,
        "request_id": None,
        "tls": None,
        "security": {
            "tls_verified": verify_tls,
            "private_endpoint": allow_private,
            "insecure_http": False,
            "key_source": "none",
            "key_configured": False,
        },
        "error": None,
        "checked_at": checked_at,
    }

    def fail(status: str, code: str, message: str) -> dict[str, Any]:
        safe_msg = REDACTOR.scrub(message)
        result["status"] = status
        result["status_reason"] = safe_msg
        result["error"] = {"code": code, "message": safe_msg}
        return result

    # 1. Validate URL
    parsed = urlsplit(raw_base_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        return fail("misconfigured", "invalid_url", "base_url 必须使用 https://（或显式允许的 http://）协议")
    if parsed.username or parsed.password:
        return fail("misconfigured", "url_credentials", "禁止在 base_url 中嵌入用户名或密码")
    if not parsed.hostname:
        return fail("misconfigured", "invalid_url", "base_url 缺少有效主机名")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return fail("misconfigured", "invalid_port", "base_url 端口号无效")
    if scheme == "http" and not allow_insecure_http:
        return fail(
            "misconfigured",
            "insecure_http_blocked",
            "默认禁止明文 HTTP；如确需监控本地非 TLS 网关请设置 allow_insecure_http: true",
        )
    result["security"]["insecure_http"] = scheme == "http"
    if scheme == "http":
        result["security"]["tls_verified"] = False

    # Normalize displayed base_url without query/fragment
    base_path = parsed.path.rstrip("/")
    result["base_url"] = f"{scheme}://{format_host_header(parsed.hostname, port, scheme)}{base_path}"

    if has_control_chars(organization) or has_control_chars(project):
        return fail("misconfigured", "invalid_header", "organization 或 project 包含非法控制字符")

    # 2. Validate credentials
    api_key, key_source, key_err = resolve_endpoint_key(ep, auth_type, host_secrets)
    result["security"]["key_source"] = key_source
    result["security"]["key_configured"] = bool(api_key) or auth_type == "none"
    if key_err:
        return fail("misconfigured", f"key_{key_source}", key_err)

    if probe_mode in ("chat", "chat_only") and not chat_model:
        return fail("misconfigured", "missing_model", f"probe_mode={probe_mode} 时必须配置 model 字段")

    # 3. Resolve DNS & enforce SSRF guard (DNS-pinned)
    try:
        pinned_ip, _family = resolve_and_validate_host(parsed.hostname, port, allow_private)
    except ProbeError as exc:
        return fail(exc.status, exc.code, exc.message)

    remaining = global_deadline - time.monotonic()
    if remaining < 1.5:
        return fail("down", "budget_exceeded", "本轮全局探测时间预算不足，跳过该端点")
    req_timeout = min(timeout_s, max(1.5, remaining - 0.5))

    headers = build_base_headers(
        parsed.hostname, port, scheme, auth_type, api_key, organization, project
    )
    degrade_reasons: list[str] = []
    rate_limits: dict[str, Any] | None = None
    tls_info: dict[str, Any] | None = None

    # 4. Probe GET /models
    models_ok = True
    if probe_mode in ("models", "chat"):
        models_path = f"{base_path}/models"
        try:
            m_resp = http_request_json(
                scheme=scheme,
                pinned_ip=pinned_ip,
                hostname=parsed.hostname,
                port=port,
                method="GET",
                path=models_path,
                headers=headers,
                body=None,
                timeout=req_timeout,
                verify_tls=verify_tls,
            )
        except ProbeError as exc:
            return fail(exc.status, exc.code, exc.message)

        result["http_status"] = m_resp["status"]
        result["models_latency_ms"] = m_resp["latency_ms"]
        result["latency_ms"] = m_resp["latency_ms"]
        tls_info = m_resp["tls"] or tls_info
        if m_resp["headers"].get("x-request-id"):
            result["request_id"] = m_resp["headers"]["x-request-id"][:64]
        rl = extract_rate_limits(m_resp["headers"])
        if rl:
            rate_limits = rl

        if 300 <= m_resp["status"] < 400:
            return fail("down", "redirect_blocked", f"目标返回 HTTP {m_resp['status']} 重定向（出于安全策略已禁止自动跟随）")
        if m_resp["status"] != 200:
            err_msg = extract_api_error(m_resp["body"], m_resp["status"])
            retry_after = parse_retry_after(m_resp["headers"])
            if retry_after is not None:
                err_msg = f"{err_msg}（Retry-After: {retry_after}s）"
            if probe_mode == "models":
                result["tls"] = tls_info
                result["rate_limits"] = rate_limits
                return fail("down", f"http_{m_resp['status']}", err_msg)
            models_ok = False
            degrade_reasons.append(f"/models 返回 HTTP {m_resp['status']}")
        else:
            try:
                doc = json.loads(m_resp["body"].decode("utf-8"))
                raw_list = doc.get("data") if isinstance(doc, dict) else None
                if raw_list is None and isinstance(doc, dict):
                    raw_list = doc.get("models")
                if not isinstance(raw_list, list):
                    raise ValueError("响应缺少 data 数组")
                model_ids = [
                    str(item["id"])
                    for item in raw_list
                    if isinstance(item, dict) and isinstance(item.get("id"), str)
                ]
                result["models_count"] = len(model_ids)
                result["models_sample"] = sample_models(model_ids, expected_models, chat_model)
                if expected_models:
                    model_set = set(model_ids)
                    missing = [m for m in expected_models if m not in model_set]
                    result["missing_models"] = missing
                    if missing:
                        degrade_reasons.append(f"缺少预期模型：{', '.join(missing[:3])}")
            except Exception as exc:
                if probe_mode == "models":
                    result["tls"] = tls_info
                    return fail("down", "invalid_json", f"/models 响应解析失败：{exc}")
                models_ok = False
                degrade_reasons.append("/models 响应格式异常")

    # 5. Probe POST /chat/completions
    if probe_mode in ("chat", "chat_only"):
        remaining = global_deadline - time.monotonic()
        if remaining < 1.5:
            degrade_reasons.append("时间预算不足，跳过推理探测")
        else:
            chat_timeout = min(timeout_s, max(1.5, remaining - 0.5))
            chat_path = f"{base_path}/chat/completions"
            is_reasoning = bool(REASONING_MODEL_RE.match(chat_model))
            use_max_completion = bool(ep.get("use_max_completion_tokens", is_reasoning))
            payload: dict[str, Any] = {
                "model": chat_model,
                "messages": [{"role": "user", "content": "Reply with OK."}],
                "stream": stream,
            }
            if use_max_completion:
                payload["max_completion_tokens"] = max_tokens
            else:
                payload["max_tokens"] = max_tokens
                payload["temperature"] = 0
            chat_body = json.dumps(payload).encode("utf-8")
            chat_headers = dict(headers)
            chat_headers["Content-Type"] = "application/json"
            if stream:
                chat_headers["Accept"] = "text/event-stream, application/json"

            try:
                if stream:
                    c_resp = http_request_sse_chat(
                        scheme=scheme,
                        pinned_ip=pinned_ip,
                        hostname=parsed.hostname,
                        port=port,
                        path=chat_path,
                        headers=chat_headers,
                        body=chat_body,
                        timeout=chat_timeout,
                        verify_tls=verify_tls,
                    )
                else:
                    c_resp = http_request_json(
                        scheme=scheme,
                        pinned_ip=pinned_ip,
                        hostname=parsed.hostname,
                        port=port,
                        method="POST",
                        path=chat_path,
                        headers=chat_headers,
                        body=chat_body,
                        timeout=chat_timeout,
                        verify_tls=verify_tls,
                    )
            except ProbeError as exc:
                result["tls"] = tls_info
                result["rate_limits"] = rate_limits
                return fail(exc.status, exc.code, exc.message)

            result["http_status"] = c_resp["status"]
            result["chat_latency_ms"] = c_resp["latency_ms"]
            result["latency_ms"] = c_resp["latency_ms"]
            tls_info = c_resp["tls"] or tls_info
            if c_resp["headers"].get("x-request-id"):
                result["request_id"] = c_resp["headers"]["x-request-id"][:64]
            rl = extract_rate_limits(c_resp["headers"])
            if rl:
                rate_limits = rl

            if 300 <= c_resp["status"] < 400:
                result["tls"] = tls_info
                return fail("down", "redirect_blocked", f"推理接口返回 HTTP {c_resp['status']} 重定向（已禁止跟随）")
            if c_resp["status"] != 200:
                err_msg = extract_api_error(c_resp.get("body", b""), c_resp["status"])
                retry_after = parse_retry_after(c_resp["headers"])
                if retry_after is not None:
                    err_msg = f"{err_msg}（Retry-After: {retry_after}s）"
                result["tls"] = tls_info
                result["rate_limits"] = rate_limits
                return fail("down", f"http_{c_resp['status']}", err_msg)

            if c_resp.get("is_sse"):
                result["ttft_ms"] = c_resp.get("ttft_ms")
                result["response_model"] = c_resp.get("response_model") or None
                usage = c_resp.get("usage")
                result["usage"] = usage
                comp_tokens = (
                    usage.get("completion_tokens")
                    if isinstance(usage, dict) and isinstance(usage.get("completion_tokens"), int)
                    else c_resp.get("token_chunks", 0)
                )
                gen_ms = c_resp["latency_ms"] - (c_resp.get("ttft_ms") or 0)
                if comp_tokens and comp_tokens > 0:
                    denom_s = max(gen_ms, c_resp["latency_ms"], 1) / 1000.0
                    result["tokens_per_sec"] = round(comp_tokens / denom_s, 1)
            else:
                try:
                    doc = json.loads(c_resp["body"].decode("utf-8"))
                    if not isinstance(doc, dict) or not isinstance(doc.get("choices"), list):
                        raise ValueError("响应缺少 choices 字段")
                    if isinstance(doc.get("model"), str):
                        result["response_model"] = doc["model"]
                    if isinstance(doc.get("usage"), dict):
                        u = doc["usage"]
                        usage = {
                            k: int(u[k])
                            for k in ("prompt_tokens", "completion_tokens", "total_tokens")
                            if isinstance(u.get(k), int) and not isinstance(u.get(k), bool)
                        }
                        if usage:
                            result["usage"] = usage
                            comp_tokens = usage.get("completion_tokens", 0)
                            if comp_tokens > 0 and c_resp["latency_ms"] > 0:
                                result["tokens_per_sec"] = round(
                                    comp_tokens / (c_resp["latency_ms"] / 1000.0), 1
                                )
                except Exception as exc:
                    result["tls"] = tls_info
                    return fail("down", "invalid_json", f"推理响应解析失败：{exc}")

    result["tls"] = tls_info
    result["rate_limits"] = rate_limits

    # 6. Evaluate health thresholds (up vs degraded)
    if result["latency_ms"] is not None and result["latency_ms"] > latency_warn_ms:
        degrade_reasons.append(f"响应延迟 {result['latency_ms']} ms 超过阈值 {latency_warn_ms} ms")

    if tls_info and isinstance(tls_info.get("days_remaining"), int):
        days = tls_info["days_remaining"]
        if days < 0:
            return fail("down", "cert_expired", f"TLS 证书已过期 {-days} 天")
        if days <= cert_warn_days:
            degrade_reasons.append(f"TLS 证书将在 {days} 天内到期")

    if rate_limits:
        rpm_pct = rate_limits.get("rpm_remaining_pct")
        tpm_pct = rate_limits.get("tpm_remaining_pct")
        if isinstance(rpm_pct, (int, float)) and rpm_pct <= 10.0:
            degrade_reasons.append(f"RPM 剩余配额偏低（{rpm_pct:.0f}%）")
        if isinstance(tpm_pct, (int, float)) and tpm_pct <= 10.0:
            degrade_reasons.append(f"TPM 剩余配额偏低（{tpm_pct:.0f}%）")

    if not verify_tls:
        degrade_reasons.append("已关闭 TLS 证书校验")

    if degrade_reasons or not models_ok:
        result["status"] = "degraded"
        result["status_reason"] = "；".join(degrade_reasons)
    else:
        result["status"] = "up"
        result["status_reason"] = "正常"

    return result


def main() -> int:
    started = time.monotonic()
    global_deadline = started + GLOBAL_BUDGET_S
    collected_at = int(time.time() * 1000)

    config, cfg_err = load_config()
    host_secrets, secret_warnings = load_host_secrets()
    security_warnings = list(secret_warnings)

    if cfg_err:
        doc = {
            "schema_version": SCHEMA_VERSION,
            "collected_at": collected_at,
            "configured": False,
            "config_error": cfg_err,
            "security_warnings": security_warnings,
            "summary": {
                "total": 0,
                "up": 0,
                "degraded": 0,
                "down": 0,
                "misconfigured": 0,
                "avg_latency_ms": None,
                "avg_ttft_ms": None,
                "min_cert_days": None,
                "security_warnings": len(security_warnings),
            },
            "endpoints": [],
        }
        sys.stdout.write(json.dumps(doc, ensure_ascii=False))
        return 0

    raw_endpoints = config.get("endpoints")
    if not isinstance(raw_endpoints, list) or len(raw_endpoints) == 0:
        doc = {
            "schema_version": SCHEMA_VERSION,
            "collected_at": collected_at,
            "configured": False,
            "security_warnings": security_warnings,
            "summary": {
                "total": 0,
                "up": 0,
                "degraded": 0,
                "down": 0,
                "misconfigured": 0,
                "avg_latency_ms": None,
                "avg_ttft_ms": None,
                "min_cert_days": None,
                "security_warnings": len(security_warnings),
            },
            "endpoints": [],
        }
        sys.stdout.write(json.dumps(doc, ensure_ascii=False))
        return 0

    if len(raw_endpoints) > MAX_ENDPOINTS:
        security_warnings.append(f"配置端点数量超过上限（{MAX_ENDPOINTS}），仅探测前 {MAX_ENDPOINTS} 个")
        raw_endpoints = raw_endpoints[:MAX_ENDPOINTS]

    valid_eps: list[tuple[int, dict[str, Any]]] = []
    for i, item in enumerate(raw_endpoints):
        if isinstance(item, dict):
            valid_eps.append((i, item))

    results: list[dict[str, Any]] = []
    if valid_eps:
        workers = min(MAX_WORKERS, len(valid_eps))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(probe_endpoint, ep, idx, host_secrets, global_deadline): idx
                for idx, ep in valid_eps
            }
            ordered: list[tuple[int, dict[str, Any]]] = []
            for fut in concurrent.futures.as_completed(futures):
                idx = futures[fut]
                try:
                    ordered.append((idx, fut.result()))
                except Exception as exc:
                    ordered.append(
                        (
                            idx,
                            {
                                "id": f"endpoint-{idx + 1}",
                                "name": f"Endpoint {idx + 1}",
                                "base_url": "",
                                "probe_mode": "models",
                                "status": "down",
                                "status_reason": REDACTOR.scrub(f"探测异常：{exc}"),
                                "http_status": 0,
                                "latency_ms": None,
                                "error": {"code": "internal_error", "message": REDACTOR.scrub(str(exc))},
                                "checked_at": collected_at,
                            },
                        )
                    )
            ordered.sort(key=lambda pair: pair[0])
            results = [item for _, item in ordered]

    for r in results:
        sec = r.get("security") or {}
        if sec.get("key_source") == "rejected_inline":
            security_warnings.append(f"端点「{r['name']}」在插件配置中填写了明文 api_key，已被安全策略拒绝")
        if sec.get("insecure_http"):
            security_warnings.append(f"端点「{r['name']}」使用明文 HTTP 连接")
        if not sec.get("tls_verified") and not sec.get("insecure_http") and r.get("status") != "misconfigured":
            security_warnings.append(f"端点「{r['name']}」关闭了 TLS 证书校验")

    counts = {"up": 0, "degraded": 0, "down": 0, "misconfigured": 0}
    latencies: list[int] = []
    ttfts: list[int] = []
    cert_days: list[int] = []
    for r in results:
        st = r.get("status", "down")
        if st in counts:
            counts[st] += 1
        if isinstance(r.get("latency_ms"), int):
            latencies.append(r["latency_ms"])
        if isinstance(r.get("ttft_ms"), int):
            ttfts.append(r["ttft_ms"])
        tls = r.get("tls")
        if isinstance(tls, dict) and isinstance(tls.get("days_remaining"), int):
            cert_days.append(tls["days_remaining"])

    doc = {
        "schema_version": SCHEMA_VERSION,
        "collected_at": collected_at,
        "configured": True,
        "security_warnings": security_warnings,
        "summary": {
            "total": len(results),
            "up": counts["up"],
            "degraded": counts["degraded"],
            "down": counts["down"],
            "misconfigured": counts["misconfigured"],
            "avg_latency_ms": int(round(sum(latencies) / len(latencies))) if latencies else None,
            "avg_ttft_ms": int(round(sum(ttfts) / len(ttfts))) if ttfts else None,
            "min_cert_days": min(cert_days) if cert_days else None,
            "security_warnings": len(security_warnings),
        },
        "endpoints": results,
    }
    sys.stdout.write(json.dumps(doc, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
