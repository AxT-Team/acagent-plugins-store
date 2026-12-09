#!/usr/bin/env python3
"""ACAgent official Docker container monitoring collector.

Security design:
- Pure Python standard library, zero shell / subprocess execution.
- Read-only GET requests to a fixed allowlist of local Docker Unix sockets.
  Server-provided config can never supply arbitrary paths, URLs, or regexes.
- Never reads or exports container environment variables (Config.Env), command
  arguments, or arbitrary labels that may contain secrets.
- Caps all HTTP response reads, config reads, state reads, and final JSON
  output (< 240 KB, safely under ACAgent's 256 KB MaxReportSize).
"""

from __future__ import annotations

import concurrent.futures
import errno
import http.client
import json
import os
import re
import socket
import stat
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

# Fixed allowlist of local Docker Engine Unix sockets.
# Never read socket paths or remote URLs from untrusted server config.
ALLOWED_SOCKETS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
)

CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")

MAX_CONFIG_BYTES = 16 * 1024
MAX_STATE_BYTES = 1024 * 1024
MAX_LIST_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_ITEM_RESPONSE_BYTES = 1 * 1024 * 1024
MAX_REPORT_BYTES = 240 * 1024  # Leave 16 KB headroom below ACAgent's 256 KB limit
MAX_FILTER_ITEMS = 50
MAX_FILTER_LEN = 64

DEFAULT_CONFIG: dict[str, Any] = {
    "include_stopped": True,
    "collect_stats": True,
    "max_containers": 100,
    "stats_concurrency": 6,
    "request_timeout_s": 5.0,
    "cpu_warn_pct": 80.0,
    "cpu_crit_pct": 95.0,
    "mem_warn_pct": 80.0,
    "mem_crit_pct": 95.0,
    "restart_warn_count": 3,
    "expose_ports": True,
    "include_names": [],
    "exclude_names": [],
}


class DockerSocketError(Exception):
    """Structured error raised when Docker Engine cannot be queried."""

    def __init__(self, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 client over a local AF_UNIX stream socket."""

    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _clamp_int(val: Any, default: int, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    return max(lo, min(hi, int(val)))


def _clamp_float(val: Any, default: float, lo: float, hi: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    v = float(val)
    if v != v:  # NaN
        return default
    return max(lo, min(hi, v))


def _clean_str_list(val: Any) -> list[str]:
    if not isinstance(val, list):
        return []
    out: list[str] = []
    for item in val[:MAX_FILTER_ITEMS]:
        if isinstance(item, str):
            s = item.strip()[:MAX_FILTER_LEN].lower()
            if s:
                out.append(s)
    return out


def load_config() -> dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    path = os.environ.get("ACAGENT_PLUGIN_CONFIG", "").strip()
    if not path:
        return cfg
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_CONFIG_BYTES + 1)
        if len(raw) > MAX_CONFIG_BYTES:
            return cfg
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            return cfg
    except Exception:
        return cfg

    if isinstance(parsed.get("include_stopped"), bool):
        cfg["include_stopped"] = parsed["include_stopped"]
    if isinstance(parsed.get("collect_stats"), bool):
        cfg["collect_stats"] = parsed["collect_stats"]
    if isinstance(parsed.get("expose_ports"), bool):
        cfg["expose_ports"] = parsed["expose_ports"]

    cfg["max_containers"] = _clamp_int(parsed.get("max_containers"), cfg["max_containers"], 1, 200)
    cfg["stats_concurrency"] = _clamp_int(parsed.get("stats_concurrency"), cfg["stats_concurrency"], 1, 16)
    cfg["request_timeout_s"] = _clamp_float(parsed.get("request_timeout_s"), cfg["request_timeout_s"], 1.0, 15.0)
    cfg["cpu_warn_pct"] = _clamp_float(parsed.get("cpu_warn_pct"), cfg["cpu_warn_pct"], 1.0, 1000.0)
    cfg["cpu_crit_pct"] = _clamp_float(
        parsed.get("cpu_crit_pct"), cfg["cpu_crit_pct"], cfg["cpu_warn_pct"], 1000.0
    )
    cfg["mem_warn_pct"] = _clamp_float(parsed.get("mem_warn_pct"), cfg["mem_warn_pct"], 1.0, 100.0)
    cfg["mem_crit_pct"] = _clamp_float(
        parsed.get("mem_crit_pct"), cfg["mem_crit_pct"], cfg["mem_warn_pct"], 100.0
    )
    cfg["restart_warn_count"] = _clamp_int(
        parsed.get("restart_warn_count"), cfg["restart_warn_count"], 1, 1000
    )
    cfg["include_names"] = _clean_str_list(parsed.get("include_names"))
    cfg["exclude_names"] = _clean_str_list(parsed.get("exclude_names"))
    return cfg


def find_docker_socket() -> str:
    """Return the first accessible Unix socket from the fixed allowlist."""
    last_perm_err: str | None = None
    for candidate in ALLOWED_SOCKETS:
        try:
            st = os.stat(candidate)
        except FileNotFoundError:
            continue
        except PermissionError:
            last_perm_err = candidate
            continue
        except OSError:
            continue

        if not stat.S_ISSOCK(st.st_mode):
            continue
        if not os.access(candidate, os.R_OK | os.W_OK):
            last_perm_err = candidate
            continue
        return candidate

    if last_perm_err:
        raise DockerSocketError(
            "permission_denied",
            f"无权访问 {last_perm_err}",
            "请使用安装命令加 `--docker` 选项，或通过 `sudo systemctl edit acagent` 添加 `SupplementaryGroups=docker` 并重启 acagent 服务。",
        )
    raise DockerSocketError(
        "socket_not_found",
        "未检测到本机 Docker Unix Socket（/var/run/docker.sock）",
        "请确认主机已安装并启动 Docker Engine 服务。",
    )


def docker_get_json(
    socket_path: str,
    api_path: str,
    timeout: float,
    max_bytes: int = MAX_ITEM_RESPONSE_BYTES,
) -> Any:
    """Issue a strictly read-only GET request to the Docker Engine Unix socket."""
    if not api_path.startswith("/") or "\r" in api_path or "\n" in api_path or ".." in api_path:
        raise ValueError("invalid docker api path")

    conn = UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        conn.request("GET", api_path, headers={"Host": "localhost", "Accept": "application/json"})
        resp = conn.getresponse()
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise DockerSocketError(
                    "response_too_large",
                    f"Docker API 响应超过大小上限 ({api_path})",
                )
            chunks.append(chunk)
        body = b"".join(chunks)
        if resp.status >= 400:
            detail = ""
            try:
                err_obj = json.loads(body.decode("utf-8", errors="replace"))
                if isinstance(err_obj, dict) and err_obj.get("message"):
                    detail = str(err_obj["message"])[:200]
            except Exception:
                detail = body.decode("utf-8", errors="replace")[:200]
            raise DockerSocketError(
                f"http_{resp.status}",
                f"Docker API 返回 HTTP {resp.status}: {detail}".strip(),
            )
        return json.loads(body.decode("utf-8"))
    except DockerSocketError:
        raise
    except PermissionError as exc:
        raise DockerSocketError(
            "permission_denied",
            f"无权连接 {socket_path}: {exc}",
            "请通过 `sudo systemctl edit acagent` 添加 `SupplementaryGroups=docker` 并重启 acagent 服务。",
        ) from exc
    except FileNotFoundError as exc:
        raise DockerSocketError(
            "socket_not_found",
            f"Docker Socket 不存在: {socket_path}",
            "请确认主机已安装并启动 Docker Engine 服务。",
        ) from exc
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise DockerSocketError(
                "permission_denied",
                f"无权连接 {socket_path}",
                "请通过 `sudo systemctl edit acagent` 添加 `SupplementaryGroups=docker` 并重启 acagent 服务。",
            ) from exc
        if exc.errno in (errno.ENOENT, errno.ECONNREFUSED):
            raise DockerSocketError(
                "daemon_unreachable",
                "无法连接 Docker 守护进程（服务可能未运行）",
                "请检查 `systemctl status docker`。",
            ) from exc
        raise DockerSocketError("socket_error", f"Docker Socket 通信失败: {exc}") from exc
    finally:
        try:
            conn.close()
        except Exception:
            pass


def parse_iso_ts_ms(value: Any) -> int | None:
    if not isinstance(value, str) or not value or value.startswith("0001-01-01"):
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Python 3.10 fromisoformat supports up to 6 fractional digits; Docker returns 9 (nanoseconds).
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(.*)$", s)
    if not m:
        return None
    base, frac, tz = m.groups()
    if frac:
        frac = (frac + "000000")[:6]
        s = f"{base}.{frac}{tz}"
    else:
        s = f"{base}{tz}"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except Exception:
        return None


def truncate_str(val: Any, limit: int) -> str:
    if not isinstance(val, str):
        return ""
    s = val.strip()
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 1)] + "…"


def compute_cpu_pct(stats: dict[str, Any]) -> float:
    cpu_stats = stats.get("cpu_stats") or {}
    pre_stats = stats.get("precpu_stats") or {}
    cur_usage = (cpu_stats.get("cpu_usage") or {}).get("total_usage") or 0
    pre_usage = (pre_stats.get("cpu_usage") or {}).get("total_usage") or 0
    cur_sys = cpu_stats.get("system_cpu_usage") or 0
    pre_sys = pre_stats.get("system_cpu_usage") or 0

    cpu_delta = cur_usage - pre_usage
    sys_delta = cur_sys - pre_sys
    if cpu_delta <= 0 or sys_delta <= 0:
        return 0.0

    online_cpus = cpu_stats.get("online_cpus")
    if not online_cpus:
        percpu = (cpu_stats.get("cpu_usage") or {}).get("percpu_usage") or []
        online_cpus = len(percpu) if percpu else 1

    return round((cpu_delta / sys_delta) * online_cpus * 100.0, 2)


def compute_memory(stats: dict[str, Any], host_mem_total: int) -> tuple[int, int, int, float]:
    """Return (mem_used, mem_cache, mem_limit, mem_pct) matching `docker stats`."""
    mem_stats = stats.get("memory_stats") or {}
    usage = int(mem_stats.get("usage") or 0)
    limit = int(mem_stats.get("limit") or 0)
    detail = mem_stats.get("stats") or {}

    cache = 0
    for key in ("total_inactive_file", "inactive_file", "cache"):
        val = detail.get(key)
        if isinstance(val, (int, float)) and 0 < int(val) < usage:
            cache = int(val)
            break

    used = max(0, usage - cache)
    effective_limit = limit
    if host_mem_total > 0 and (effective_limit <= 0 or effective_limit > host_mem_total):
        effective_limit = host_mem_total
    pct = round((used / effective_limit) * 100.0, 2) if effective_limit > 0 else 0.0
    return used, cache, effective_limit, pct


def compute_network(stats: dict[str, Any]) -> tuple[int, int]:
    networks = stats.get("networks")
    if not isinstance(networks, dict):
        return 0, 0
    rx = 0
    tx = 0
    for iface in networks.values():
        if isinstance(iface, dict):
            rx += int(iface.get("rx_bytes") or 0)
            tx += int(iface.get("tx_bytes") or 0)
    return rx, tx


def compute_blkio(stats: dict[str, Any]) -> tuple[int, int]:
    blk = (stats.get("blkio_stats") or {}).get("io_service_bytes_recursive")
    if not isinstance(blk, list):
        return 0, 0
    read_b = 0
    write_b = 0
    for entry in blk:
        if not isinstance(entry, dict):
            continue
        op = str(entry.get("op") or "").lower()
        val = int(entry.get("value") or 0)
        if op == "read":
            read_b += val
        elif op == "write":
            write_b += val
    return read_b, write_b


def load_prev_state() -> dict[str, Any]:
    data_dir = os.environ.get("ACAGENT_PLUGIN_DATA", "").strip()
    if not data_dir:
        return {}
    state_path = Path(data_dir) / "prev_counters.json"
    try:
        if not state_path.is_file():
            return {}
        raw = state_path.read_bytes()
        if len(raw) > MAX_STATE_BYTES:
            return {}
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def save_prev_state(ts_s: float, counters: dict[str, dict[str, int]]) -> None:
    data_dir = os.environ.get("ACAGENT_PLUGIN_DATA", "").strip()
    if not data_dir:
        return
    try:
        dir_path = Path(data_dir)
        if not dir_path.is_dir():
            return
        payload = json.dumps({"ts": ts_s, "containers": counters}, separators=(",", ":")).encode("utf-8")
        if len(payload) > MAX_STATE_BYTES:
            return
        fd, tmp_name = tempfile.mkstemp(prefix=".prev_counters_", dir=str(dir_path))
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, payload)
            os.close(fd)
            os.replace(tmp_name, dir_path / "prev_counters.json")
        except Exception:
            try:
                os.close(fd)
            except Exception:
                pass
            try:
                os.unlink(tmp_name)
            except Exception:
                pass
    except Exception:
        pass


def match_name_filters(name: str, include_names: list[str], exclude_names: list[str]) -> bool:
    low = name.lower()
    if include_names and not any(tok in low for tok in include_names):
        return False
    if exclude_names and any(tok in low for tok in exclude_names):
        return False
    return True


def extract_ports(raw_ports: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_ports, list):
        return []
    seen: set[tuple[str, int, int, str]] = set()
    ports: list[dict[str, Any]] = []
    for p in raw_ports[:24]:
        if not isinstance(p, dict):
            continue
        ip = str(p.get("IP") or "")
        pub = int(p.get("PublicPort") or 0)
        priv = int(p.get("PrivatePort") or 0)
        proto = str(p.get("Type") or "tcp")
        key = (ip, pub, priv, proto)
        if key in seen or priv <= 0:
            continue
        seen.add(key)
        item: dict[str, Any] = {"private": priv, "type": proto}
        if pub > 0:
            item["public"] = pub
        if ip:
            item["ip"] = ip
        ports.append(item)
    return ports


def evaluate_alerts(c: dict[str, Any], cfg: dict[str, Any]) -> list[dict[str, str]]:
    alerts: list[dict[str, str]] = []
    state = c.get("state", "")
    health = c.get("health", "")

    if health == "unhealthy":
        alerts.append({"code": "unhealthy", "level": "err", "message": "健康检查失败"})
    if c.get("oom_killed"):
        alerts.append({"code": "oom_killed", "level": "err", "message": "触发 OOM 被系统终止"})
    if state == "restarting":
        alerts.append({"code": "restarting", "level": "err", "message": "容器正在不断重启"})
    if state in ("exited", "dead") and c.get("exit_code") not in (None, 0):
        alerts.append(
            {
                "code": "exited_error",
                "level": "err",
                "message": f"异常退出 (exit {c['exit_code']})",
            }
        )
    restarts = int(c.get("restart_count") or 0)
    if restarts >= cfg["restart_warn_count"]:
        alerts.append(
            {
                "code": "high_restarts",
                "level": "warn",
                "message": f"累计重启 {restarts} 次",
            }
        )

    if state == "running":
        cpu = c.get("cpu_pct")
        if isinstance(cpu, (int, float)):
            if cpu >= cfg["cpu_crit_pct"]:
                alerts.append({"code": "high_cpu", "level": "err", "message": f"CPU 使用率过高 ({cpu:.1f}%)"})
            elif cpu >= cfg["cpu_warn_pct"]:
                alerts.append({"code": "high_cpu", "level": "warn", "message": f"CPU 使用率偏高 ({cpu:.1f}%)"})

        mem = c.get("mem_pct")
        if isinstance(mem, (int, float)):
            if mem >= cfg["mem_crit_pct"]:
                alerts.append({"code": "high_mem", "level": "err", "message": f"内存使用率过高 ({mem:.1f}%)"})
            elif mem >= cfg["mem_warn_pct"]:
                alerts.append({"code": "high_mem", "level": "warn", "message": f"内存使用率偏高 ({mem:.1f}%)"})

    return alerts


def state_sort_rank(c: dict[str, Any]) -> tuple[int, int, float, str]:
    """Order containers: alerts first, then restarting/running, then CPU desc."""
    alerts = c.get("alerts") or []
    has_err = 0 if any(a.get("level") == "err" for a in alerts) else 1
    has_warn = 0 if alerts else 1
    state_order = {
        "restarting": 0,
        "running": 1,
        "paused": 2,
        "created": 3,
        "exited": 4,
        "dead": 5,
    }
    st = state_order.get(str(c.get("state") or ""), 6)
    cpu = -(float(c.get("cpu_pct") or 0.0))
    return (has_err, has_warn, st, cpu)


def inspect_and_stats(
    socket_path: str,
    raw: dict[str, Any],
    cfg: dict[str, Any],
    host_mem_total: int,
    prev_entry: dict[str, Any] | None,
    dt_s: float | None,
) -> tuple[dict[str, Any], dict[str, int] | None]:
    full_id = str(raw.get("Id") or "")
    names = raw.get("Names") or []
    name = str(names[0]).lstrip("/") if names else full_id[:12]
    labels = raw.get("Labels") if isinstance(raw.get("Labels"), dict) else {}

    # Extract only safe, non-secret Docker Compose grouping labels.
    compose_project = truncate_str(labels.get("com.docker.compose.project", ""), 64)
    compose_service = truncate_str(labels.get("com.docker.compose.service", ""), 64)

    state = str(raw.get("State") or "unknown").lower()
    created_s = int(raw.get("Created") or 0)
    mounts = raw.get("Mounts") if isinstance(raw.get("Mounts"), list) else []
    net_mode = str((raw.get("HostConfig") or {}).get("NetworkMode") or "")

    item: dict[str, Any] = {
        "id": full_id[:12],
        "full_id": full_id[:64],
        "name": truncate_str(name, 96),
        "image": truncate_str(str(raw.get("Image") or ""), 128),
        "state": state,
        "status": truncate_str(str(raw.get("Status") or ""), 96),
        "created_at": created_s * 1000 if created_s > 0 else None,
        "started_at": None,
        "finished_at": None,
        "restart_count": 0,
        "restart_policy": "",
        "exit_code": None,
        "oom_killed": False,
        "health": "",
        "health_streak": 0,
        "health_log": "",
        "compose_project": compose_project,
        "compose_service": compose_service,
        "network_mode": truncate_str(net_mode, 48),
        "mounts_count": len(mounts),
        "ports": extract_ports(raw.get("Ports")) if cfg["expose_ports"] else [],
        "cpu_pct": None,
        "cpu_limit_cores": None,
        "mem_used": None,
        "mem_cache": None,
        "mem_limit": None,
        "mem_pct": None,
        "net_rx": None,
        "net_tx": None,
        "net_rx_rate": None,
        "net_tx_rate": None,
        "blk_read": None,
        "blk_write": None,
        "blk_read_rate": None,
        "blk_write_rate": None,
        "pids": None,
        "pids_limit": None,
    }

    if not CONTAINER_ID_RE.match(full_id):
        item["alerts"] = evaluate_alerts(item, cfg)
        return item, None

    timeout = cfg["request_timeout_s"]

    # Safe inspect: explicitly extract only operational telemetry (never Config.Env / Args).
    try:
        insp = docker_get_json(socket_path, f"/containers/{full_id}/json", timeout)
        if isinstance(insp, dict):
            item["restart_count"] = int(insp.get("RestartCount") or 0)
            st_obj = insp.get("State") if isinstance(insp.get("State"), dict) else {}
            item["started_at"] = parse_iso_ts_ms(st_obj.get("StartedAt"))
            item["finished_at"] = parse_iso_ts_ms(st_obj.get("FinishedAt"))
            if "ExitCode" in st_obj and isinstance(st_obj.get("ExitCode"), int):
                item["exit_code"] = st_obj["ExitCode"]
            item["oom_killed"] = bool(st_obj.get("OOMKilled", False))

            health_obj = st_obj.get("Health")
            if isinstance(health_obj, dict):
                item["health"] = truncate_str(str(health_obj.get("Status") or "").lower(), 24)
                item["health_streak"] = int(health_obj.get("FailingStreak") or 0)
                logs = health_obj.get("Log")
                if isinstance(logs, list) and logs:
                    last_log = logs[-1]
                    if isinstance(last_log, dict):
                        item["health_log"] = truncate_str(str(last_log.get("Output") or ""), 160)

            hc = insp.get("HostConfig") if isinstance(insp.get("HostConfig"), dict) else {}
            rp = hc.get("RestartPolicy") if isinstance(hc.get("RestartPolicy"), dict) else {}
            item["restart_policy"] = truncate_str(str(rp.get("Name") or ""), 32)
            nano_cpus = int(hc.get("NanoCpus") or 0)
            if nano_cpus > 0:
                item["cpu_limit_cores"] = round(nano_cpus / 1e9, 2)
    except Exception:
        pass

    next_counter: dict[str, int] | None = None

    if cfg["collect_stats"] and state == "running":
        try:
            stats = docker_get_json(
                socket_path,
                f"/containers/{full_id}/stats?stream=false&one-shot=false",
                timeout,
            )
            if isinstance(stats, dict):
                item["cpu_pct"] = compute_cpu_pct(stats)
                mem_used, mem_cache, mem_limit, mem_pct = compute_memory(stats, host_mem_total)
                item["mem_used"] = mem_used
                item["mem_cache"] = mem_cache
                item["mem_limit"] = mem_limit
                item["mem_pct"] = mem_pct

                rx, tx = compute_network(stats)
                blk_r, blk_w = compute_blkio(stats)
                item["net_rx"] = rx
                item["net_tx"] = tx
                item["blk_read"] = blk_r
                item["blk_write"] = blk_w

                next_counter = {
                    "net_rx": rx,
                    "net_tx": tx,
                    "blk_read": blk_r,
                    "blk_write": blk_w,
                }
                if prev_entry and dt_s and dt_s > 0.5:
                    for field, rate_field in (
                        ("net_rx", "net_rx_rate"),
                        ("net_tx", "net_tx_rate"),
                        ("blk_read", "blk_read_rate"),
                        ("blk_write", "blk_write_rate"),
                    ):
                        prev_val = prev_entry.get(field)
                        cur_val = next_counter[field]
                        if isinstance(prev_val, (int, float)) and cur_val >= prev_val:
                            item[rate_field] = round((cur_val - prev_val) / dt_s, 1)

                pids_stats = stats.get("pids_stats") if isinstance(stats.get("pids_stats"), dict) else {}
                if "current" in pids_stats and isinstance(pids_stats["current"], int):
                    item["pids"] = pids_stats["current"]
                if "limit" in pids_stats and isinstance(pids_stats["limit"], int) and pids_stats["limit"] > 0:
                    item["pids_limit"] = pids_stats["limit"]
        except Exception:
            pass

    item["alerts"] = evaluate_alerts(item, cfg)
    return item, next_counter


def fit_report_budget(report: dict[str, Any]) -> str:
    """Serialize report compactly and trim container list if needed to stay under 240 KB."""
    encoded = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) <= MAX_REPORT_BYTES:
        return encoded

    containers = list(report.get("containers") or [])
    report["truncated"] = True
    while containers:
        containers.pop()
        report["containers"] = containers
        encoded = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
        if len(encoded.encode("utf-8")) <= MAX_REPORT_BYTES:
            return encoded
    return encoded


def collect() -> dict[str, Any]:
    now_s = time.time()
    now_ms = int(now_s * 1000)
    cfg = load_config()

    try:
        socket_path = find_docker_socket()
    except DockerSocketError as exc:
        return {
            "schema_version": SCHEMA_VERSION,
            "collected_at": now_ms,
            "available": False,
            "error_code": exc.code,
            "error": exc.message,
            "hint": exc.hint,
            "engine": None,
            "summary": None,
            "containers": [],
            "truncated": False,
        }

    timeout = cfg["request_timeout_s"]
    try:
        info = docker_get_json(socket_path, "/info", timeout)
        version = docker_get_json(socket_path, "/version", timeout)
        all_flag = "1" if cfg["include_stopped"] else "0"
        raw_containers = docker_get_json(
            socket_path,
            f"/containers/json?all={all_flag}",
            timeout,
            max_bytes=MAX_LIST_RESPONSE_BYTES,
        )
    except DockerSocketError as exc:
        return {
            "schema_version": SCHEMA_VERSION,
            "collected_at": now_ms,
            "available": False,
            "error_code": exc.code,
            "error": exc.message,
            "hint": exc.hint,
            "engine": None,
            "summary": None,
            "containers": [],
            "truncated": False,
        }

    if not isinstance(info, dict):
        info = {}
    if not isinstance(version, dict):
        version = {}
    if not isinstance(raw_containers, list):
        raw_containers = []

    host_mem_total = int(info.get("MemTotal") or 0)
    engine = {
        "server_version": truncate_str(str(info.get("ServerVersion") or version.get("Version") or ""), 32),
        "api_version": truncate_str(str(version.get("ApiVersion") or ""), 16),
        "os": truncate_str(str(info.get("OperatingSystem") or version.get("Os") or ""), 64),
        "arch": truncate_str(str(info.get("Architecture") or version.get("Arch") or ""), 24),
        "kernel": truncate_str(str(info.get("KernelVersion") or version.get("KernelVersion") or ""), 64),
        "storage_driver": truncate_str(str(info.get("Driver") or ""), 32),
        "cgroup_driver": truncate_str(str(info.get("CgroupDriver") or ""), 32),
        "cgroup_version": truncate_str(str(info.get("CgroupVersion") or ""), 8),
        "ncpu": int(info.get("NCPU") or 0),
        "mem_total": host_mem_total,
        "images": int(info.get("Images") or 0),
    }

    # Filter containers by safe substring lists before querying per-container stats.
    filtered: list[dict[str, Any]] = []
    for raw in raw_containers:
        if not isinstance(raw, dict):
            continue
        names = raw.get("Names") or []
        cname = str(names[0]).lstrip("/") if names else str(raw.get("Id") or "")[:12]
        if match_name_filters(cname, cfg["include_names"], cfg["exclude_names"]):
            filtered.append(raw)

    # Prioritize running/restarting containers if container count exceeds max_containers.
    def _pre_rank(raw: dict[str, Any]) -> int:
        st = str(raw.get("State") or "").lower()
        return {"restarting": 0, "running": 1, "paused": 2, "created": 3, "exited": 4, "dead": 5}.get(st, 6)

    filtered.sort(key=_pre_rank)
    truncated = len(filtered) > cfg["max_containers"]
    selected = filtered[: cfg["max_containers"]]

    prev_state = load_prev_state()
    prev_ts = prev_state.get("ts")
    prev_map = prev_state.get("containers") if isinstance(prev_state.get("containers"), dict) else {}
    dt_s = (now_s - float(prev_ts)) if isinstance(prev_ts, (int, float)) and 0.5 < (now_s - float(prev_ts)) < 3600 else None

    containers: list[dict[str, Any]] = []
    next_counters: dict[str, dict[str, int]] = {}

    if selected:
        workers = min(cfg["stats_concurrency"], len(selected))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(
                    inspect_and_stats,
                    socket_path,
                    raw,
                    cfg,
                    host_mem_total,
                    prev_map.get(str(raw.get("Id") or "")[:12]),
                    dt_s,
                )
                for raw in selected
            ]
            for fut in concurrent.futures.as_completed(futures):
                try:
                    c_item, c_counter = fut.result()
                    containers.append(c_item)
                    if c_counter is not None:
                        next_counters[c_item["id"]] = c_counter
                except Exception:
                    continue

    containers.sort(key=state_sort_rank)
    if next_counters:
        save_prev_state(now_s, next_counters)

    running = sum(1 for c in containers if c["state"] == "running")
    paused = sum(1 for c in containers if c["state"] == "paused")
    restarting = sum(1 for c in containers if c["state"] == "restarting")
    stopped = sum(1 for c in containers if c["state"] not in ("running", "paused", "restarting"))
    unhealthy = sum(1 for c in containers if c["health"] == "unhealthy")
    oom_killed = sum(1 for c in containers if c["oom_killed"])
    alert_containers = sum(1 for c in containers if c["alerts"])
    alert_total = sum(len(c["alerts"]) for c in containers)

    cpu_total = round(sum(float(c["cpu_pct"] or 0.0) for c in containers if c["cpu_pct"] is not None), 2)
    mem_total_used = sum(int(c["mem_used"] or 0) for c in containers if c["mem_used"] is not None)
    net_rx_rate_total = round(
        sum(float(c["net_rx_rate"] or 0.0) for c in containers if c["net_rx_rate"] is not None), 1
    )
    net_tx_rate_total = round(
        sum(float(c["net_tx_rate"] or 0.0) for c in containers if c["net_tx_rate"] is not None), 1
    )
    blk_r_rate_total = round(
        sum(float(c["blk_read_rate"] or 0.0) for c in containers if c["blk_read_rate"] is not None), 1
    )
    blk_w_rate_total = round(
        sum(float(c["blk_write_rate"] or 0.0) for c in containers if c["blk_write_rate"] is not None), 1
    )

    summary = {
        "total": len(containers),
        "total_discovered": len(filtered),
        "running": running,
        "paused": paused,
        "restarting": restarting,
        "stopped": stopped,
        "unhealthy": unhealthy,
        "oom_killed": oom_killed,
        "alert_containers": alert_containers,
        "alert_total": alert_total,
        "cpu_pct_total": cpu_total,
        "mem_used_total": mem_total_used,
        "net_rx_rate_total": net_rx_rate_total,
        "net_tx_rate_total": net_tx_rate_total,
        "blk_read_rate_total": blk_r_rate_total,
        "blk_write_rate_total": blk_w_rate_total,
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": now_ms,
        "available": True,
        "error_code": "",
        "error": "",
        "hint": "",
        "engine": engine,
        "summary": summary,
        "containers": containers,
        "truncated": truncated,
    }


def main() -> int:
    try:
        report = collect()
    except Exception as exc:
        report = {
            "schema_version": SCHEMA_VERSION,
            "collected_at": int(time.time() * 1000),
            "available": False,
            "error_code": "unexpected_error",
            "error": truncate_str(str(exc), 200),
            "hint": "",
            "engine": None,
            "summary": None,
            "containers": [],
            "truncated": False,
        }
    sys.stdout.write(fit_report_budget(report))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
