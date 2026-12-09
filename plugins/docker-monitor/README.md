# Docker 容器监控 (`docker-monitor`)

ACAgent 官方 Docker 容器监控插件。通过只读 Docker Engine Unix Socket 采集主机上的容器状态、健康检查、资源占用与网络/磁盘 I/O，并在 ACAgent 面板中提供与原生设计系统一致的多主机容器监控视图。

## 功能特性

- **多主机容器总览**：跨主机汇总运行中 / 暂停 / 重启中 / 已停止容器数、异常告警数、容器总 CPU / 内存占用与实时网络吞吐。
- **精细化监控指标**：
  - 准确对齐 `docker stats` 的 CPU 使用率与 cgroups v1/v2 内存工作集（扣除 page cache）计算；
  - 基于 `ACAGENT_PLUGIN_DATA` 持久化计数器自动计算网络 RX/TX 速率与磁盘读写速率；
  - 自动识别不健康（`unhealthy`）、OOM 终止（`OOMKilled`）、崩溃重启（`restarting`）、非零退出码、高重启次数及 CPU/内存超阈告警；
  - 容器详情抽屉支持读取面板历史插件上报（`/api/plugins/{id}/reports`），绘制近期 CPU 与内存趋势图。
- **原生 UI 适配**：直接引用 `/api/public/plugin-ui.css` 与 `/api/public/plugin-sdk.js`，完整跟随 ACAgent 明暗主题与排版规范。

## 主机权限配置

ACAgent 默认 systemd 单元以非特权动态用户运行，访问 `/var/run/docker.sock` 需要由主机管理员显式授予 `docker` 组权限（注意：`docker` 组能够控制本机 Docker，权限等同于 root，请按需开启）：

- **方式一（推荐）**：在 ACAgent 面板「主机 → 添加主机」中勾选 **Docker 监控（`--docker`）**，或在已安装的主机上重新执行安装命令并加上 `--docker` 参数，安装脚本会自动配置 `SupplementaryGroups=docker`。
- **方式二（手动配置 systemd drop-in）**：

```bash
sudo systemctl edit acagent
```

写入：

```ini
[Service]
SupplementaryGroups=docker
```

保存后重载并重启服务：

```bash
sudo systemctl daemon-reload
sudo systemctl restart acagent
```

随后在主机上核对并信任该插件包：

```bash
sudo acagent plugin trust <sha256>
```

## 插件配置项

本插件已在 `plugin.json` 中声明完整的双语 `config_schema`。在 ACAgent 面板的「插件商店 → Docker 容器监控 → 设置」中可直接通过原生表单配置以下参数（全部字段可选，超出范围的值会被采集器自动收敛）：

```json
{
  "include_stopped": true,
  "collect_stats": true,
  "max_containers": 100,
  "stats_concurrency": 6,
  "request_timeout_s": 5,
  "cpu_warn_pct": 80,
  "cpu_crit_pct": 95,
  "mem_warn_pct": 80,
  "mem_crit_pct": 95,
  "restart_warn_count": 3,
  "expose_ports": true,
  "include_names": [],
  "exclude_names": []
}
```

## 安全设计

1. **零 Shell / 子进程调用**：采集脚本仅使用 Python 3 标准库直接通信 Docker Unix Socket，不调用 `docker` CLI 或任何 Shell 命令，杜绝命令注入。
2. **固定 Socket 白名单与只读访问**：仅对本机 `/var/run/docker.sock` 或 `/run/docker.sock` 发起只读 `GET` 请求；不接受面板配置下发的任意路径或远程 URL，防止路径穿越与 SSRF。
3. **不采集敏感信息**：绝不读取或上报容器的 `Config.Env`（环境变量）、命令行参数或任意自定义标签，仅提取用于分组的 `com.docker.compose.project` / `com.docker.compose.service`。
4. **资源与载荷收敛**：限制配置、状态文件与单次 API 响应体积；上报 JSON 严格控制在 240 KB 以内（低于 ACAgent 256 KB 上限），超限时优先保留异常和运行中容器并标记 `truncated: true`。
5. **零 `innerHTML` 防 XSS**：前端页面全部使用 `acagent.h()` 文本节点构建 DOM，在 ACAgent 沙箱 iframe 中只读运行。
