# OpenAI 接口监控（`openai-monitor`）

ACAgent 官方插件，用于持续监控 OpenAI 及兼容接口（DeepSeek、OpenRouter、Azure OpenAI、OneAPI / NewAPI、vLLM、Ollama 等）的可用性、模型目录、流式首字延迟（TTFT）、生成吞吐量、速率配额与 TLS 证书状态。

## 核心能力

- **零额外依赖**：采集脚本完全基于 Python 3 标准库，无需安装 `requests` 或 `openai` SDK，且不调用任何子进程。
- **面板声明式表单配置（`config_schema`）**：提供完整中英双语表单，支持直接在 ACAgent Server Web UI 中配置端点与 `api_key`（无需手工配置主机环境变量或 `secrets.json`）。
- **三种探测模式**：
  - `models`（默认）：仅调用 `GET /models`，零 Token 消耗，支持 `expected_models` 预期模型存在性校验。
  - `chat`：先校验 `/models`，再执行极简 `POST /chat/completions`（默认流式 SSE + `max_tokens: 8`），精确测量 TTFT、总延迟、生成吞吐（tok/s）与 Token 用量。
  - `chat_only`：仅执行对话推理探测（适配不暴露 `/models` 的网关）。
  - 自动适配 `o1` / `o3` / `o4` / `gpt-5` 等推理模型（使用 `max_completion_tokens` 替代 `max_tokens`）。
- **速率配额 & TLS 证书监控**：解析 `x-ratelimit-*` 请求/Token 剩余配额与重置时间；解析 HTTPS 证书到期时间并在低于 `cert_warn_days` 时自动标记降级。
- **原生 ACAgent UI 适配**：复用 `/api/public/plugin-ui.css` 与 `/api/public/plugin-sdk.js`，自动同步浅色 / 深色主题与自定义主题色，提供 Beats 风格历史状态条、SVG 延迟/TTFT 趋势图、配额进度条与多主机视图。

## 安全防护设计

1. **声明式 `secret` 字段隔离**：`plugin.json` 将 `api_key` 声明为 `type: "secret"`。ACAgent Server 保存后在面板 API 与界面中自动脱敏（`********`），在向插件页面 iframe 广播 `acagent:data` 时自动剔除该字段，仅将真实密钥通过 `ACAGENT_PLUGIN_CONFIG` 下发给受信任的 Agent 执行探测。
2. **DNS Pinning 防 SSRF / DNS Rebinding**：每次探测先解析域名并校验所有 IP；**始终禁止**云元数据与链路本地地址（`169.254.0.0/16`、`fe80::/10`、`fd00:ec2::/32`、`0.0.0.0/8` 等），默认禁止私网与回环地址（仅在显式开启 `allow_private_endpoints` 时放行），随后直接拨号已校验 IP 并保留 TLS SNI 与 `Host` 头。
3. **禁止 HTTP 重定向**：禁用 `3xx` 自动跟随，防止跳转到内网地址或向第三方泄漏 `Authorization` / `api-key` 请求头。
4. **TLS 强校验**：默认强制 HTTPS 与系统 CA 证书校验；公网端点不允许关闭 `verify_tls`。
5. **错误与日志脱敏**：采集器在启动阶段即把所有已配置的 `api_key` 注册到脱敏器，并结合正则（`sk-*`、`Bearer ...`、`api_key=...`）对所有错误信息与上报字段强制脱敏，确保密钥绝不出现在上报数据或页面中。
6. **资源边界保护**：单轮最多 20 个端点、最多 4 并发、单响应上限 256 KB、总耗时预算 38s（低于 45s 插件超时）。

## 快速配置

在 ACAgent 面板进入 **插件管理 → OpenAI 接口监控 → 配置**，直接在可视化表单中添加监控端点并填写 `API Key`，勾选需要执行探测的主机并保存即可。

> 修改其他配置项时，保留表单中已脱敏的 `********` 占位符即可维持原密钥不变；若需轮换密钥，直接输入新密钥保存。

### 高级模式 JSON 示例

```json
{
  "endpoints": [
    {
      "name": "OpenAI Official",
      "base_url": "https://api.openai.com/v1",
      "auth_type": "bearer",
      "api_key": "sk-...",
      "probe_mode": "chat",
      "model": "gpt-4o-mini",
      "stream": true,
      "max_tokens": 8,
      "expected_models": ["gpt-4o-mini", "gpt-4o"],
      "latency_warn_ms": 3000,
      "cert_warn_days": 14
    },
    {
      "name": "Local Ollama / vLLM",
      "base_url": "http://127.0.0.1:11434/v1",
      "auth_type": "none",
      "probe_mode": "models",
      "allow_insecure_http": true,
      "allow_private_endpoints": true
    }
  ]
}
```

## 端点字段说明（`endpoints[]`）

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `name` | `string` | 必填 | 端点显示名称 |
| `base_url` | `string` | `https://api.openai.com/v1` | OpenAI 兼容接口根地址 |
| `auth_type` | `select` | `bearer` | `bearer`（`Authorization: Bearer`）、`api-key`（Azure `api-key` 头）、`none`（无鉴权） |
| `api_key` | `secret` | - | API 密钥；面板脱敏保存，不暴露给插件页面，仅下发给 Agent |
| `probe_mode` | `select` | `models` | `models` / `chat` / `chat_only` |
| `model` | `string` | - | `chat` / `chat_only` 模式下必填的测试模型 ID |
| `stream` | `boolean` | `true` | 是否使用流式 SSE 测量首字延迟（TTFT） |
| `max_tokens` | `integer` | `8` | 探测请求最大生成 Token 数（`1`–`64`） |
| `expected_models` | `string_list` | `[]` | 预期模型列表；缺失任一模型时状态标记为降级 |
| `organization` / `project` | `string` | - | 可选 `OpenAI-Organization` / `OpenAI-Project` 请求头 |
| `timeout_s` | `integer` | `12` | 单次 HTTP 请求超时秒数（`2`–`25`） |
| `latency_warn_ms` | `integer` | `3000` | 总延迟超过该阈值标记为降级（`100`–`60000`） |
| `cert_warn_days` | `integer` | `14` | TLS 证书剩余天数低于该阈值标记为降级（`1`–`365`） |
| `allow_private_endpoints` | `boolean` | `false` | 允许探测内网/本机 IP（云元数据 `169.254.0.0/16` 始终禁止） |
| `allow_insecure_http` | `boolean` | `false` | 允许 `http://` 明文连接（仅建议本地网关） |
| `verify_tls` | `boolean` | `true` | 校验 TLS 证书（公网端点强制开启） |
