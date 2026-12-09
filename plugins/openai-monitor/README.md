# OpenAI 接口监控 (`openai-monitor`)

ACAgent 官方插件，用于监控 OpenAI 及各类 OpenAI 兼容接口（Azure OpenAI、DeepSeek、OpenRouter、OneAPI / NewAPI、LiteLLM、vLLM、Ollama 等）的可用性、模型目录、流式首字耗时（TTFT）、生成吞吐、速率限制配额与 TLS 证书状态。

## 核心功能

- **多端点并发监控**：单机支持同时监控最多 20 个 OpenAI / 兼容接口，受全局时间预算保护，不会触发 Agent 超时强杀。
- **三种探测模式**：
  - `models`（默认，零 Token 消耗）：探测 `GET /models`，检查鉴权、延迟、模型数量与预期模型是否缺失。
  - `chat`：同时探测 `GET /models` 与轻量级 `POST /chat/completions`（默认流式 `stream: true`），实测 **TTFT（首字耗时）**、总延迟、生成速度（`tok/s`）、Token 消耗与实际返回模型（识别静默路由/替换）。
  - `chat_only`：仅探测 `POST /chat/completions`，适合关闭了 `/models` 的网关。
- **速率配额与证书监控**：解析标准 `x-ratelimit-*` 响应头（RPM / TPM 剩余比例）与 HTTPS 证书剩余有效期，低于阈值自动标记为 `degraded`。
- **原生 ACAgent 面板适配**：基于 `/api/public/plugin-ui.css` 与 `/api/public/plugin-sdk.js`，支持明暗主题自动同步、心跳条（Beats）、SVG 延迟/TTFT 趋势图与单端点详情抽屉。

## 安全防护设计

1. **禁止在面板配置中填写明文密钥**：ACAgent 面板会将插件配置传给查看插件页面的用户，因此本插件拒绝 `api_key` 明文字段，仅允许通过以下两种主机侧方式提供密钥：
   - **环境变量 (`api_key_env`)**：仅允许白名单前缀 `OPENAI_`、`ACAGENT_OPENAI_`、`LLM_API_`、`AI_API_`（如 `OPENAI_API_KEY`），防止服务端配置越权读取主机其他敏感环境变量。
   - **主机密钥文件 (`api_key_ref`)**：仅从 `$ACAGENT_PLUGIN_DATA/secrets.json` 读取（拒绝符号链接、限制 64 KB、若权限过宽会告警），面板配置只填引用名。
2. **SSRF 防护 + DNS Pinning**：先解析目标域名并逐一校验所有解析出的 IP，再直接连接已校验 IP（同时保留原始 `Host` 头与 TLS SNI），防止 DNS Rebinding 绕过：
   - 链路本地与云元数据网段（`169.254.0.0/16`、`fe80::/10`、`fd00:ec2::/32` 等）**始终禁止**。
   - 内网与回环地址默认禁止，监控本机/内网自建网关时需显式开启 `allow_private_endpoints: true`。
3. **禁止 HTTP 重定向**：禁用 3xx 自动跟随，防止重定向绕过 SSRF 或泄露 `Authorization` 头。
4. **敏感信息自动脱敏**：所有错误输出自动擦除已加载密钥、`sk-...`、`Bearer ...` 等模式。
5. **零外部依赖、零 Shell 调用**：纯 Python 3 标准库实现，兼容 systemd `MemoryDenyWriteExecute=yes` 与低内存限制；页面严格使用 `acagent.h()` / `textContent` 防 XSS。

## 配置示例

在 ACAgent 面板 → **插件商店** → **OpenAI 接口监控** → **设置** → **插件配置** 中填入：

```json
{
  "endpoints": [
    {
      "name": "OpenAI Official",
      "base_url": "https://api.openai.com/v1",
      "api_key_env": "OPENAI_API_KEY",
      "probe_mode": "chat",
      "model": "gpt-4o-mini",
      "stream": true,
      "max_tokens": 8,
      "expected_models": ["gpt-4o-mini", "gpt-4o"],
      "latency_warn_ms": 3000,
      "cert_warn_days": 14
    },
    {
      "name": "Local Ollama",
      "base_url": "http://127.0.0.1:11434/v1",
      "auth_type": "none",
      "probe_mode": "models",
      "allow_insecure_http": true,
      "allow_private_endpoints": true
    }
  ]
}
```

### 主机侧注入密钥（推荐方式）

方式一：通过 systemd drop-in 注入环境变量：

```bash
sudo install -m 600 /dev/null /etc/acagent/openai-monitor.env
# 写入 OPENAI_API_KEY=sk-...
sudo systemctl edit acagent
```

```ini
[Service]
EnvironmentFile=/etc/acagent/openai-monitor.env
```

方式二：写入主机数据目录 `/var/lib/acagent/plugins/data/openai-monitor/secrets.json`（权限 `600`）：

```json
{
  "prod": "sk-..."
}
```

然后在面板配置对应端点中填写 `"api_key_ref": "prod"`。
