(() => {
  "use strict";

  const h = acagent.h;
  const SVG_NS = "http://www.w3.org/2000/svg";

  const STATUS_META = {
    up: { cls: "ac-ok", beat: "ok", label: "正常" },
    degraded: { cls: "ac-warn", beat: "warn", label: "降级" },
    down: { cls: "ac-err", beat: "fail", label: "异常" },
    misconfigured: { cls: "ac-warn", beat: "fail", label: "配置错误" },
  };

  const HOST_STATE_META = {
    running: { cls: "ac-ok", label: "运行中" },
    untrusted: { cls: "ac-warn", label: "待信任" },
    downloading: { cls: "ac-info", label: "下载中" },
    pending: { cls: "", label: "等待下发" },
    disabled: { cls: "", label: "未开启插件" },
    rejected: { cls: "ac-err", label: "已拒绝" },
    error: { cls: "ac-err", label: "运行出错" },
  };

  const KEY_SOURCE_LABEL = {
    env: "主机环境变量（隔离）",
    file: "主机密钥文件 secrets.json",
    none: "无鉴权（本地网关）",
    rejected_inline: "已拦截明文 api_key",
    invalid_env: "环境变量名未通过白名单",
    invalid_ref: "密钥引用名非法",
    missing: "未配置密钥",
  };

  const state = {
    msg: null,
    activeTab: "endpoints",
    selectedHostId: "",
    statusFilter: "all",
    selectedEndpointId: "",
    showGuide: false,
    historyByHost: new Map(), // agent_id -> PluginReport[]
    historyLoading: false,
  };

  const els = {
    title: document.getElementById("page-title"),
    version: document.getElementById("page-version"),
    sub: document.getElementById("page-sub"),
    hostSelect: document.getElementById("host-select"),
    statusFilter: document.getElementById("status-filter"),
    btnRefresh: document.getElementById("btn-refresh"),
    btnGuide: document.getElementById("btn-guide"),
    alertsBox: document.getElementById("alerts-box"),
    kpiAvail: document.getElementById("kpi-avail"),
    kpiAvailHint: document.getElementById("kpi-avail-hint"),
    kpiLatency: document.getElementById("kpi-latency"),
    kpiLatencyHint: document.getElementById("kpi-latency-hint"),
    kpiQuota: document.getElementById("kpi-quota"),
    kpiQuotaHint: document.getElementById("kpi-quota-hint"),
    kpiTls: document.getElementById("kpi-tls"),
    kpiTlsHint: document.getElementById("kpi-tls-hint"),
    guideSection: document.getElementById("guide-section"),
    emptyBox: document.getElementById("empty-box"),
    endpointsWrap: document.getElementById("endpoints-wrap"),
    endpointsRows: document.getElementById("endpoints-rows"),
    detailPanel: document.getElementById("detail-panel"),
    hostsRows: document.getElementById("hosts-rows"),
    tabEndpoints: document.getElementById("tab-endpoints"),
    tabHosts: document.getElementById("tab-hosts"),
  };

  function fmtMs(val) {
    if (typeof val !== "number" || !Number.isFinite(val)) return "-";
    if (val >= 1000) return (val / 1000).toFixed(2) + " s";
    return Math.round(val) + " ms";
  }

  function fmtTime(ts) {
    if (!ts) return "-";
    try {
      return new Date(ts).toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    } catch {
      return "-";
    }
  }

  function fmtDateTime(ts) {
    if (!ts) return "-";
    try {
      return new Date(ts).toLocaleString();
    } catch {
      return "-";
    }
  }

  function fmtAgo(ts) {
    if (!ts) return "从未";
    const diff = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (diff < 5) return "刚刚";
    if (diff < 60) return diff + " 秒前";
    if (diff < 3600) return Math.floor(diff / 60) + " 分钟前";
    if (diff < 86400) return Math.floor(diff / 3600) + " 小时前";
    return Math.floor(diff / 86400) + " 天前";
  }

  function pctTone(pct) {
    if (typeof pct !== "number") return "";
    if (pct <= 10) return "ac-err";
    if (pct <= 30) return "ac-warn";
    return "ac-ok";
  }

  function cssVar(name, fallback) {
    const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return val || fallback;
  }

  function svgEl(tag, attrs, ...children) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v !== null && v !== undefined) el.setAttribute(k, String(v));
    }
    for (const c of children) {
      if (c !== null && c !== undefined) el.append(c instanceof Node ? c : String(c));
    }
    return el;
  }

  function getActiveHost() {
    if (!state.msg || !Array.isArray(state.msg.hosts) || state.msg.hosts.length === 0) {
      return null;
    }
    const hosts = state.msg.hosts;
    const found = hosts.find((x) => x.agent_id === state.selectedHostId);
    if (found) return found;
    const withOk = hosts.find((x) => x.report && x.report.ok);
    return withOk || hosts[0];
  }

  function getEndpointHistory(agentId, epId) {
    const reports = state.historyByHost.get(agentId) || [];
    const points = [];
    // Reports from API are newest-first; reverse to chronological order.
    for (let i = reports.length - 1; i >= 0; i--) {
      const rep = reports[i];
      if (!rep || !rep.ok || !rep.data || !Array.isArray(rep.data.endpoints)) continue;
      const ep = rep.data.endpoints.find((item) => item && item.id === epId);
      if (!ep) continue;
      points.push({
        ts: ep.checked_at || rep.ts,
        status: ep.status || "down",
        http_status: ep.http_status || 0,
        latency_ms: typeof ep.latency_ms === "number" ? ep.latency_ms : null,
        ttft_ms: typeof ep.ttft_ms === "number" ? ep.ttft_ms : null,
        reason: ep.status_reason || (ep.error && ep.error.message) || "",
      });
    }
    return points;
  }

  function computeUptime(points) {
    if (!points.length) return null;
    const healthy = points.filter((p) => p.status === "up" || p.status === "degraded").length;
    return (healthy / points.length) * 100;
  }

  function renderBeats(points, size, wide) {
    const shown = points.slice(-size);
    const pad = Math.max(0, size - shown.length);
    const bars = [];
    for (let i = 0; i < pad; i++) {
      bars.push(h("span", { class: "om-beat" }));
    }
    for (const p of shown) {
      const meta = STATUS_META[p.status] || STATUS_META.down;
      const tip =
        fmtTime(p.ts) +
        " · " +
        meta.label +
        (p.http_status ? " (HTTP " + p.http_status + ")" : "") +
        (p.latency_ms !== null ? " · " + fmtMs(p.latency_ms) : "") +
        (p.reason && p.status !== "up" ? " · " + p.reason : "");
      bars.push(h("span", { class: "om-beat " + meta.beat, title: tip }));
    }
    return h("div", { class: "om-beats" + (wide ? " om-beats-wide" : "") }, ...bars);
  }

  function renderLatencyChart(points) {
    const valid = points.filter((p) => p.latency_ms !== null).slice(-60);
    if (valid.length < 2) {
      return h("div", { class: "ac-note" }, "历史样本不足（需至少 2 次上报后展示延迟趋势图）。");
    }

    const W = 560;
    const H = 150;
    const padL = 44;
    const padR = 12;
    const padT = 14;
    const padB = 22;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const maxLat = Math.max(
      ...valid.map((p) => p.latency_ms),
      ...valid.map((p) => p.ttft_ms || 0),
      100,
    );
    const yMax = Math.ceil((maxLat * 1.15) / 50) * 50;

    const xOf = (idx) => padL + (idx / (valid.length - 1)) * plotW;
    const yOf = (val) => padT + plotH - (Math.min(val, yMax) / yMax) * plotH;

    const accent = cssVar("--ac-accent", "#2563eb");
    const accentSoft = cssVar("--ac-accent-soft", "rgba(37,99,235,0.12)");
    const green = cssVar("--ac-green", "#1f9d63");
    const border = cssVar("--ac-border-strong", "#d6d8de");
    const muted = cssVar("--ac-muted", "#7d818a");

    const svg = svgEl("svg", {
      class: "om-chart-svg",
      viewBox: `0 0 ${W} ${H}`,
      preserveAspectRatio: "none",
      role: "img",
      "aria-label": "响应延迟与首字耗时趋势图",
    });

    // Horizontal grid lines (0%, 50%, 100%)
    for (const frac of [0, 0.5, 1]) {
      const y = padT + plotH * (1 - frac);
      const val = Math.round(yMax * frac);
      svg.append(
        svgEl("line", {
          x1: padL,
          y1: y,
          x2: W - padR,
          y2: y,
          stroke: border,
          "stroke-dasharray": frac === 0 ? "" : "2 3",
          "stroke-width": 1,
        }),
        svgEl(
          "text",
          {
            x: padL - 6,
            y: y + 4,
            fill: muted,
            "font-size": 10,
            "text-anchor": "end",
            "font-family": "var(--ac-mono)",
          },
          val >= 1000 ? (val / 1000).toFixed(1) + "s" : val + "ms",
        ),
      );
    }

    // Latency path & area
    const latPts = valid.map((p, i) => [xOf(i), yOf(p.latency_ms)]);
    const lineD = latPts.map((pt, i) => (i === 0 ? "M" : "L") + pt[0].toFixed(1) + " " + pt[1].toFixed(1)).join(" ");
    const areaD =
      lineD +
      ` L${latPts[latPts.length - 1][0].toFixed(1)} ${(padT + plotH).toFixed(1)}` +
      ` L${latPts[0][0].toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

    svg.append(
      svgEl("path", { d: areaD, fill: accentSoft }),
      svgEl("path", {
        d: lineD,
        fill: "none",
        stroke: accent,
        "stroke-width": 1.8,
        "stroke-linejoin": "round",
      }),
    );

    // Optional TTFT line
    const hasTtft = valid.some((p) => typeof p.ttft_ms === "number");
    if (hasTtft) {
      let d = "";
      valid.forEach((p, i) => {
        if (typeof p.ttft_ms === "number") {
          const cmd = d ? "L" : "M";
          d += `${cmd}${xOf(i).toFixed(1)} ${yOf(p.ttft_ms).toFixed(1)} `;
        }
      });
      if (d) {
        svg.append(
          svgEl("path", {
            d: d.trim(),
            fill: "none",
            stroke: green,
            "stroke-width": 1.6,
            "stroke-dasharray": "4 2",
          }),
        );
      }
    }

    // X-axis start/end labels
    svg.append(
      svgEl(
        "text",
        { x: padL, y: H - 4, fill: muted, "font-size": 10, "font-family": "var(--ac-mono)" },
        fmtTime(valid[0].ts),
      ),
      svgEl(
        "text",
        {
          x: W - padR,
          y: H - 4,
          fill: muted,
          "font-size": 10,
          "text-anchor": "end",
          "font-family": "var(--ac-mono)",
        },
        fmtTime(valid[valid.length - 1].ts),
      ),
    );

    const legend = h(
      "div",
      { class: "om-chart-legend" },
      h(
        "span",
        { class: "om-legend-item" },
        h("i", { class: "om-legend-swatch", style: { background: accent } }),
        "总延迟",
      ),
      hasTtft &&
        h(
          "span",
          { class: "om-legend-item" },
          h("i", { class: "om-legend-swatch", style: { background: green } }),
          "首字耗时 (TTFT)",
        ),
    );

    return h("div", { class: "om-chart-box" }, legend, svg);
  }

  function renderQuotaCell(rl) {
    if (!rl) return h("span", { class: "ac-muted" }, "-");
    const rows = [];
    if (typeof rl.rpm_remaining_pct === "number") {
      rows.push(
        h(
          "div",
          { class: "om-quota-row", title: `RPM: ${rl.remaining_requests} / ${rl.limit_requests}` },
          h("span", { class: "ac-muted ac-mono" }, "RPM"),
          h(
            "div",
            { class: "ac-bar " + pctTone(rl.rpm_remaining_pct) },
            h("i", { style: { width: rl.rpm_remaining_pct + "%" } }),
          ),
          h("span", { class: "ac-mono" }, Math.round(rl.rpm_remaining_pct) + "%"),
        ),
      );
    }
    if (typeof rl.tpm_remaining_pct === "number") {
      rows.push(
        h(
          "div",
          { class: "om-quota-row", title: `TPM: ${rl.remaining_tokens} / ${rl.limit_tokens}` },
          h("span", { class: "ac-muted ac-mono" }, "TPM"),
          h(
            "div",
            { class: "ac-bar " + pctTone(rl.tpm_remaining_pct) },
            h("i", { style: { width: rl.tpm_remaining_pct + "%" } }),
          ),
          h("span", { class: "ac-mono" }, Math.round(rl.tpm_remaining_pct) + "%"),
        ),
      );
    }
    return rows.length ? h("div", { class: "om-quota-cell" }, ...rows) : h("span", { class: "ac-muted" }, "-");
  }

  function renderGuideCard() {
    const sampleConfig = JSON.stringify(
      {
        endpoints: [
          {
            name: "OpenAI Official",
            base_url: "https://api.openai.com/v1",
            api_key_env: "OPENAI_API_KEY",
            probe_mode: "chat",
            model: "gpt-4o-mini",
            stream: true,
            max_tokens: 8,
            expected_models: ["gpt-4o-mini", "gpt-4o"],
            latency_warn_ms: 3000,
          },
          {
            name: "Local vLLM / Ollama",
            base_url: "http://127.0.0.1:11434/v1",
            auth_type: "none",
            probe_mode: "models",
            allow_insecure_http: true,
            allow_private_endpoints: true,
          },
        ],
      },
      null,
      2,
    );

    const systemdSnippet =
      "# sudo systemctl edit acagent\n[Service]\nEnvironmentFile=/etc/acagent/openai-monitor.env\n\n# /etc/acagent/openai-monitor.env (chmod 600)\nOPENAI_API_KEY=sk-...";

    function copyText(text, btn) {
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(text).then(() => {
        const old = btn.textContent;
        btn.textContent = "已复制";
        setTimeout(() => {
          btn.textContent = old;
        }, 1500);
      });
    }

    const btnCopyCfg = h("button", { type: "button", class: "ac-btn" }, "复制示例配置");
    btnCopyCfg.addEventListener("click", () => copyText(sampleConfig, btnCopyCfg));
    const btnCopySys = h("button", { type: "button", class: "ac-btn" }, "复制环境变量配置");
    btnCopySys.addEventListener("click", () => copyText(systemdSnippet, btnCopySys));

    return h(
      "div",
      { class: "ac-card ac-stack" },
      h(
        "div",
        { class: "om-code-head" },
        h("h2", { class: "ac-card-title", style: { margin: 0 } }, "配置与安全隔离说明"),
        h(
          "div",
          { class: "om-sec-badges" },
          h("span", { class: "ac-badge ac-ok" }, "禁止配置明文 Key"),
          h("span", { class: "ac-badge ac-ok" }, "DNS Pinning 防 SSRF"),
          h("span", { class: "ac-badge ac-ok" }, "禁止 3xx 重定向"),
          h("span", { class: "ac-badge ac-ok" }, "错误自动脱敏"),
        ),
      ),
      h(
        "div",
        { class: "ac-note" },
        "由于面板中的插件配置对有权限查看插件页面的用户可见，本插件拒绝在插件配置中填写明文 api_key。请通过主机环境变量（白名单前缀 OPENAI_ / ACAGENT_OPENAI_ / LLM_API_ / AI_API_）或 $ACAGENT_PLUGIN_DATA/secrets.json（chmod 600）提供密钥。",
      ),
      h(
        "div",
        { class: "ac-grid ac-grid-2" },
        h(
          "div",
          null,
          h("div", { class: "om-code-head" }, h("span", { class: "ac-stat-label" }, "面板「插件配置」JSON 示例"), btnCopyCfg),
          h("pre", { class: "om-code" }, sampleConfig),
        ),
        h(
          "div",
          null,
          h("div", { class: "om-code-head" }, h("span", { class: "ac-stat-label" }, "主机侧安全注入密钥（systemd）"), btnCopySys),
          h("pre", { class: "om-code" }, systemdSnippet),
        ),
      ),
    );
  }

  function renderDetailPanel(host, ep) {
    const history = getEndpointHistory(host.agent_id, ep.id);
    const meta = STATUS_META[ep.status] || STATUS_META.down;
    const sec = ep.security || {};
    const tls = ep.tls || null;
    const usage = ep.usage || null;

    const facts = [
      ["HTTP 状态", ep.http_status ? "HTTP " + ep.http_status : "无响应"],
      ["探测模式", ep.probe_mode || "models"],
      ["总延迟 / /models", fmtMs(ep.latency_ms) + (ep.models_latency_ms !== null ? " · /models " + fmtMs(ep.models_latency_ms) : "")],
      [
        "推理 TTFT / 速度",
        (ep.ttft_ms !== null ? fmtMs(ep.ttft_ms) : "-") +
          (typeof ep.tokens_per_sec === "number" ? " · " + ep.tokens_per_sec + " tok/s" : ""),
      ],
      [
        "测试模型 / 实际返回",
        (ep.model_tested || "-") +
          (ep.response_model && ep.response_model !== ep.model_tested ? " → " + ep.response_model : ""),
      ],
      [
        "Token 消耗",
        usage
          ? `${usage.prompt_tokens ?? "-"} in / ${usage.completion_tokens ?? "-"} out (${usage.total_tokens ?? "-"} total)`
          : "-",
      ],
      [
        "TLS 证书",
        tls
          ? (tls.version || "TLS") +
            (typeof tls.days_remaining === "number" ? ` · 剩余 ${tls.days_remaining} 天` : "") +
            (tls.issuer ? ` · ${tls.issuer}` : "")
          : sec.insecure_http
            ? "未启用 TLS（HTTP）"
            : "-",
      ],
      ["密钥来源", KEY_SOURCE_LABEL[sec.key_source] || sec.key_source || "-"],
      ["Request ID", ep.request_id || "-"],
      ["最近探测时间", fmtDateTime(ep.checked_at)],
    ];

    const secBadges = [
      h("span", { class: "ac-badge " + (sec.tls_verified ? "ac-ok" : "ac-warn") }, sec.tls_verified ? "TLS 已校验" : "TLS 未校验"),
      h("span", { class: "ac-badge " + (sec.private_endpoint ? "ac-info" : "ac-ok") }, sec.private_endpoint ? "允许内网端点" : "公网 SSRF 防护"),
      sec.insecure_http && h("span", { class: "ac-badge ac-warn" }, "明文 HTTP"),
    ];

    const missing = Array.isArray(ep.missing_models) ? ep.missing_models : [];
    const models = Array.isArray(ep.models_sample) ? ep.models_sample : [];
    const recentLogs = history.slice(-8).reverse();

    const closeBtn = h("button", { type: "button", class: "ac-btn" }, "关闭详情");
    closeBtn.addEventListener("click", () => {
      state.selectedEndpointId = "";
      render();
    });

    return h(
      "div",
      { class: "ac-card ac-stack" },
      h(
        "div",
        { class: "om-detail-head" },
        h(
          "div",
          null,
          h(
            "h2",
            { class: "om-detail-title" },
            h("span", { class: "ac-dot " + meta.cls }),
            ep.name,
            h("span", { class: "ac-badge " + meta.cls }, meta.label),
          ),
          h("div", { class: "ac-sub ac-mono" }, ep.base_url),
        ),
        h("div", { class: "ac-row" }, h("div", { class: "om-sec-badges" }, ...secBadges), closeBtn),
      ),

      ep.status_reason &&
        ep.status !== "up" &&
        h(
          "div",
          { class: "ac-note " + (ep.status === "degraded" ? "ac-warn" : "ac-err") },
          ep.status_reason,
        ),

      h(
        "div",
        null,
        h("div", { class: "ac-section-title" }, "近期探测心跳（最多 60 次）"),
        renderBeats(history, 60, true),
      ),

      h(
        "div",
        { class: "om-detail-grid" },
        h(
          "div",
          null,
          h("div", { class: "ac-section-title" }, "延迟趋势"),
          renderLatencyChart(history),
        ),
        h(
          "div",
          null,
          h("div", { class: "ac-section-title" }, "探测详情"),
          h(
            "dl",
            { class: "om-facts" },
            ...facts.map(([label, val]) =>
              h("div", { class: "om-fact" }, h("dt", null, label), h("dd", { class: "ac-mono" }, val)),
            ),
          ),
        ),
      ),

      (models.length > 0 || missing.length > 0) &&
        h(
          "div",
          null,
          h(
            "div",
            { class: "ac-section-title" },
            `模型目录${typeof ep.models_count === "number" ? `（共 ${ep.models_count} 个，展示代表样本）` : ""}`,
          ),
          h(
            "div",
            { class: "om-pills" },
            ...missing.map((m) => h("span", { class: "om-pill om-pill-err" }, "缺失: " + m)),
            ...models.map((m) => h("span", { class: "om-pill" }, m)),
          ),
        ),

      recentLogs.length > 0 &&
        h(
          "div",
          null,
          h("div", { class: "ac-section-title" }, "最近探测记录"),
          h(
            "div",
            { class: "ac-table-wrap" },
            h(
              "table",
              { class: "ac-table" },
              h(
                "thead",
                null,
                h(
                  "tr",
                  null,
                  h("th", null, "时间"),
                  h("th", null, "状态"),
                  h("th", { class: "ac-num" }, "HTTP"),
                  h("th", { class: "ac-num" }, "延迟"),
                  h("th", { class: "ac-num" }, "TTFT"),
                  h("th", null, "说明"),
                ),
              ),
              h(
                "tbody",
                null,
                ...recentLogs.map((item) => {
                  const im = STATUS_META[item.status] || STATUS_META.down;
                  return h(
                    "tr",
                    null,
                    h("td", { class: "ac-mono ac-muted" }, fmtTime(item.ts)),
                    h("td", null, h("span", { class: "ac-badge " + im.cls }, im.label)),
                    h("td", { class: "ac-num ac-mono" }, item.http_status || "-"),
                    h("td", { class: "ac-num ac-mono" }, fmtMs(item.latency_ms)),
                    h("td", { class: "ac-num ac-mono" }, fmtMs(item.ttft_ms)),
                    h("td", { class: "ac-muted" }, item.reason || "-"),
                  );
                }),
              ),
            ),
          ),
        ),
    );
  }

  function render() {
    if (!state.msg) return;
    const { plugin, hosts } = state.msg;

    els.title.textContent = plugin.title || "OpenAI 接口监控";
    els.version.textContent = "v" + (plugin.version || "1.0.0");

    // Host selector
    if (hosts.length > 1) {
      els.hostSelect.hidden = false;
      const active = getActiveHost();
      state.selectedHostId = active ? active.agent_id : "";
      els.hostSelect.replaceChildren(
        ...hosts.map((host) =>
          h(
            "option",
            { value: host.agent_id, selected: host.agent_id === state.selectedHostId },
            host.agent_name + (host.online ? "" : "（离线）"),
          ),
        ),
      );
    } else {
      els.hostSelect.hidden = true;
      state.selectedHostId = hosts[0] ? hosts[0].agent_id : "";
    }

    // Guide section
    if (state.showGuide) {
      els.guideSection.hidden = false;
      els.guideSection.replaceChildren(renderGuideCard());
    } else {
      els.guideSection.hidden = true;
      els.guideSection.replaceChildren();
    }

    // Tabs visibility
    els.tabEndpoints.hidden = state.activeTab !== "endpoints";
    els.tabHosts.hidden = state.activeTab !== "hosts";

    // Hosts table
    els.hostsRows.replaceChildren(
      ...(hosts.length
        ? hosts.map((host) => {
            const st = HOST_STATE_META[host.state] || { cls: "", label: host.state || "-" };
            const rep = host.report;
            const epCount =
              rep && rep.ok && rep.data && Array.isArray(rep.data.endpoints)
                ? rep.data.endpoints.length
                : "-";
            const note = rep && !rep.ok ? rep.error || "执行失败" : rep && rep.data && rep.data.config_error ? rep.data.config_error : "-";
            return h(
              "tr",
              { class: host.online ? "" : "ac-off" },
              h("td", null, host.agent_name),
              h("td", null, h("span", { class: "ac-badge " + (host.online ? "ac-ok" : "") }, host.online ? "在线" : "离线")),
              h("td", null, h("span", { class: "ac-badge " + st.cls }, st.label)),
              h("td", { class: "ac-num ac-mono" }, epCount),
              h("td", { class: "ac-muted" }, rep ? fmtAgo(rep.ts) + " · " + fmtTime(rep.ts) : "-"),
              h("td", { class: "ac-muted" }, note),
            );
          })
        : [
            h(
              "tr",
              null,
              h("td", { colspan: 6, class: "ac-muted", style: { textAlign: "center", padding: "24px" } }, "暂未下发到任何主机"),
            ),
          ]),
    );

    const activeHost = getActiveHost();
    const report = activeHost && activeHost.report ? activeHost.report : null;
    const data = report && report.ok && report.data && typeof report.data === "object" ? report.data : null;

    if (!activeHost) {
      els.sub.textContent = "尚未下发到任何主机，请在插件商店中配置下发范围与主机信任。";
    } else if (!report) {
      els.sub.textContent = `主机 ${activeHost.agent_name} 等待首次上报（当前状态：${(HOST_STATE_META[activeHost.state] || { label: activeHost.state }).label}）`;
    } else if (!report.ok) {
      els.sub.textContent = `主机 ${activeHost.agent_name} 最近一次运行失败 · ${fmtAgo(report.ts)}`;
    } else {
      const total = data && data.summary ? data.summary.total : 0;
      els.sub.textContent = `主机 ${activeHost.agent_name} · ${total} 个端点 · 更新于 ${fmtAgo(report.ts)} (${fmtTime(report.ts)})`;
    }

    // Security & runtime alerts
    const alertNodes = [];
    if (report && !report.ok) {
      alertNodes.push(h("div", { class: "ac-note ac-err" }, "插件执行失败：" + (report.error || "未知错误")));
    }
    if (data && data.config_error) {
      alertNodes.push(h("div", { class: "ac-note ac-err" }, "配置错误：" + data.config_error));
    }
    if (data && Array.isArray(data.security_warnings)) {
      for (const w of data.security_warnings) {
        alertNodes.push(h("div", { class: "ac-note ac-warn" }, "安全提示：" + w));
      }
    }
    els.alertsBox.hidden = alertNodes.length === 0;
    els.alertsBox.replaceChildren(...alertNodes);

    // KPI Cards
    const endpoints = data && Array.isArray(data.endpoints) ? data.endpoints : [];
    const summary = (data && data.summary) || {};

    if (!endpoints.length) {
      els.kpiAvail.textContent = "-";
      els.kpiAvailHint.textContent = data && data.configured === false ? "待配置监控端点" : "等待主机上报";
      els.kpiLatency.textContent = "-";
      els.kpiLatencyHint.textContent = "暂无延迟数据";
      els.kpiQuota.textContent = "-";
      els.kpiQuotaHint.textContent = "等待响应头";
      els.kpiTls.textContent = "-";
      els.kpiTlsHint.textContent = "默认启用 SSRF 与证书校验";
    } else {
      const healthyCount = (summary.up || 0) + (summary.degraded || 0);
      els.kpiAvail.textContent = healthyCount + " / " + summary.total;
      els.kpiAvail.className =
        "ac-stat-value " +
        (summary.down > 0 || summary.misconfigured > 0
          ? "ac-err-text"
          : summary.degraded > 0
            ? "ac-warn-text"
            : "ac-ok-text");
      els.kpiAvailHint.textContent = `正常 ${summary.up || 0} · 降级 ${summary.degraded || 0} · 异常 ${(summary.down || 0) + (summary.misconfigured || 0)}`;

      els.kpiLatency.textContent = fmtMs(summary.avg_latency_ms);
      els.kpiLatencyHint.textContent =
        typeof summary.avg_ttft_ms === "number" ? "平均首字耗时 TTFT " + fmtMs(summary.avg_ttft_ms) : "当前均为 /models 探测";

      let minQuota = null;
      let minQuotaLabel = "上游未返回 x-ratelimit-* 头";
      for (const ep of endpoints) {
        const rl = ep.rate_limits;
        if (!rl) continue;
        for (const [k, label] of [
          ["rpm_remaining_pct", "RPM"],
          ["tpm_remaining_pct", "TPM"],
        ]) {
          if (typeof rl[k] === "number" && (minQuota === null || rl[k] < minQuota)) {
            minQuota = rl[k];
            minQuotaLabel = `${ep.name} · ${label} 最低余量`;
          }
        }
      }
      els.kpiQuota.textContent = minQuota !== null ? Math.round(minQuota) + "%" : "-";
      els.kpiQuota.className =
        "ac-stat-value " + (minQuota !== null ? (minQuota <= 10 ? "ac-err-text" : minQuota <= 30 ? "ac-warn-text" : "ac-ok-text") : "");
      els.kpiQuotaHint.textContent = minQuotaLabel;

      const minCert = summary.min_cert_days;
      els.kpiTls.textContent = typeof minCert === "number" ? minCert + " 天" : "已保护";
      els.kpiTls.className =
        "ac-stat-value " +
        (typeof minCert === "number" ? (minCert <= 7 ? "ac-err-text" : minCert <= 14 ? "ac-warn-text" : "ac-ok-text") : "");
      els.kpiTlsHint.textContent =
        summary.security_warnings > 0
          ? `${summary.security_warnings} 项安全提醒`
          : "证书有效 · 密钥已隔离";
    }

    // Endpoints table or empty onboarding
    if (!endpoints.length) {
      els.endpointsWrap.hidden = true;
      els.detailPanel.hidden = true;
      els.emptyBox.hidden = false;
      els.emptyBox.replaceChildren(
        h(
          "div",
          { class: "ac-stack" },
          h(
            "div",
            { class: "ac-empty" },
            !activeHost
              ? "尚未下发到任何主机：请在「插件商店 → OpenAI 接口监控 → 设置」中选择主机并配置 endpoints。"
              : data && data.configured === false
                ? "当前主机尚未配置监控端点：请在插件设置中填写 endpoints 配置并保存。"
                : "等待主机完成首次探测上报…",
          ),
          !state.showGuide && renderGuideCard(),
        ),
      );
      return;
    }

    els.emptyBox.hidden = true;
    els.endpointsWrap.hidden = false;

    const filtered = endpoints.filter(
      (ep) => state.statusFilter === "all" || ep.status === state.statusFilter,
    );

    if (!filtered.length) {
      els.endpointsRows.replaceChildren(
        h(
          "tr",
          null,
          h("td", { colspan: 7, class: "ac-muted", style: { textAlign: "center", padding: "24px" } }, "当前筛选条件下没有端点"),
        ),
      );
      els.detailPanel.hidden = true;
      return;
    }

    // Keep detail selection valid or auto-select first endpoint when only 1
    if (state.selectedEndpointId && !filtered.some((ep) => ep.id === state.selectedEndpointId)) {
      state.selectedEndpointId = "";
    }

    els.endpointsRows.replaceChildren(
      ...filtered.map((ep) => {
        const meta = STATUS_META[ep.status] || STATUS_META.down;
        const history = getEndpointHistory(activeHost.agent_id, ep.id);
        const uptime = computeUptime(history);
        const tls = ep.tls || null;
        const selected = ep.id === state.selectedEndpointId;

        const row = h(
          "tr",
          { class: selected ? "om-selected" : "" },
          h(
            "td",
            null,
            h(
              "div",
              { class: "om-ep-cell" },
              h(
                "div",
                { class: "om-ep-name" },
                h("span", { class: "ac-dot " + meta.cls }),
                h("span", null, ep.name),
                h("span", { class: "om-mode-tag ac-mono" }, ep.probe_mode || "models"),
              ),
              h("span", { class: "om-ep-url ac-mono", title: ep.base_url }, ep.base_url),
            ),
          ),
          h(
            "td",
            null,
            h("span", { class: "ac-badge " + meta.cls }, meta.label),
            ep.http_status
              ? h("span", { class: "om-sub-val ac-mono" }, "HTTP " + ep.http_status)
              : ep.error && ep.error.code
                ? h("span", { class: "om-sub-val ac-mono" }, ep.error.code)
                : null,
          ),
          h("td", null, renderBeats(history, 24, false)),
          h(
            "td",
            { class: "ac-num ac-mono" },
            uptime !== null ? uptime.toFixed(1) + "%" : "-",
            h("span", { class: "om-sub-val" }, history.length ? `${history.length} 次` : "暂无历史"),
          ),
          h(
            "td",
            { class: "ac-num ac-mono" },
            fmtMs(ep.latency_ms),
            ep.ttft_ms !== null
              ? h("span", { class: "om-sub-val" }, "TTFT " + fmtMs(ep.ttft_ms))
              : null,
          ),
          h("td", null, renderQuotaCell(ep.rate_limits)),
          h(
            "td",
            { class: "ac-num ac-mono" },
            typeof ep.models_count === "number" ? ep.models_count + " 模型" : "-",
            tls && typeof tls.days_remaining === "number"
              ? h(
                  "span",
                  {
                    class:
                      "om-sub-val " +
                      (tls.days_remaining <= 7 ? "ac-err-text" : tls.days_remaining <= 14 ? "ac-warn-text" : ""),
                  },
                  "TLS " + tls.days_remaining + "d",
                )
              : ep.security && ep.security.insecure_http
                ? h("span", { class: "om-sub-val ac-warn-text" }, "HTTP")
                : null,
          ),
        );

        row.addEventListener("click", () => {
          state.selectedEndpointId = state.selectedEndpointId === ep.id ? "" : ep.id;
          render();
        });
        return row;
      }),
    );

    const detailEp = filtered.find((ep) => ep.id === state.selectedEndpointId);
    if (detailEp) {
      els.detailPanel.hidden = false;
      els.detailPanel.replaceChildren(renderDetailPanel(activeHost, detailEp));
    } else {
      els.detailPanel.hidden = true;
      els.detailPanel.replaceChildren();
    }
  }

  async function loadHistory(agentId) {
    if (!state.msg || !state.msg.plugin || !state.msg.plugin.id || !agentId) return;
    state.historyLoading = true;
    els.btnRefresh.disabled = true;
    try {
      const path =
        "/api/plugins/" +
        encodeURIComponent(state.msg.plugin.id) +
        "/reports?agent_id=" +
        encodeURIComponent(agentId) +
        "&limit=120";
      const reports = await acagent.get(path);
      if (Array.isArray(reports)) {
        state.historyByHost.set(agentId, reports);
      }
    } catch {
      // Non-fatal: table still renders latest report even if history fetch fails
    } finally {
      state.historyLoading = false;
      els.btnRefresh.disabled = false;
      render();
    }
  }

  // Event bindings
  els.hostSelect.addEventListener("change", () => {
    state.selectedHostId = els.hostSelect.value;
    state.selectedEndpointId = "";
    render();
    void loadHistory(state.selectedHostId);
  });

  els.statusFilter.addEventListener("change", () => {
    state.statusFilter = els.statusFilter.value;
    render();
  });

  els.btnRefresh.addEventListener("click", () => {
    const active = getActiveHost();
    if (active) void loadHistory(active.agent_id);
  });

  els.btnGuide.addEventListener("click", () => {
    state.showGuide = !state.showGuide;
    els.btnGuide.classList.toggle("ac-primary", state.showGuide);
    render();
  });

  document.querySelectorAll(".ac-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      state.activeTab = tab.dataset.tab || "endpoints";
      document.querySelectorAll(".ac-tab").forEach((b) => {
        b.classList.toggle("ac-active", b === tab);
      });
      render();
    });
  });

  acagent.onTheme(() => {
    // Redraw SVG chart with updated CSS variables when console theme flips
    render();
  });

  acagent.onData((msg) => {
    state.msg = msg;
    const active = getActiveHost();
    render();
    if (active) {
      void loadHistory(active.agent_id);
    }
  });
})();
