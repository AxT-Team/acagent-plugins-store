// ACAgent official Docker container monitoring UI.
// Built strictly with acagent.h() / DOM APIs (zero innerHTML) and
// /api/public/plugin-ui.css theme variables.
(() => {
  const h = acagent.h;
  const SVG_NS = "http://www.w3.org/2000/svg";

  const HOST_STATE_META = {
    running: { cls: "ac-ok", label: "运行中" },
    untrusted: { cls: "ac-warn", label: "待信任" },
    downloading: { cls: "ac-info", label: "下载中" },
    pending: { cls: "", label: "等待响应" },
    disabled: { cls: "", label: "未开启插件" },
    rejected: { cls: "ac-err", label: "主机拒绝" },
    error: { cls: "ac-err", label: "出错" },
  };

  const CONTAINER_STATE_META = {
    running: { cls: "ac-ok", dot: "ac-ok", label: "运行中" },
    paused: { cls: "ac-warn", dot: "ac-warn", label: "已暂停" },
    restarting: { cls: "ac-err", dot: "ac-err", label: "重启中" },
    exited: { cls: "", dot: "", label: "已停止" },
    dead: { cls: "ac-err", dot: "ac-err", label: "异常终止" },
    created: { cls: "ac-info", dot: "", label: "已创建" },
  };

  const HEALTH_META = {
    healthy: { cls: "ac-ok", label: "健康" },
    unhealthy: { cls: "ac-err", label: "不健康" },
    starting: { cls: "ac-warn", label: "启动检查中" },
  };

  const CONFIG_DOCS = [
    { key: "include_stopped", def: true, range: "boolean", desc: "是否采集已停止/退出的容器" },
    { key: "collect_stats", def: true, range: "boolean", desc: "是否采集运行中容器的 CPU / 内存 / 网络 / 磁盘 I/O" },
    { key: "max_containers", def: 100, range: "1 - 200", desc: "单台主机最多上报的容器数量（优先保留异常和运行中容器）" },
    { key: "stats_concurrency", def: 6, range: "1 - 16", desc: "并发采集容器统计信息的线程数" },
    { key: "request_timeout_s", def: 5, range: "1 - 15", desc: "单次 Docker Socket API 请求超时（秒）" },
    { key: "cpu_warn_pct", def: 80, range: "1 - 1000", desc: "容器 CPU 使用率警告阈值（%）" },
    { key: "cpu_crit_pct", def: 95, range: "cpu_warn_pct - 1000", desc: "容器 CPU 使用率严重告警阈值（%）" },
    { key: "mem_warn_pct", def: 80, range: "1 - 100", desc: "容器内存使用率警告阈值（%）" },
    { key: "mem_crit_pct", def: 95, range: "mem_warn_pct - 100", desc: "容器内存使用率严重告警阈值（%）" },
    { key: "restart_warn_count", def: 3, range: "1 - 1000", desc: "容器累计重启次数警告阈值" },
    { key: "expose_ports", def: true, range: "boolean", desc: "是否上报容器端口映射信息" },
    { key: "include_names", def: [], range: "string[] (≤50)", desc: "仅采集名称包含这些子串的容器（大小写不敏感）" },
    { key: "exclude_names", def: [], range: "string[] (≤50)", desc: "忽略名称包含这些子串的容器（大小写不敏感）" },
  ];

  const SYSTEMD_SNIPPET = `# 方式一（推荐）：在面板「添加主机」勾选 Docker（--docker）并执行安装命令

# 方式二：手动配置 systemd drop-in
sudo systemctl edit acagent

# 填入以下内容并保存：
[Service]
SupplementaryGroups=docker

# 重载并重启 Agent：
sudo systemctl daemon-reload
sudo systemctl restart acagent`;

  const state = {
    msg: null,
    tab: "containers",
    hostFilter: "",
    statusFilter: "all",
    projectFilter: "",
    search: "",
    sortBy: "priority",
    selectedKey: null, // `${agent_id}:${full_id}`
    historyCache: new Map(), // agent_id -> { ts, loading, error, reports }
  };

  // --- Formatting helpers (matching ACAgent web/src/lib/format.ts) ---
  const UNITS = ["B", "KB", "MB", "GB", "TB", "PB"];

  function fmtBytes(n, digits = 1) {
    if (n === null || n === undefined || !Number.isFinite(n) || n < 0) return "-";
    if (n === 0) return "0 B";
    let i = 0;
    let v = n;
    while (v >= 1024 && i < UNITS.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v.toFixed(i === 0 ? 0 : digits)} ${UNITS[i]}`;
  }

  function fmtRate(n) {
    if (n === null || n === undefined || !Number.isFinite(n) || n < 0) return "-";
    return `${fmtBytes(n)}/s`;
  }

  function fmtPct(v) {
    if (v === null || v === undefined || !Number.isFinite(v)) return "-";
    return `${v.toFixed(1)}%`;
  }

  function fmtAgo(ms) {
    if (!ms) return "从未";
    const s = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (s < 60) return `${s} 秒前`;
    if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
    if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
    return `${Math.floor(s / 86400)} 天前`;
  }

  function fmtUptime(startedMs) {
    if (!startedMs) return "-";
    const sec = Math.max(0, Math.floor((Date.now() - startedMs) / 1000));
    const d = Math.floor(sec / 86400);
    const hr = Math.floor((sec % 86400) / 3600);
    const mn = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d} 天 ${hr} 小时`;
    if (hr > 0) return `${hr} 小时 ${mn} 分`;
    if (mn > 0) return `${mn} 分钟`;
    return `${sec} 秒`;
  }

  function fmtDateTime(ms) {
    if (!ms) return "-";
    return new Date(ms).toLocaleString("zh-CN", { hour12: false });
  }

  function fmtClock(ms) {
    if (!ms) return "-";
    return new Date(ms).toLocaleTimeString("zh-CN", { hour12: false, hour: "2-digit", minute: "2-digit" });
  }

  function levelCls(v, warn = 80, crit = 95) {
    if (v === null || v === undefined || !Number.isFinite(v)) return "";
    if (v >= crit) return "ac-err";
    if (v >= warn) return "ac-warn";
    return "ac-ok";
  }

  function getThresholds() {
    const cfg = (state.msg && state.msg.plugin && state.msg.plugin.config) || {};
    return {
      cpuWarn: typeof cfg.cpu_warn_pct === "number" ? cfg.cpu_warn_pct : 80,
      cpuCrit: typeof cfg.cpu_crit_pct === "number" ? cfg.cpu_crit_pct : 95,
      memWarn: typeof cfg.mem_warn_pct === "number" ? cfg.mem_warn_pct : 80,
      memCrit: typeof cfg.mem_crit_pct === "number" ? cfg.mem_crit_pct : 95,
    };
  }

  // --- Data aggregation ---
  function computeFleet() {
    const hosts = (state.msg && Array.isArray(state.msg.hosts)) ? state.msg.hosts : [];
    const containers = [];
    const alerts = [];
    const hostInfos = [];
    const projects = new Set();

    let readyHosts = 0;
    let totalRunning = 0;
    let totalPaused = 0;
    let totalRestarting = 0;
    let totalStopped = 0;
    let totalUnhealthy = 0;
    let totalOom = 0;
    let totalCpu = 0;
    let totalMem = 0;
    let totalNetRx = 0;
    let totalNetTx = 0;
    let hasNetRate = false;
    let alertContainers = 0;

    for (const host of hosts) {
      const report = host.report && host.report.ok && host.report.data && typeof host.report.data === "object"
        ? host.report.data
        : null;
      const available = Boolean(report && report.available === true);
      if (available) readyHosts++;

      const summary = (available && report.summary) || null;
      const engine = (available && report.engine) || null;
      const list = (available && Array.isArray(report.containers)) ? report.containers : [];

      if (summary) {
        totalRunning += Number(summary.running || 0);
        totalPaused += Number(summary.paused || 0);
        totalRestarting += Number(summary.restarting || 0);
        totalStopped += Number(summary.stopped || 0);
        totalUnhealthy += Number(summary.unhealthy || 0);
        totalOom += Number(summary.oom_killed || 0);
        totalCpu += Number(summary.cpu_pct_total || 0);
        totalMem += Number(summary.mem_used_total || 0);
        if (typeof summary.net_rx_rate_total === "number" && summary.net_rx_rate_total > 0) hasNetRate = true;
        if (typeof summary.net_tx_rate_total === "number" && summary.net_tx_rate_total > 0) hasNetRate = true;
        totalNetRx += Number(summary.net_rx_rate_total || 0);
        totalNetTx += Number(summary.net_tx_rate_total || 0);
      }

      for (const c of list) {
        const key = `${host.agent_id}:${c.full_id || c.id}`;
        const cAlerts = Array.isArray(c.alerts) ? c.alerts : [];
        if (cAlerts.length > 0) alertContainers++;
        if (c.compose_project) projects.add(c.compose_project);

        const row = {
          ...c,
          _key: key,
          _agent_id: host.agent_id,
          _agent_name: host.agent_name || host.agent_id,
          _host_online: Boolean(host.online),
          _report_ts: host.report ? host.report.ts : null,
          _alerts: cAlerts,
        };
        containers.push(row);

        for (const a of cAlerts) {
          alerts.push({
            level: a.level === "err" ? "err" : "warn",
            code: a.code || "alert",
            message: a.message || "",
            container: row,
          });
        }
      }

      hostInfos.push({
        host,
        report,
        available,
        engine,
        summary,
        containerCount: list.length,
        errorCode: report ? (report.error_code || "") : "",
        errorMsg: report ? (report.error || "") : (host.report && !host.report.ok ? host.report.error : ""),
        hint: report ? (report.hint || "") : "",
      });
    }

    alerts.sort((a, b) => {
      if (a.level !== b.level) return a.level === "err" ? -1 : 1;
      return (a.container.name || "").localeCompare(b.container.name || "");
    });

    return {
      hosts: hostInfos,
      containers,
      alerts,
      projects: Array.from(projects).sort(),
      stats: {
        totalHosts: hosts.length,
        readyHosts,
        totalContainers: containers.length,
        running: totalRunning,
        paused: totalPaused,
        restarting: totalRestarting,
        stopped: totalStopped,
        unhealthy: totalUnhealthy,
        oom: totalOom,
        alertContainers,
        alertTotal: alerts.length,
        cpuTotal: totalCpu,
        memTotal: totalMem,
        netRx: totalNetRx,
        netTx: totalNetTx,
        hasNetRate,
      },
    };
  }

  // --- History fetching via acagent.get() ---
  async function loadHostHistory(agentId, force = false) {
    if (!state.msg || !state.msg.plugin || !state.msg.plugin.id || !agentId) return;
    const cached = state.historyCache.get(agentId);
    if (!force && cached && (cached.loading || Date.now() - cached.ts < 15000)) {
      return;
    }
    state.historyCache.set(agentId, {
      ts: cached ? cached.ts : 0,
      loading: true,
      error: null,
      reports: cached ? cached.reports : [],
    });
    renderDetailDrawer();

    try {
      const path = `/api/plugins/${encodeURIComponent(state.msg.plugin.id)}/reports?agent_id=${encodeURIComponent(agentId)}&limit=60`;
      const list = await acagent.get(path);
      const valid = Array.isArray(list) ? list.filter((r) => r && r.ok && r.data && r.data.available) : [];
      // Reverse to oldest -> newest for charting.
      valid.reverse();
      state.historyCache.set(agentId, {
        ts: Date.now(),
        loading: false,
        error: null,
        reports: valid,
      });
    } catch (err) {
      state.historyCache.set(agentId, {
        ts: Date.now(),
        loading: false,
        error: err && err.message ? err.message : "历史数据加载失败",
        reports: cached ? cached.reports : [],
      });
    }
    renderDetailDrawer();
  }

  // --- SVG sparkline chart builder (theme-aware via CSS variables) ---
  function buildTrendChart(title, points, formatValue, strokeVar, fillVar) {
    const valid = points.filter((p) => typeof p.v === "number" && Number.isFinite(p.v));
    const latest = valid.length ? valid[valid.length - 1].v : null;
    const maxVal = valid.length ? Math.max(...valid.map((p) => p.v)) : 0;
    const avgVal = valid.length ? valid.reduce((s, p) => s + p.v, 0) / valid.length : null;

    const card = h("div", { class: "dm-chart-card" },
      h("div", { class: "dm-chart-head" },
        h("span", { class: "dm-chart-title" }, title),
        h("span", { class: "dm-chart-val" }, latest !== null ? formatValue(latest) : "-"),
      ),
    );

    if (valid.length < 2) {
      card.append(h("div", { class: "ac-muted", style: { fontSize: "12px", padding: "24px 0", textAlign: "center" } }, "样本不足，等待更多周期上报"));
      return card;
    }

    const W = 260;
    const H = 76;
    const padX = 2;
    const padY = 6;
    const ceilVal = maxVal > 0 ? maxVal * 1.15 : 1;

    const coords = valid.map((p, idx) => {
      const x = padX + (idx / (valid.length - 1)) * (W - padX * 2);
      const y = H - padY - (p.v / ceilVal) * (H - padY * 2);
      return [x, y];
    });

    const lineD = coords.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
    const areaD = `${lineD} L${coords[coords.length - 1][0].toFixed(1)},${(H - padY).toFixed(1)} L${coords[0][0].toFixed(1)},${(H - padY).toFixed(1)} Z`;

    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("class", "dm-chart-svg");
    svg.setAttribute("preserveAspectRatio", "none");

    // Subtle baseline grid
    for (const ratio of [0.25, 0.5, 0.75]) {
      const gl = document.createElementNS(SVG_NS, "line");
      const gy = (padY + ratio * (H - padY * 2)).toFixed(1);
      gl.setAttribute("x1", "0");
      gl.setAttribute("x2", String(W));
      gl.setAttribute("y1", gy);
      gl.setAttribute("y2", gy);
      gl.setAttribute("stroke", "var(--ac-border)");
      gl.setAttribute("stroke-width", "1");
      svg.appendChild(gl);
    }

    const area = document.createElementNS(SVG_NS, "path");
    area.setAttribute("d", areaD);
    area.setAttribute("fill", `var(${fillVar})`);
    svg.appendChild(area);

    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", lineD);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", `var(${strokeVar})`);
    path.setAttribute("stroke-width", "1.75");
    path.setAttribute("stroke-linejoin", "round");
    svg.appendChild(path);

    const lastPt = coords[coords.length - 1];
    const dot = document.createElementNS(SVG_NS, "circle");
    dot.setAttribute("cx", lastPt[0].toFixed(1));
    dot.setAttribute("cy", lastPt[1].toFixed(1));
    dot.setAttribute("r", "2.8");
    dot.setAttribute("fill", `var(${strokeVar})`);
    svg.appendChild(dot);

    card.append(
      svg,
      h("div", { class: "dm-chart-foot" },
        h("span", null, `${fmtClock(valid[0].ts)} - ${fmtClock(valid[valid.length - 1].ts)}`),
        h("span", null, `均值 ${formatValue(avgVal)} · 峰值 ${formatValue(maxVal)}`),
      ),
    );
    return card;
  }

  // --- Render sections ---
  function renderHeaderAndKpis(fleet) {
    const { stats } = fleet;
    const sub = document.getElementById("subtitle");
    if (stats.totalHosts === 0) {
      sub.textContent = "暂未下发到任何主机，请在插件商店中配置下发范围。";
    } else {
      const parts = [
        `${stats.readyHosts} / ${stats.totalHosts} 台主机已接入`,
        `${stats.running} 运行中 / ${stats.totalContainers} 容器`,
      ];
      if (stats.alertContainers > 0) parts.push(`${stats.alertContainers} 个异常容器`);
      sub.textContent = parts.join(" · ");
    }

    const alertColor = stats.alertContainers > 0
      ? (fleet.alerts.some((a) => a.level === "err") ? "ac-err-text" : "ac-warn-text")
      : (stats.readyHosts > 0 ? "ac-ok-text" : "");

    const kpiGrid = document.getElementById("kpi-grid");
    kpiGrid.replaceChildren(
      h("div", { class: "ac-card" },
        h("div", { class: "ac-stat-label" }, "接入主机"),
        h("div", { class: "ac-stat-value" },
          String(stats.readyHosts),
          h("small", null, `/ ${stats.totalHosts}`),
        ),
        h("div", { class: "ac-stat-hint" },
          stats.totalHosts === 0
            ? "尚未选择下发主机"
            : stats.readyHosts === stats.totalHosts
              ? "全部主机 Docker 采集正常"
              : `${stats.totalHosts - stats.readyHosts} 台待配置或未就绪`,
        ),
      ),
      h("div", { class: "ac-card" },
        h("div", { class: "ac-stat-label" }, "运行中容器"),
        h("div", { class: "ac-stat-value" },
          String(stats.running),
          h("small", null, `/ ${stats.totalContainers}`),
        ),
        h("div", { class: "ac-stat-hint" },
          `已停止 ${stats.stopped}` +
          (stats.paused ? ` · 暂停 ${stats.paused}` : "") +
          (stats.restarting ? ` · 重启中 ${stats.restarting}` : ""),
        ),
      ),
      h("div", { class: "ac-card" },
        h("div", { class: "ac-stat-label" }, "异常容器"),
        h("div", { class: `ac-stat-value ${alertColor}` }, String(stats.alertContainers)),
        h("div", { class: "ac-stat-hint" },
          stats.alertTotal === 0
            ? "当前无异常告警"
            : `共 ${stats.alertTotal} 条告警` +
              (stats.unhealthy ? ` · 不健康 ${stats.unhealthy}` : "") +
              (stats.oom ? ` · OOM ${stats.oom}` : ""),
        ),
      ),
      h("div", { class: "ac-card" },
        h("div", { class: "ac-stat-label" }, "容器资源合计"),
        h("div", { class: "ac-stat-value" },
          fmtBytes(stats.memTotal),
          h("small", null, `CPU ${stats.cpuTotal.toFixed(1)}%`),
        ),
        h("div", { class: "ac-stat-hint" },
          stats.hasNetRate
            ? `网络 ↓ ${fmtRate(stats.netRx)}  ↑ ${fmtRate(stats.netTx)}`
            : "网络速率将在下个周期显示",
        ),
      ),
    );

    // Update tab badges
    const cCount = document.getElementById("tab-count-containers");
    const hCount = document.getElementById("tab-count-hosts");
    const aCount = document.getElementById("tab-count-alerts");
    cCount.textContent = String(stats.totalContainers);
    hCount.textContent = String(stats.totalHosts);
    aCount.textContent = String(stats.alertTotal);
    aCount.className = "dm-tab-count" + (
      fleet.alerts.some((a) => a.level === "err")
        ? " dm-count-err"
        : stats.alertTotal > 0 ? " dm-count-warn" : ""
    );
  }

  function renderNotices(fleet) {
    const area = document.getElementById("notice-area");
    const issues = [];
    let needsDockerGroup = false;

    for (const hi of fleet.hosts) {
      if (hi.available) continue;
      const name = hi.host.agent_name || hi.host.agent_id;
      if (hi.errorCode === "permission_denied") {
        needsDockerGroup = true;
        issues.push(`${name}：无权访问 Docker Socket（需加入 docker 组）`);
      } else if (hi.errorCode === "socket_not_found") {
        issues.push(`${name}：未检测到 Docker Socket`);
      } else if (hi.host.state === "untrusted") {
        issues.push(`${name}：插件待信任（请在主机执行 acagent plugin trust）`);
      } else if (hi.host.state === "disabled") {
        issues.push(`${name}：Agent 未开启 plugins.enabled`);
      } else if (hi.errorMsg) {
        issues.push(`${name}：${hi.errorMsg}`);
      }
    }

    if (issues.length === 0) {
      area.hidden = true;
      area.replaceChildren();
      return;
    }

    area.hidden = false;
    area.replaceChildren(
      h("div", { class: "dm-notice" },
        h("div", null,
          h("div", { class: "dm-notice-title" }, `${issues.length} 台主机尚未完成 Docker 监控接入`),
          h("div", { class: "dm-notice-body" },
            needsDockerGroup
              ? "默认 acagent.service 以非特权动态用户运行，访问 /var/run/docker.sock 需要通过 systemd drop-in 添加 SupplementaryGroups=docker。"
              : "请检查对应主机的插件信任状态或 Docker 服务运行情况。",
          ),
          h("ul", { class: "dm-notice-list" }, ...issues.slice(0, 5).map((txt) => h("li", null, txt))),
        ),
        h("button", {
          type: "button",
          class: "ac-btn",
          onclick: () => switchTab("config"),
        }, "查看配置步骤"),
      ),
    );
  }

  let containersToolbarReady = false;
  let containersControls = null;

  function ensureContainersView() {
    const view = document.getElementById("view-containers");
    if (containersToolbarReady && containersControls) return containersControls;

    const hostSelect = h("select", {
      class: "ac-select",
      "aria-label": "按主机筛选",
      onchange: (e) => { state.hostFilter = e.target.value; renderContainersList(); },
    });
    const statusSelect = h("select", {
      class: "ac-select",
      "aria-label": "按状态筛选",
      onchange: (e) => { state.statusFilter = e.target.value; renderContainersList(); },
    },
      h("option", { value: "all" }, "全部状态"),
      h("option", { value: "running" }, "运行中"),
      h("option", { value: "alerts" }, "仅异常告警"),
      h("option", { value: "stopped" }, "已停止 / 退出"),
      h("option", { value: "restarting" }, "重启中"),
      h("option", { value: "paused" }, "已暂停"),
    );
    const projectSelect = h("select", {
      class: "ac-select",
      "aria-label": "按 Compose 项目筛选",
      hidden: true,
      onchange: (e) => { state.projectFilter = e.target.value; renderContainersList(); },
    });
    const searchInput = h("input", {
      type: "search",
      class: "ac-input dm-search",
      placeholder: "搜索容器名、ID、镜像、主机或端口…",
      oninput: (e) => { state.search = e.target.value; renderContainersList(); },
    });
    const sortSelect = h("select", {
      class: "ac-select",
      "aria-label": "排序方式",
      onchange: (e) => { state.sortBy = e.target.value; renderContainersList(); },
    },
      h("option", { value: "priority" }, "按异常与状态排序"),
      h("option", { value: "cpu" }, "按 CPU 降序"),
      h("option", { value: "mem" }, "按内存降序"),
      h("option", { value: "restarts" }, "按重启次数降序"),
      h("option", { value: "name" }, "按名称 A-Z"),
    );
    const metaSpan = h("span", { class: "dm-toolbar-meta" });
    const toolbar = h("div", { class: "dm-toolbar" },
      hostSelect,
      statusSelect,
      projectSelect,
      searchInput,
      sortSelect,
      metaSpan,
    );
    const listWrap = h("div");
    const emptyWrap = h("div", { class: "ac-empty", hidden: true },
      "插件尚未下发到任何主机。请前往「插件商店 → Docker 容器监控 → 设置」选择要监控的主机。",
    );

    view.replaceChildren(emptyWrap, toolbar, listWrap);
    containersToolbarReady = true;
    containersControls = { hostSelect, statusSelect, projectSelect, searchInput, sortSelect, metaSpan, toolbar, listWrap, emptyWrap };
    return containersControls;
  }

  function renderContainersList() {
    if (!state.msg) return;
    renderContainersTab(computeFleet());
  }

  function renderContainersTab(fleet) {
    const ctrl = ensureContainersView();
    const th = getThresholds();

    if (fleet.hosts.length === 0) {
      ctrl.emptyWrap.hidden = false;
      ctrl.toolbar.hidden = true;
      ctrl.listWrap.hidden = true;
      return;
    }
    ctrl.emptyWrap.hidden = true;
    ctrl.toolbar.hidden = false;
    ctrl.listWrap.hidden = false;

    // Sync select options without replacing focused searchInput
    ctrl.hostSelect.replaceChildren(
      h("option", { value: "" }, `全部主机 (${fleet.hosts.length})`),
      ...fleet.hosts.map((hi) =>
        h("option", { value: hi.host.agent_id }, `${hi.host.agent_name || hi.host.agent_id} (${hi.containerCount})`),
      ),
    );
    ctrl.hostSelect.value = state.hostFilter;
    ctrl.statusSelect.value = state.statusFilter;
    ctrl.sortSelect.value = state.sortBy;

    if (fleet.projects.length > 0) {
      ctrl.projectSelect.hidden = false;
      ctrl.projectSelect.replaceChildren(
        h("option", { value: "" }, "全部 Compose 项目"),
        ...fleet.projects.map((p) => h("option", { value: p }, p)),
      );
      ctrl.projectSelect.value = state.projectFilter;
    } else {
      ctrl.projectSelect.hidden = true;
      state.projectFilter = "";
    }

    // Filter rows
    const needle = state.search.trim().toLowerCase();
    let list = fleet.containers.filter((c) => {
      if (state.hostFilter && c._agent_id !== state.hostFilter) return false;
      if (state.projectFilter && c.compose_project !== state.projectFilter) return false;
      if (state.statusFilter === "running" && c.state !== "running") return false;
      if (state.statusFilter === "alerts" && c._alerts.length === 0) return false;
      if (state.statusFilter === "stopped" && (c.state === "running" || c.state === "paused" || c.state === "restarting")) return false;
      if (state.statusFilter === "restarting" && c.state !== "restarting") return false;
      if (state.statusFilter === "paused" && c.state !== "paused") return false;
      if (needle) {
        const portsStr = (c.ports || []).map((p) => `${p.public || ""}:${p.private}`).join(" ");
        const hay = `${c.name} ${c.id} ${c.image} ${c._agent_name} ${c.compose_project} ${portsStr}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });

    // Sort rows
    list = list.slice();
    if (state.sortBy === "cpu") {
      list.sort((a, b) => (b.cpu_pct ?? -1) - (a.cpu_pct ?? -1));
    } else if (state.sortBy === "mem") {
      list.sort((a, b) => (b.mem_used ?? -1) - (a.mem_used ?? -1));
    } else if (state.sortBy === "restarts") {
      list.sort((a, b) => (b.restart_count ?? 0) - (a.restart_count ?? 0));
    } else if (state.sortBy === "name") {
      list.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    }

    ctrl.metaSpan.textContent = `显示 ${list.length} / ${fleet.containers.length}`;

    if (list.length === 0) {
      ctrl.listWrap.replaceChildren(
        h("div", { class: "ac-empty" },
          fleet.containers.length === 0
            ? "当前接入的主机上没有发现容器。"
            : "没有符合筛选条件的容器。",
        ),
      );
      return;
    }

    const rows = list.map((c) => {
      const stMeta = CONTAINER_STATE_META[c.state] || { cls: "", dot: "", label: c.state || "未知" };
      const hMeta = c.health ? HEALTH_META[c.health] : null;
      const isRunning = c.state === "running";
      const isSelected = state.selectedKey === c._key;

      const badges = [h("span", { class: `ac-badge ${stMeta.cls}` }, stMeta.label)];
      if (hMeta) {
        badges.push(h("span", { class: `ac-badge ${hMeta.cls}` }, hMeta.label));
      }
      if (c.oom_killed) {
        badges.push(h("span", { class: "ac-badge ac-err" }, "OOM"));
      }
      if (c._alerts.length > 0 && !c.oom_killed && c.health !== "unhealthy" && c.state !== "restarting") {
        const hasErr = c._alerts.some((a) => a.level === "err");
        badges.push(h("span", { class: `ac-badge ${hasErr ? "ac-err" : "ac-warn"}` }, `${c._alerts.length} 告警`));
      }

      const cpuBarWidth = Math.min(100, Math.max(0, c.cpu_pct || 0));
      const memBarWidth = Math.min(100, Math.max(0, c.mem_pct || 0));

      const ioNode = isRunning && c.net_rx !== null
        ? h("div", { class: "dm-io-cell" },
            c.net_rx_rate !== null
              ? h("div", null, `↓ ${fmtRate(c.net_rx_rate)}`)
              : h("div", { class: "ac-muted" }, `↓ ${fmtBytes(c.net_rx)}`),
            c.net_tx_rate !== null
              ? h("div", { class: "ac-muted" }, `↑ ${fmtRate(c.net_tx_rate)}`)
              : h("div", { class: "ac-muted" }, `↑ ${fmtBytes(c.net_tx)}`),
          )
        : h("span", { class: "ac-muted" }, "-");

      const restartNode = h("div", null,
        h("div", { class: c.restart_count > 0 ? "ac-warn-text" : "" }, `${c.restart_count || 0} 次`),
        h("span", { class: "dm-metric-sub" }, isRunning ? fmtUptime(c.started_at) : (c.status || "-")),
      );

      return h("tr", {
        class: `dm-row-clickable ${isRunning ? "" : "ac-off"} ${isSelected ? "dm-row-selected" : ""}`,
        onclick: () => openContainerDetail(c),
      },
        h("td", null,
          h("div", { class: "dm-name-cell" },
            h("span", { class: `ac-dot ${stMeta.dot}` }),
            h("div", { class: "dm-name-main" },
              h("div", { class: "dm-name-line" }, c.name),
              h("div", { class: "dm-sub-line" },
                h("span", { class: "ac-mono" }, c.id),
                c.compose_project ? h("span", { class: "dm-tag" }, c.compose_project) : null,
              ),
            ),
          ),
        ),
        h("td", null, c._agent_name),
        h("td", null, h("span", { class: "ac-mono dm-image", title: c.image }, c.image || "-")),
        h("td", null, h("div", { class: "dm-badges" }, ...badges)),
        h("td", null,
          isRunning && c.cpu_pct !== null
            ? h("div", { class: "dm-metric-cell" },
                h("div", { class: `ac-bar ${levelCls(c.cpu_pct, th.cpuWarn, th.cpuCrit)}` },
                  h("i", { style: { width: `${cpuBarWidth}%` } }),
                ),
                h("span", { class: "dm-metric-val" }, fmtPct(c.cpu_pct)),
              )
            : h("span", { class: "ac-muted" }, "-"),
        ),
        h("td", null,
          isRunning && c.mem_used !== null
            ? h("div", { class: "dm-metric-cell" },
                h("div", { class: `ac-bar ${levelCls(c.mem_pct, th.memWarn, th.memCrit)}` },
                  h("i", { style: { width: `${memBarWidth}%` } }),
                ),
                h("div", null,
                  h("span", { class: "dm-metric-val" }, fmtBytes(c.mem_used)),
                  h("span", { class: "dm-metric-sub" }, fmtPct(c.mem_pct)),
                ),
              )
            : h("span", { class: "ac-muted" }, "-"),
        ),
        h("td", null, ioNode),
        h("td", null, restartNode),
      );
    });

    const tableWrap = h("div", { class: "ac-table-wrap" },
      h("table", { class: "ac-table" },
        h("thead", null,
          h("tr", null,
            h("th", null, "容器"),
            h("th", null, "主机"),
            h("th", null, "镜像"),
            h("th", null, "状态 / 健康"),
            h("th", null, "CPU"),
            h("th", null, "内存"),
            h("th", null, "网络 I/O"),
            h("th", null, "重启 / 运行时长"),
          ),
        ),
        h("tbody", null, ...rows),
      ),
    );

    ctrl.listWrap.replaceChildren(tableWrap);
  }

  function renderHostsTab(fleet) {
    const view = document.getElementById("view-hosts");
    if (fleet.hosts.length === 0) {
      view.replaceChildren(h("div", { class: "ac-empty" }, "尚未下发到任何主机。"));
      return;
    }

    const cards = fleet.hosts.map((hi) => {
      const host = hi.host;
      const pMeta = HOST_STATE_META[host.state] || { cls: "", label: host.state || "未知" };
      const dotCls = !host.online ? "" : hi.available ? "ac-ok" : (hi.errorCode ? "ac-err" : "ac-warn");

      const body = [];
      if (hi.available && hi.summary && hi.engine) {
        const s = hi.summary;
        const e = hi.engine;
        body.push(
          h("div", { class: "dm-host-stats" },
            h("div", null,
              h("div", { class: "dm-mini-label" }, "运行中"),
              h("div", { class: "dm-mini-val ac-ok-text" }, `${s.running} / ${s.total}`),
            ),
            h("div", null,
              h("div", { class: "dm-mini-label" }, "异常容器"),
              h("div", { class: `dm-mini-val ${s.alert_containers > 0 ? "ac-err-text" : ""}` }, String(s.alert_containers)),
            ),
            h("div", null,
              h("div", { class: "dm-mini-label" }, "容器 CPU"),
              h("div", { class: "dm-mini-val" }, `${Number(s.cpu_pct_total || 0).toFixed(1)}%`),
            ),
            h("div", null,
              h("div", { class: "dm-mini-label" }, "容器内存"),
              h("div", { class: "dm-mini-val" }, fmtBytes(s.mem_used_total)),
            ),
          ),
          h("div", { class: "dm-host-meta" },
            h("span", null, `Docker ${e.server_version || "-"}`),
            h("span", null, `存储 ${e.storage_driver || "-"}`),
            h("span", null, `Cgroup v${e.cgroup_version || "?"}`),
            h("span", null, `镜像 ${e.images ?? "-"}`),
            h("span", null, `${e.ncpu || "?"} vCPU · ${fmtBytes(e.mem_total)}`),
          ),
        );
      } else {
        body.push(
          h("div", { class: `ac-note ${hi.errorCode ? "ac-err" : ""}` },
            hi.errorMsg || (host.online ? "等待主机首次上报…" : "主机当前离线"),
            hi.hint ? h("div", { style: { marginTop: "4px", fontSize: "12px" } }, hi.hint) : null,
          ),
        );
      }

      return h("div", { class: "ac-card" },
        h("div", { class: "dm-host-head" },
          h("div", { class: "dm-host-name" },
            h("span", { class: `ac-dot ${dotCls}` }),
            h("span", null, host.agent_name || host.agent_id),
          ),
          h("span", { class: `ac-badge ${pMeta.cls}` }, pMeta.label),
        ),
        ...body,
        h("div", { class: "dm-host-foot" },
          h("span", null, host.report ? `最近上报：${fmtAgo(host.report.ts)}` : "暂无上报"),
          hi.available
            ? h("button", {
                type: "button",
                class: "ac-btn",
                onclick: () => {
                  state.hostFilter = host.agent_id;
                  switchTab("containers");
                },
              }, `查看容器 (${hi.containerCount})`)
            : null,
        ),
      );
    });

    view.replaceChildren(h("div", { class: "ac-grid ac-grid-2" }, ...cards));
  }

  function renderAlertsTab(fleet) {
    const view = document.getElementById("view-alerts");
    if (fleet.alerts.length === 0) {
      view.replaceChildren(
        h("div", { class: "ac-empty" }, "所有已接入主机的容器运行正常，当前无异常告警。"),
      );
      return;
    }

    const rows = fleet.alerts.map((a) => {
      const c = a.container;
      return h("tr", {
        class: "dm-row-clickable",
        onclick: () => openContainerDetail(c),
      },
        h("td", null,
          h("span", { class: `ac-badge ${a.level === "err" ? "ac-err" : "ac-warn"}` },
            a.level === "err" ? "严重" : "警告",
          ),
        ),
        h("td", null,
          h("div", { class: "dm-name-line" }, c.name),
          h("div", { class: "dm-sub-line ac-mono" }, c.id),
        ),
        h("td", null, c._agent_name),
        h("td", null, a.message),
        h("td", { class: "ac-muted" }, c.status || c.state),
        h("td", { class: "ac-num" },
          h("button", {
            type: "button",
            class: "ac-btn",
            onclick: (e) => {
              e.stopPropagation();
              openContainerDetail(c);
            },
          }, "详情"),
        ),
      );
    });

    view.replaceChildren(
      h("div", { class: "ac-table-wrap" },
        h("table", { class: "ac-table" },
          h("thead", null,
            h("tr", null,
              h("th", null, "级别"),
              h("th", null, "容器"),
              h("th", null, "主机"),
              h("th", null, "告警原因"),
              h("th", null, "当前状态"),
              h("th", { class: "ac-num" }, "操作"),
            ),
          ),
          h("tbody", null, ...rows),
        ),
      ),
    );
  }

  function renderConfigTab() {
    const view = document.getElementById("view-config");
    const activeCfg = (state.msg && state.msg.plugin && state.msg.plugin.config) || {};

    const copyBtn = h("button", {
      type: "button",
      class: "ac-btn dm-copy-btn",
      onclick: async () => {
        try {
          await navigator.clipboard.writeText(SYSTEMD_SNIPPET);
          copyBtn.textContent = "已复制";
          setTimeout(() => { copyBtn.textContent = "复制"; }, 1500);
        } catch {
          copyBtn.textContent = "请手动复制";
        }
      },
    }, "复制");

    const rows = CONFIG_DOCS.map((item) => {
      const hasVal = Object.prototype.hasOwnProperty.call(activeCfg, item.key);
      const cur = hasVal ? activeCfg[item.key] : item.def;
      return h("tr", null,
        h("td", { class: "ac-mono" }, item.key),
        h("td", { class: "ac-mono" }, JSON.stringify(cur)),
        h("td", { class: "ac-mono ac-muted" }, item.range),
        h("td", null, item.desc),
      );
    });

    view.replaceChildren(
      h("div", { class: "ac-stack" },
        h("div", { class: "ac-card" },
          h("h2", { class: "ac-card-title" }, "1. 主机权限配置（--docker 或 systemd drop-in）"),
          h("p", { class: "ac-muted", style: { margin: "0 0 8px" } },
            "ACAgent 默认以非特权动态用户运行。如需采集本机 Docker 容器，可在面板「添加主机」时勾选 --docker 选项重新执行安装命令，或手动通过 systemd drop-in 授予 docker 组权限：",
          ),
          h("div", { class: "dm-code-wrap" },
            copyBtn,
            h("pre", { class: "dm-code" }, SYSTEMD_SNIPPET),
          ),
        ),
        h("div", { class: "ac-card" },
          h("h2", { class: "ac-card-title" }, "2. 插件配置项（在「插件商店 → 设置」表单中直接配置）"),
          h("div", { class: "ac-table-wrap", style: { marginTop: "8px" } },
            h("table", { class: "ac-table" },
              h("thead", null,
                h("tr", null,
                  h("th", null, "配置键"),
                  h("th", null, "当前生效值"),
                  h("th", null, "合法范围"),
                  h("th", null, "说明"),
                ),
              ),
              h("tbody", null, ...rows),
            ),
          ),
        ),
        h("div", { class: "ac-card" },
          h("h2", { class: "ac-card-title" }, "3. 安全防护机制"),
          h("ul", { class: "dm-sec-list" },
            h("li", null, h("strong", null, "零 Shell / 子进程调用："), "采集脚本仅使用 Python 标准库直接通信 Docker Unix Socket，不调用 docker CLI 或任何 Shell 命令，杜绝命令注入。"),
            h("li", null, h("strong", null, "固定 Socket 白名单与只读访问："), "仅对本机 /var/run/docker.sock 或 /run/docker.sock 发起只读 GET 请求，拒绝从面板配置读取任意路径或远程 URL。"),
            h("li", null, h("strong", null, "不采集敏感环境变量："), "绝不读取或上报容器的 Config.Env、启动参数或任意自定义标签，避免泄露 API Key 与数据库密码。"),
            h("li", null, h("strong", null, "严格配额与防 XSS："), "所有配置值均做范围收敛（无不可信正则），单次上报严格控制在 240 KB 以内，面板页面完全使用文本节点渲染，零 innerHTML。"),
          ),
        ),
      ),
    );
  }

  function findSelectedContainer(fleet) {
    if (!state.selectedKey) return null;
    return fleet.containers.find((c) => c._key === state.selectedKey) || null;
  }

  function openContainerDetail(c) {
    state.selectedKey = c._key;
    document.getElementById("detail-overlay").hidden = false;
    renderDetailDrawer();
    void loadHostHistory(c._agent_id);
  }

  function closeContainerDetail() {
    state.selectedKey = null;
    document.getElementById("detail-overlay").hidden = true;
    render();
  }

  function renderDetailDrawer() {
    const overlay = document.getElementById("detail-overlay");
    const drawer = document.getElementById("detail-drawer");
    if (!state.selectedKey || !state.msg) {
      overlay.hidden = true;
      return;
    }
    const fleet = computeFleet();
    const c = findSelectedContainer(fleet);
    if (!c) {
      overlay.hidden = true;
      return;
    }
    overlay.hidden = false;

    const stMeta = CONTAINER_STATE_META[c.state] || { cls: "", dot: "", label: c.state || "未知" };
    const hMeta = c.health ? HEALTH_META[c.health] : null;
    const hist = state.historyCache.get(c._agent_id);

    // Extract time-series for this container from cached host reports
    const cpuPts = [];
    const memPts = [];
    if (hist && Array.isArray(hist.reports)) {
      for (const rep of hist.reports) {
        const list = rep.data && Array.isArray(rep.data.containers) ? rep.data.containers : [];
        const match = list.find((item) => item.full_id === c.full_id || item.id === c.id);
        if (match) {
          if (typeof match.cpu_pct === "number") cpuPts.push({ ts: rep.ts, v: match.cpu_pct });
          if (typeof match.mem_used === "number") memPts.push({ ts: rep.ts, v: match.mem_used });
        }
      }
    }

    const alertNodes = c._alerts.map((a) =>
      h("div", { class: `ac-note ${a.level === "err" ? "ac-err" : "ac-warn"}` }, a.message),
    );

    const portsNodes = (c.ports && c.ports.length > 0)
      ? h("div", { class: "dm-ports" },
          ...c.ports.map((p) => {
            const label = p.public
              ? `${p.ip ? p.ip + ":" : ""}${p.public} → ${p.private}/${p.type}`
              : `${p.private}/${p.type} (仅内部)`;
            return h("span", { class: "dm-port-chip" }, label);
          }),
        )
      : h("span", { class: "ac-muted" }, "无暴露端口");

    const chartsNode = hist && hist.loading && cpuPts.length === 0
      ? h("div", { class: "ac-note" }, "正在加载近期趋势数据…")
      : hist && hist.error
        ? h("div", { class: "ac-note ac-err" }, `趋势加载失败：${hist.error}`)
        : h("div", { class: "dm-charts" },
            buildTrendChart("CPU 使用率趋势", cpuPts, fmtPct, "--ac-accent", "--ac-accent-soft"),
            buildTrendChart("内存使用趋势", memPts, fmtBytes, "--ac-green", "--ac-green-soft"),
          );

    const kv = (k, v, mono = false) =>
      h("div", { class: "dm-kv-item" },
        h("div", { class: "dm-kv-k" }, k),
        h("div", { class: `dm-kv-v ${mono ? "ac-mono" : ""}` }, v === null || v === undefined || v === "" ? "-" : String(v)),
      );

    drawer.replaceChildren(
      h("div", { class: "dm-drawer-head" },
        h("div", { style: { minWidth: 0 } },
          h("h2", { class: "dm-drawer-title" }, c.name),
          h("div", { class: "dm-drawer-sub" },
            h("span", null, c._agent_name),
            h("span", { class: `ac-badge ${stMeta.cls}` }, stMeta.label),
            hMeta ? h("span", { class: `ac-badge ${hMeta.cls}` }, hMeta.label) : null,
            c.oom_killed ? h("span", { class: "ac-badge ac-err" }, "OOMKilled") : null,
          ),
        ),
        h("button", {
          type: "button",
          class: "ac-btn",
          onclick: closeContainerDetail,
        }, "关闭"),
      ),
      ...alertNodes,
      h("div", null,
        h("h3", { class: "ac-section-title" }, "近期资源趋势"),
        chartsNode,
      ),
      h("div", { class: "ac-card" },
        h("h3", { class: "ac-card-title" }, "实时资源快照"),
        h("div", { class: "dm-kv-grid" },
          kv("CPU 使用率", c.cpu_pct !== null ? `${fmtPct(c.cpu_pct)}${c.cpu_limit_cores ? ` (配额 ${c.cpu_limit_cores} 核)` : ""}` : "-"),
          kv("内存（工作集 / 限额）", c.mem_used !== null ? `${fmtBytes(c.mem_used)} / ${fmtBytes(c.mem_limit)} (${fmtPct(c.mem_pct)})` : "-"),
          kv("页面缓存", c.mem_cache !== null ? fmtBytes(c.mem_cache) : "-"),
          kv("进程数 (PIDs)", c.pids !== null ? `${c.pids}${c.pids_limit ? ` / ${c.pids_limit}` : ""}` : "-"),
          kv("网络接收 (RX)", c.net_rx !== null ? `${fmtBytes(c.net_rx)}${c.net_rx_rate !== null ? ` (${fmtRate(c.net_rx_rate)})` : ""}` : "-"),
          kv("网络发送 (TX)", c.net_tx !== null ? `${fmtBytes(c.net_tx)}${c.net_tx_rate !== null ? ` (${fmtRate(c.net_tx_rate)})` : ""}` : "-"),
          kv("磁盘读取", c.blk_read !== null ? `${fmtBytes(c.blk_read)}${c.blk_read_rate !== null ? ` (${fmtRate(c.blk_read_rate)})` : ""}` : "-"),
          kv("磁盘写入", c.blk_write !== null ? `${fmtBytes(c.blk_write)}${c.blk_write_rate !== null ? ` (${fmtRate(c.blk_write_rate)})` : ""}` : "-"),
        ),
      ),
      h("div", { class: "ac-card" },
        h("h3", { class: "ac-card-title" }, "容器元数据"),
        h("div", { class: "dm-kv-grid" },
          kv("容器 ID", c.full_id || c.id, true),
          kv("镜像", c.image, true),
          kv("状态说明", c.status),
          kv("重启策略 / 次数", `${c.restart_policy || "no"} · ${c.restart_count || 0} 次`),
          kv("退出码", c.exit_code !== null && c.exit_code !== undefined ? String(c.exit_code) : "-"),
          kv("网络模式 / 挂载", `${c.network_mode || "-"} · ${c.mounts_count || 0} 个挂载`),
          kv("创建时间", fmtDateTime(c.created_at)),
          kv("启动时间", fmtDateTime(c.started_at)),
          c.compose_project ? kv("Compose 项目", c.compose_project, true) : null,
          c.compose_service ? kv("Compose 服务", c.compose_service, true) : null,
        ),
      ),
      h("div", { class: "ac-card" },
        h("h3", { class: "ac-card-title" }, "端口映射"),
        portsNodes,
      ),
      c.health
        ? h("div", { class: "ac-card" },
            h("h3", { class: "ac-card-title" }, "健康检查"),
            h("div", { class: "dm-kv-grid" },
              kv("健康状态", hMeta ? hMeta.label : c.health),
              kv("连续失败次数", String(c.health_streak || 0)),
            ),
            c.health_log
              ? h("pre", { class: "dm-code", style: { marginTop: "10px", whiteSpace: "pre-wrap" } }, c.health_log)
              : null,
          )
        : null,
    );
  }

  function switchTab(nextTab) {
    state.tab = nextTab;
    for (const btn of document.querySelectorAll("#tabs .ac-tab")) {
      btn.classList.toggle("ac-active", btn.dataset.tab === nextTab);
    }
    for (const name of ["containers", "hosts", "alerts", "config"]) {
      document.getElementById(`view-${name}`).hidden = name !== nextTab;
    }
    render();
  }

  function render() {
    if (!state.msg) return;
    const fleet = computeFleet();
    renderHeaderAndKpis(fleet);
    renderNotices(fleet);
    if (state.tab === "containers") renderContainersTab(fleet);
    else if (state.tab === "hosts") renderHostsTab(fleet);
    else if (state.tab === "alerts") renderAlertsTab(fleet);
    else if (state.tab === "config") renderConfigTab();
    if (state.selectedKey) renderDetailDrawer();
  }

  // --- Wire up events ---
  for (const btn of document.querySelectorAll("#tabs .ac-tab")) {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  }

  document.getElementById("btn-guide").addEventListener("click", () => switchTab("config"));
  document.getElementById("btn-refresh").addEventListener("click", () => {
    state.historyCache.clear();
    if (state.selectedKey && state.msg) {
      const agentId = state.selectedKey.split(":")[0];
      void loadHostHistory(agentId, true);
    }
    render();
  });

  document.getElementById("detail-overlay").addEventListener("click", (e) => {
    if (e.target.id === "detail-overlay") closeContainerDetail();
  });

  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.selectedKey) closeContainerDetail();
  });

  acagent.onTheme(() => {
    if (state.selectedKey) renderDetailDrawer();
  });

  acagent.onData((msg) => {
    state.msg = msg;
    render();
  });
})();
