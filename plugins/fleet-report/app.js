// The page has no session of its own. acagent.get() asks the panel to read
// an API path for it; the panel only passes on reads of monitoring data.
const h = acagent.h;
const pct = (v) => (v === null ? "-" : v.toFixed(1) + "%");
const level = (v) => (v === null ? "" : v >= 90 ? "ac-err" : v >= 70 ? "ac-warn" : "ac-ok");

function stat(label, value, hint) {
  return h("div", { class: "ac-card" },
    h("div", { class: "ac-stat-label" }, label),
    h("div", { class: "ac-stat-value" }, value),
    hint && h("div", { class: "ac-stat-hint" }, hint),
  );
}

async function load() {
  const note = document.getElementById("note");
  try {
    const hosts = await acagent.get("/api/agents");
    const rows = [];
    let busiest = null;
    for (const host of hosts) {
      const points = await acagent.get("/api/agents/" + host.id + "/metrics?range=24h");
      const cpu = points.map((p) => p.cpu);
      const mem = points.map((p) => p.mem_used);
      const total = host.host_info.mem_total;
      const avg = cpu.length ? cpu.reduce((a, b) => a + b, 0) / cpu.length : null;
      const peak = cpu.length ? Math.max(...cpu) : null;
      if (avg !== null && (!busiest || avg > busiest.avg)) busiest = { name: host.name, avg };
      rows.push(
        h("tr", { class: host.state.online ? "" : "ac-off" },
          h("td", null, host.name),
          h("td", null, h("span", { class: "ac-badge " + (host.state.online ? "ac-ok" : "") }, host.state.online ? "在线" : "离线")),
          h("td", null,
            h("div", { class: "load-cell" },
              h("div", { class: "ac-bar " + level(avg) }, h("i", { style: { width: (avg || 0) + "%" } })),
              h("span", null, pct(avg)),
            ),
          ),
          h("td", { class: "ac-num" }, pct(peak)),
          h("td", { class: "ac-num" }, pct(mem.length && total ? (Math.max(...mem) / total) * 100 : null)),
        ),
      );
    }
    document.getElementById("stats").replaceChildren(
      stat("主机", hosts.length),
      stat("在线", hosts.filter((x) => x.state.online).length),
      stat("平均负载最高", busiest ? busiest.name : "-", busiest ? pct(busiest.avg) : ""),
    );
    document.getElementById("rows").replaceChildren(...rows);
    document.getElementById("table").hidden = false;
    note.hidden = true;
  } catch (err) {
    note.hidden = false;
    note.className = "ac-note ac-err ac-section";
    note.textContent = "读取失败：" + err.message;
  }
}

document.getElementById("reload").addEventListener("click", load);
load();
