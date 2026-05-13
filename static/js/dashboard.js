const logsTbody = document.getElementById("logsTbody");
const alertsTbody = document.getElementById("alertsTbody");
const streamsTbody = document.getElementById("streamsTbody");
const rtStatus = document.getElementById("rtStatus");

const filterQ = document.getElementById("filterQ");
const filterEventType = document.getElementById("filterEventType");
const filterSeverity = document.getElementById("filterSeverity");
const btnApply = document.getElementById("btnApply");

const filterAlertSeverity = document.getElementById("filterAlertSeverity");
const filterAlertStatus = document.getElementById("filterAlertStatus");

const btnExportLogs = document.getElementById("btnExportLogs");
const btnExportAlerts = document.getElementById("btnExportAlerts");

const kpiModerateTotal = document.getElementById("kpiModerateTotal");
const kpiHighTotal = document.getElementById("kpiHighTotal");
const kpiCriticalTotal = document.getElementById("kpiCriticalTotal");
const kpiResolvedTotal = document.getElementById("kpiResolvedTotal");

const COL = {
  teal: "#14b8a6",
  orange: "#fb923c",
  pink: "#ec4899",
  purple: "#a855f7",
  blue: "#3b82f6",
  yellow: "#eab308",
  slate: "#94a3b8",
};

function escapeHtml(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function severityBadge(sev) {
  const v = (sev || "INFO").toUpperCase();
  return `<span class="badge sev-${escapeHtml(v)}">${escapeHtml(v)}</span>`;
}

function fmtTime(iso) {
  if (!iso) return "-";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return String(iso);
  }
}

function buildQuery(params) {
  const u = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v === undefined || v === null) return;
    if (String(v).trim() === "") return;
    u.set(k, String(v));
  });
  return u.toString();
}

function destroyChartIfAny(canvas) {
  const existing = typeof Chart !== "undefined" ? Chart.getChart(canvas) : null;
  if (existing) existing.destroy();
}

function sparkline(canvas, labels, series, color) {
  destroyChartIfAny(canvas);
  return new Chart(canvas, {
    type: "line",
    data: {
      labels,
      datasets: [
        {
          data: series,
          borderColor: color,
          backgroundColor: `${color}26`,
          fill: true,
          tension: 0.35,
          borderWidth: 2,
          pointRadius: 0,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      plugins: { legend: { display: false }, tooltip: { enabled: true } },
      scales: {
        x: { display: false },
        y: { display: false, beginAtZero: true },
      },
    },
  });
}

function severityProgressPct(sev) {
  const u = String(sev || "INFO").toUpperCase();
  if (u === "CRITICAL") return 92;
  if (u === "HIGH") return 74;
  if (u === "MEDIUM") return 56;
  if (u === "LOW") return 38;
  return 24;
}

function renderStreams(items) {
  if (!streamsTbody) return;
  streamsTbody.innerHTML = (items || []).map((row) => {
    const pct = severityProgressPct(row.severity);
    return `
      <tr>
        <td><strong>${escapeHtml(row.application)}</strong></td>
        <td class="mon-muted">${escapeHtml(row.source)}</td>
        <td>${severityBadge(row.severity)}</td>
        <td>
          <div class="mon-progress" title="${escapeHtml(row.status)}">
            <span style="width:${pct}%"></span>
          </div>
        </td>
      </tr>`;
  }).join("");
}

let chartHourly;
let chartLogin;
let chartTopEvents;
let chartStacked;
let chartAlertMix;

function baseChartOptions() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    animation: false,
    plugins: { legend: { position: "bottom", labels: { boxWidth: 10, font: { size: 11 } } } },
    scales: {},
  };
}

async function loadDashboardStats() {
  const res = await fetch("/api/stats/dashboard?hours=24");
  if (!res.ok) throw new Error("stats failed");
  const d = await res.json();

  const labels = d.hour_labels || [];

  kpiModerateTotal.textContent = String(d.kpis?.moderate?.total ?? "0");
  kpiHighTotal.textContent = String(d.kpis?.high?.total ?? "0");
  kpiCriticalTotal.textContent = String(d.kpis?.critical?.total ?? "0");
  kpiResolvedTotal.textContent = String(d.kpis?.resolved?.total ?? "0");

  sparkline(document.getElementById("sparkModerate"), labels, d.kpis?.moderate?.series || [], COL.teal);
  sparkline(document.getElementById("sparkHigh"), labels, d.kpis?.high?.series || [], COL.orange);
  sparkline(document.getElementById("sparkCritical"), labels, d.kpis?.critical?.series || [], COL.pink);
  sparkline(document.getElementById("sparkResolved"), labels, d.kpis?.resolved?.series || [], COL.purple);

  renderStreams(d.streams || []);

  const hCanvas = document.getElementById("chartHourly");
  destroyChartIfAny(hCanvas);
  chartHourly = new Chart(hCanvas, {
    type: "line",
    data: {
      labels: d.logs_hourly?.labels || labels,
      datasets: [
        {
          label: "Success",
          data: d.logs_hourly?.success || [],
          borderColor: COL.blue,
          backgroundColor: `${COL.blue}33`,
          fill: true,
          tension: 0.35,
          borderWidth: 2,
          pointRadius: 0,
        },
        {
          label: "Failed",
          data: d.logs_hourly?.failed || [],
          borderColor: COL.orange,
          backgroundColor: `${COL.orange}33`,
          fill: true,
          tension: 0.35,
          borderWidth: 2,
          pointRadius: 0,
        },
      ],
    },
    options: {
      ...baseChartOptions(),
      scales: {
        x: { ticks: { maxRotation: 0, font: { size: 10 } }, grid: { display: false } },
        y: { beginAtZero: true, ticks: { precision: 0 } },
      },
    },
  });

  const login = d.login_last_hour || {};
  const lCanvas = document.getElementById("chartLogin");
  destroyChartIfAny(lCanvas);
  chartLogin = new Chart(lCanvas, {
    type: "bar",
    data: {
      labels: ["Auth mix (last hour)"],
      datasets: [
        {
          label: "Successful login",
          data: [login.successful || 0],
          backgroundColor: COL.teal,
          stack: "a",
        },
        {
          label: "Failed / invalid",
          data: [login.failed_or_invalid || 0],
          backgroundColor: COL.orange,
          stack: "a",
        },
        {
          label: "Password change",
          data: [login.password_related || 0],
          backgroundColor: COL.yellow,
          stack: "a",
        },
      ],
    },
    options: {
      indexAxis: "y",
      ...baseChartOptions(),
      scales: {
        x: { stacked: true, beginAtZero: true, ticks: { precision: 0 } },
        y: { stacked: true, grid: { display: false } },
      },
    },
  });

  const ev = d.events_by_type || [];
  const teCanvas = document.getElementById("chartTopEvents");
  destroyChartIfAny(teCanvas);
  chartTopEvents = new Chart(teCanvas, {
    type: "bar",
    data: {
      labels: ev.map((x) => x.event_type),
      datasets: [
        {
          label: "Events",
          data: ev.map((x) => x.count),
          backgroundColor: COL.purple,
          borderRadius: 6,
        },
      ],
    },
    options: {
      indexAxis: "y",
      ...baseChartOptions(),
      plugins: { legend: { display: false } },
      scales: {
        x: { beginAtZero: true, ticks: { precision: 0 } },
        y: { ticks: { font: { size: 11 } }, grid: { display: false } },
      },
    },
  });

  const st = d.events_stacked || { labels: [], success: [], failed: [] };
  const stCanvas = document.getElementById("chartStacked");
  destroyChartIfAny(stCanvas);
  chartStacked = new Chart(stCanvas, {
    type: "bar",
    data: {
      labels: st.labels || [],
      datasets: [
        {
          label: "Success",
          data: st.success || [],
          backgroundColor: COL.teal,
          stack: "x",
        },
        {
          label: "Failed",
          data: st.failed || [],
          backgroundColor: COL.pink,
          stack: "x",
        },
      ],
    },
    options: {
      ...baseChartOptions(),
      scales: {
        x: { stacked: true, ticks: { font: { size: 10 } } },
        y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } },
      },
    },
  });

  const mix = d.alert_status_mix || {};
  const order = ["OPEN", "ACK", "RESOLVED", "UNKNOWN"];
  const mixLabels = Object.keys(mix).length ? Object.keys(mix).sort() : order;
  const mixData = mixLabels.map((k) => mix[k] || 0);
  const donutCanvas = document.getElementById("chartAlertMix");
  destroyChartIfAny(donutCanvas);
  chartAlertMix = new Chart(donutCanvas, {
    type: "doughnut",
    data: {
      labels: mixLabels,
      datasets: [
        {
          data: mixData,
          backgroundColor: [COL.blue, COL.yellow, COL.teal, COL.slate],
          borderWidth: 2,
          borderColor: "#ffffff",
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      cutout: "62%",
      plugins: { legend: { position: "bottom" } },
    },
  });
}

function updateEventTypeOptions(items) {
  const existing = new Set(Array.from(filterEventType.options).map((o) => o.value).filter(Boolean));
  for (const it of items) {
    if (!it.event_type) continue;
    if (existing.has(it.event_type)) continue;
    const opt = document.createElement("option");
    opt.value = it.event_type;
    opt.textContent = it.event_type;
    filterEventType.appendChild(opt);
    existing.add(it.event_type);
  }
}

function renderLogs(items) {
  logsTbody.innerHTML = items
    .map(
      (it) => `
    <tr data-log-id="${escapeHtml(it.id)}">
      <td class="mon-muted">${escapeHtml(fmtTime(it.created_at))}</td>
      <td>${escapeHtml(it.ip_address)}</td>
      <td>${escapeHtml(it.event_type)}</td>
      <td>${escapeHtml(it.status)}</td>
      <td>${severityBadge(it.severity)}</td>
    </tr>
  `
    )
    .join("");
  updateEventTypeOptions(items);
}

function renderAlerts(items) {
  alertsTbody.innerHTML = items
    .map(
      (it) => `
    <tr data-alert-id="${escapeHtml(it.id)}">
      <td class="mon-muted">${escapeHtml(fmtTime(it.created_at))}</td>
      <td>${escapeHtml(it.ip_address)}</td>
      <td>${severityBadge(it.severity)}</td>
      <td class="mon-muted">${escapeHtml(it.rule_name || "-")}</td>
      <td>${escapeHtml(it.message)}</td>
    </tr>
  `
    )
    .join("");
}

async function loadLogs() {
  const query = buildQuery({
    limit: 200,
    q: filterQ.value,
    event_type: filterEventType.value,
    severity: filterSeverity.value,
  });
  const res = await fetch(`/api/logs?${query}`);
  if (!res.ok) throw new Error("Failed to load logs");
  const data = await res.json();
  renderLogs(data.items || []);
  btnExportLogs.href = `/export/logs.csv?${query}`;
}

async function loadAlerts() {
  const query = buildQuery({
    limit: 200,
    severity: filterAlertSeverity.value,
    status: filterAlertStatus.value,
  });
  const res = await fetch(`/api/alerts?${query}`);
  if (!res.ok) throw new Error("Failed to load alerts");
  const data = await res.json();
  renderAlerts(data.items || []);
  btnExportAlerts.href = `/export/alerts.csv?${query}`;
}

let lastLogId = 0;
let lastAlertId = 0;

function updateLastIdsFromDom() {
  const logRows = Array.from(document.querySelectorAll("tr[data-log-id]"));
  for (const r of logRows) {
    const id = Number(r.getAttribute("data-log-id"));
    if (Number.isFinite(id)) lastLogId = Math.max(lastLogId, id);
  }
  const alertRows = Array.from(document.querySelectorAll("tr[data-alert-id]"));
  for (const r of alertRows) {
    const id = Number(r.getAttribute("data-alert-id"));
    if (Number.isFinite(id)) lastAlertId = Math.max(lastAlertId, id);
  }
}

function prependRow(tbody, html, maxRows = 200) {
  const tr = document.createElement("tr");
  tr.innerHTML = html;
  tbody.prepend(tr);
  while (tbody.children.length > maxRows) tbody.removeChild(tbody.lastChild);
}

let statsTimer = null;
function scheduleStatsReload() {
  if (statsTimer) clearTimeout(statsTimer);
  statsTimer = setTimeout(() => {
    loadDashboardStats().catch(console.error);
    statsTimer = null;
  }, 15000);
}

function startSSE() {
  updateLastIdsFromDom();
  const url = `/stream?last_log_id=${encodeURIComponent(lastLogId)}&last_alert_id=${encodeURIComponent(lastAlertId)}`;
  const es = new EventSource(url);

  rtStatus.textContent = "connected";

  es.addEventListener("hello", () => {
    rtStatus.textContent = "connected";
  });

  es.addEventListener("log", (ev) => {
    try {
      const it = JSON.parse(ev.data);
      lastLogId = Math.max(lastLogId, Number(it.id) || 0);
      prependRow(
        logsTbody,
        `<td class="mon-muted">${escapeHtml(fmtTime(it.created_at))}</td>
         <td>${escapeHtml(it.ip_address)}</td>
         <td>${escapeHtml(it.event_type)}</td>
         <td>${escapeHtml(it.status)}</td>
         <td>${severityBadge(it.severity)}</td>`
      );
      scheduleStatsReload();
    } catch {}
  });

  es.addEventListener("alert", (ev) => {
    try {
      const it = JSON.parse(ev.data);
      lastAlertId = Math.max(lastAlertId, Number(it.id) || 0);
      prependRow(
        alertsTbody,
        `<td class="mon-muted">${escapeHtml(fmtTime(it.created_at))}</td>
         <td>${escapeHtml(it.ip_address)}</td>
         <td>${severityBadge(it.severity)}</td>
         <td class="mon-muted">${escapeHtml(it.rule_name || "-")}</td>
         <td>${escapeHtml(it.message)}</td>`
      );
      scheduleStatsReload();
    } catch {}
  });

  es.onerror = () => {
    rtStatus.textContent = "disconnected (retrying)";
  };
}

btnApply?.addEventListener("click", async () => {
  try {
    await Promise.all([loadLogs(), loadAlerts()]);
  } catch (e) {
    console.error(e);
  }
});

filterAlertSeverity?.addEventListener("change", () => loadAlerts().catch(console.error));
filterAlertStatus?.addEventListener("change", () => loadAlerts().catch(console.error));

Promise.all([loadDashboardStats(), loadLogs(), loadAlerts()])
  .then(() => startSSE())
  .catch((e) => {
    console.error(e);
    rtStatus.textContent = "error";
  });

setInterval(() => loadDashboardStats().catch(console.error), 60000);
