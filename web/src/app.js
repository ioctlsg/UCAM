/* UCAM dashboard — vanilla JS, talks to /api via same-origin nginx proxy. */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

let token = localStorage.getItem("ucam_token") || null;
let me = localStorage.getItem("ucam_user") || "";
let page = 0;
const PAGE_SIZE = 25;
let pollTimer = null;

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (token) headers.Authorization = "Bearer " + token;
  const res = await fetch("/api" + path, { ...opts, headers });
  if (res.status === 401 && !path.startsWith("/auth/")) {
    logout();
    throw new Error("Session expired");
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.detail || res.statusText);
  return body;
}

function logout() {
  token = null;
  localStorage.removeItem("ucam_token");
  stopPolling();
  show("login");
}

function show(view) {
  for (const id of ["login", "view-assets", "view-scans", "view-syslog"]) $("#" + id).classList.add("hidden");
  $("#topbar").classList.toggle("hidden", !token);
  $("#login").classList.toggle("hidden", !!token);
  if (!token) return;
  $("#view-" + view).classList.remove("hidden");
  $$(".tab").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  if (view === "assets") refreshAssetView();
  if (view === "scans") refreshScans();
  if (view === "syslog") refreshSyslog();
}

function stopPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = null;
}

/* ---------- auth ---------- */
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("#login-error").textContent = "";
  try {
    const r = await api("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: $("#username").value, password: $("#password").value }),
    });
    token = r.access_token;
    me = r.username;
    localStorage.setItem("ucam_token", token);
    localStorage.setItem("ucam_user", me);
    $("#whoami").textContent = me;
    show("assets");
  } catch (err) {
    $("#login-error").textContent = err.message;
  }
});
$("#logout").addEventListener("click", logout);
$$(".tab").forEach((b) => b.addEventListener("click", () => { if (!b.disabled) show(b.dataset.view); }));

/* ---------- assets (subnet-grouped landing + flat list) ---------- */
let mode = localStorage.getItem("ucam_mode") || "subnets"; // 'subnets' | 'list'
let subnetFilter = null;
let hostedFilter = null; // show only the VMs hosted on this asset IP
let lastAssets = {}; // ip -> row, for the details dialog
let sort = "last_seen", dir = "desc";
let snetPage = 0, snetSort = "ip", snetDir = "asc";

function fmtTime(s) {
  return s ? new Date(s).toLocaleString() : "";
}
function badge(ok, textYes, textNo) {
  return `<span class="badge ${ok ? "ok" : "off"}">${ok ? textYes : textNo}</span>`;
}
function filters() {
  const q = encodeURIComponent($("#asset-search").value.trim());
  const alive = $("#asset-alive").value;
  const syslog = $("#asset-syslog").value;
  const ntp = $("#asset-ntp").value;
  const geo = $("#asset-geo").value;
  const virt = $("#asset-virtual").value;
  const camera = $("#asset-camera").value;
  let s = "";
  if (q) s += "&q=" + q;
  if (alive) s += "&alive=" + alive;
  if (syslog) s += "&syslog=" + syslog;
  if (ntp) s += "&ntp=" + ntp;
  if (geo) s += "&geo=" + geo;
  if (virt) s += "&virtual=" + virt;
  if (camera) s += "&camera=" + camera;
  if (hostedFilter) s += "&runs_on=" + encodeURIComponent(hostedFilter);
  return s;
}
function setArrows(tableSel, active) {
  document.querySelectorAll(tableSel + " th .arr").forEach((el) => (el.textContent = ""));
  const th = document.querySelector(`${tableSel} th[data-sort="${active.key}"], ${tableSel} th[data-snet="${active.key}"]`);
  if (th) th.querySelector(".arr").textContent = active.dir === "asc" ? "▲" : "▼";
}

function setModeButtons() {
  $("#mode-subnets").classList.toggle("active", mode === "subnets" && !subnetFilter);
  $("#mode-list").classList.toggle("active", mode === "list" || !!subnetFilter);
}

function refreshAssetView() {
  stopPolling();
  const grouped = mode === "subnets" && !subnetFilter && !hostedFilter;
  $("#subnets-wrap").classList.toggle("hidden", !grouped);
  $("#assets-wrap").classList.toggle("hidden", grouped);
  const crumb = $("#subnet-crumb");
  if (subnetFilter) {
    crumb.classList.remove("hidden");
    crumb.innerHTML = `Assets in <b class="mono">${subnetFilter}</b> <button class="ghost" id="crumb-back">← all subnets</button> <button class="danger" id="crumb-purge" title="delete every inventory row in this subnet">Erase subnet</button>`;
    $("#crumb-back").onclick = () => {
      subnetFilter = null;
      mode = "subnets";
      setModeButtons();
      refreshAssetView();
    };
    $("#crumb-purge").onclick = async () => {
      if (!confirm(`Erase the ENTIRE inventory of ${subnetFilter}?\nUse this when a subnet is really empty but old rows linger. Scans re-populate what actually answers; the action is audited.`)) return;
      try {
        const r = await api("/assets?subnet=" + encodeURIComponent(subnetFilter), { method: "DELETE" });
        alert(`${r.deleted} asset(s) removed from ${subnetFilter}.`);
        refreshAssetView();
      } catch (err) {
        alert(err.message);
      }
    };
  } else if (hostedFilter) {
    crumb.classList.remove("hidden");
    crumb.innerHTML = `Virtual devices hosted on <b class="mono">${hostedFilter}</b> <button class="ghost" id="crumb-back">← back</button>`;
    $("#crumb-back").onclick = () => {
      hostedFilter = null;
      refreshAssetView();
    };
  } else {
    crumb.classList.add("hidden");
  }
  api("/stats").then(renderStats).catch(() => {});
  if (grouped) refreshSubnets();
  else refreshAssets();
}

async function refreshSubnets() {
  try {
    const data = await api(
      `/assets/subnets?limit=${PAGE_SIZE}&offset=${snetPage * PAGE_SIZE}&sort=${snetSort}&dir=${snetDir}${filters()}`
    );
    const tbody = $("#subnets-table tbody");
    tbody.innerHTML = data.items
      .map(
        (s) => `<tr class="clickable" data-subnet="${s.subnet}">
        <td class="mono strong">${s.subnet}</td>
        <td>${s.alive} / ${s.total}</td>
        <td>${s.total}</td>
        <td>${cameraCell(s)}</td>
        <td>${s.syslog_configured ? `<span class="badge ok">${s.syslog_configured} configured</span>` : '<span class="badge na">—</span>'}</td>
        <td>${ntpCell(s)}</td>
        <td class="small">${fmtTime(s.last_seen)}</td>
        <td class="rowactions">
          ${gateVerified && s.alive > 0 ? `<button class="ghost hik-btn" data-mode="audit">Audit</button>
          <button class="primary hik-btn" data-mode="apply">Apply ▸</button>` : ""}
          ${s.ntp_status === "verified" && s.alive > 0 ? `<button class="ghost ntp-run-btn" data-mode="audit">Audit NTP</button>
          <button class="primary ntp-run-btn" data-mode="apply">Apply NTP ▸</button>` : ""}
          <button class="ghost">View →</button>
        </td>
      </tr>`
      )
      .join("");
    tbody.querySelectorAll("tr").forEach((tr) => {
      tr.addEventListener("click", (e) => {
        if (e.target.classList.contains("hik-btn") || e.target.closest(".ntp-btn, .ntp-run-btn")) return;
        subnetFilter = tr.dataset.subnet;
        hostedFilter = null;
        page = 0;
        setModeButtons();
        refreshAssetView();
      });
    });
    tbody.querySelectorAll(".hik-btn").forEach((btn) =>
      btn.addEventListener("click", () =>
        openHikModal(btn.closest("tr").dataset.subnet, btn.dataset.mode)
      )
    );
    tbody.querySelectorAll(".ntp-btn").forEach((btn) =>
      btn.addEventListener("click", () => openNtpModal(btn.closest("tr").dataset.subnet))
    );
    tbody.querySelectorAll(".ntp-run-btn").forEach((btn) =>
      btn.addEventListener("click", () =>
        openNtpRunModal(btn.closest("tr").dataset.subnet, btn.dataset.mode)
      )
    );
    const pages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
    $("#snet-info").textContent = `${data.total} subnets — page ${snetPage + 1} / ${pages}`;
    setArrows("#subnets-table", { key: snetSort, dir: snetDir });
  } catch (err) {
    console.error(err);
  }
}

async function refreshAssets() {
  await ensureVendors();
  try {
    const sub = subnetFilter ? "&subnet=" + encodeURIComponent(subnetFilter) : "";
    const data = await api(
      `/assets?limit=${PAGE_SIZE}&offset=${page * PAGE_SIZE}&sort=${sort}&dir=${dir}${sub}${filters()}`
    );
    lastAssets = {};
    data.items.forEach((a) => (lastAssets[a.ip] = a));
    const tbody = $("#assets-table tbody");
    tbody.innerHTML = data.items
      .map(
        (a) => `<tr>
        <td class="mono">${a.ip}${gwHint(a.ip)}</td>
        <td class="mono">${a.mac || ""}</td>
        <td>${a.vendor || ""}</td>
        <td>${a.hostname || ""}</td>
        <td class="mono small">${a.services || ""}</td>
        <td>${identityCell(a)}</td>
        <td>${cameraCellAsset(a)}</td>
        <td>${badge(a.alive, "up", "down")}</td>
        <td>${syslogBadge(a.syslog_status, a.syslog_server)}</td>
        <td>${ntpBadge(a.ntp_status, a.ntp_server)}</td>
        <td>${siteCell(a)}</td>
        <td class="small">${fmtTime(a.last_seen)}</td>
      </tr>`
      )
      .join("");
    bindVendorSelects(tbody);
    bindSiteCells(tbody);
    const pages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
    $("#page-info").textContent = `${data.total} assets — page ${page + 1} / ${pages}`;
    setArrows("#assets-table", { key: sort, dir });
  } catch (err) {
    console.error(err);
  }
}

/* ---------- site metadata: geo, description, virtual→host chips ---------- */
const escAttr = (s) => String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

// Identity column: what the device SAYS it is (HTTP title / TLS cert name,
// harvested by nmap -sC) ranks above what we FINGERPRINTED (-O). A Cisco
// router's page title out-truths an 84% "Windows" match every time.
function identityCell(a) {
  const self = a.self_identity
    ? `<div class="small strong" title="${escAttr("Self-reported by the service (HTTP title / TLS certificate name) — " + a.self_identity)}">🏷 ${escAttr(a.self_identity)}</div>`
    : "";
  const os = a.os_guess
    ? `<div class="small" title="nmap -O fingerprint; the percentage is nmap's own confidence">🔍 ${escAttr(a.os_guess)}</div>`
    : "";
  return self + os;
}

// Operators know their gateways by address: .1 / .254 are the conventional
// router slots, and exactly those hosts attract wrong OS fingerprints
// (firewalls answer probes on everyone's behalf). Suggest-only chip.
function gwHint(ip) {
  const last = String(ip).split(".").pop();
  return last === "1" || last === "254"
    ? ` <span class="badge na" title="Conventional gateway address for this subnet — OS fingerprints on gateways are frequently wrong (stateful firewalls answer probes on the target's behalf)">gw?</span>`
    : "";
}

function siteCell(a) {
  const bits = [];
  if (a.lat !== null && a.lat !== undefined)
    bits.push(`<span class="badge ok" title="${escAttr(`${a.lat}, ${a.lng}${a.description ? " — " + a.description : ""}`)}">📍</span>`);
  else if (a.description)
    bits.push(`<span class="badge na" title="${escAttr(a.description)}">📝</span>`);
  if (a.is_virtual) {
    bits.push(a.runs_on_ip
      ? `<span class="badge run vm-host" data-ip="${a.runs_on_ip}" title="virtual device — hosted on ${a.runs_on_ip} (click to open the host)">VM → ${a.runs_on_ip}</span>`
      : '<span class="badge off" title="virtual device, host not tagged — set it in Details">VM → ?</span>');
  } else if (a.virtual_suggested) {
    bits.push('<span class="badge na" title="the MAC range looks like a hypervisor — confirm and tag it in Details">≈ virtual?</span>');
  }
  if (a.hosted_count > 0)
    bits.push(`<span class="badge run vm-list" data-ip="${a.ip}" title="${a.hosted_count} virtual device(s) run on this asset — click to list them">hosts ${a.hosted_count}</span>`);
  bits.push(`<button class="ghost am-btn" data-id="${a.id}" title="description, position, virtual host">✎</button>`);
  bits.push(`<button class="ghost am-del" data-id="${a.id}" data-ip="${a.ip}" title="remove this asset from the inventory">✕</button>`);
  return bits.join(" ");
}

function bindSiteCells(scope) {
  scope.querySelectorAll(".am-btn").forEach((b) =>
    b.addEventListener("click", () => openAssetModal(parseInt(b.dataset.id, 10)))
  );
  scope.querySelectorAll(".am-del").forEach((b) =>
    b.addEventListener("click", async () => {
      if (!confirm(`Remove ${b.dataset.ip} from the inventory?\nScan history is kept; a future scan re-adds the address if it answers again.`)) return;
      try {
        await api(`/assets/${b.dataset.id}`, { method: "DELETE" });
        refreshAssetView();
      } catch (err) {
        alert(err.message);
      }
    })
  );
  scope.querySelectorAll(".vm-list").forEach((ch) =>
    ch.addEventListener("click", () => { hostedFilter = ch.dataset.ip; refreshAssetView(); })
  );
  scope.querySelectorAll(".vm-host").forEach((ch) =>
    ch.addEventListener("click", () => {
      $("#asset-search").value = ch.dataset.ip;
      page = snetPage = 0;
      refreshAssetView();
    })
  );
}

let assetModalId = null;
async function openAssetModal(id) {
  const a = Object.values(lastAssets).find((x) => x.id === id);
  if (!a) return;
  assetModalId = id;
  $("#am-title").textContent = a.ip;
  $("#am-desc").value = a.description || "";
  $("#am-lat").value = a.lat ?? "";
  $("#am-lng").value = a.lng ?? "";
  $("#am-virtual").checked = !!a.is_virtual;
  $("#am-error").textContent = "";
  $("#asset-modal").classList.remove("hidden");
  // host picker: another discovered asset, never the asset itself
  try {
    const inv = await api("/assets?limit=500&offset=0&sort=ip&dir=asc&alive=true");
    $("#am-host").innerHTML =
      '<option value="">— not set —</option>' +
      inv.items
        .filter((x) => x.id !== id)
        .map((x) => `<option value="${x.id}"${a.runs_on_id === x.id ? " selected" : ""}>${x.ip}${x.hostname ? " (" + escAttr(x.hostname) + ")" : ""}</option>`)
        .join("");
  } catch (err) {
    $("#am-host").innerHTML = '<option value="">— not set —</option>';
  }
  syncVirtualRow();
}

function syncVirtualRow() {
  const on = $("#am-virtual").checked;
  $("#am-host-row").classList.toggle("hidden", !on);
  $("#am-virtual-hint").textContent = on && !$("#am-host").value
    ? "No host selected: the asset will be tagged VM with an untagged host (VM → ?)."
    : "";
}
$("#am-virtual").addEventListener("change", syncVirtualRow);
$("#am-host").addEventListener("change", syncVirtualRow);
$("#am-cancel").addEventListener("click", () => $("#asset-modal").classList.add("hidden"));
$("#am-save").addEventListener("click", async () => {
  $("#am-error").textContent = "";
  const latRaw = $("#am-lat").value.trim();
  const lngRaw = $("#am-lng").value.trim();
  if (!latRaw !== !lngRaw) { $("#am-error").textContent = "lat and lng must be filled in together (or both empty)."; return; }
  const body = {
    description: $("#am-desc").value.trim(),
    lat: latRaw ? Number(latRaw) : null,
    lng: lngRaw ? Number(lngRaw) : null,
    is_virtual: $("#am-virtual").checked,
    runs_on_id: $("#am-virtual").checked && $("#am-host").value ? parseInt($("#am-host").value, 10) : null,
  };
  if (latRaw && (isNaN(body.lat) || isNaN(body.lng))) { $("#am-error").textContent = "coordinates must be numeric"; return; }
  try {
    await api(`/assets/${assetModalId}`, { method: "PATCH", body: JSON.stringify(body) });
    $("#asset-modal").classList.add("hidden");
    refreshAssets();
  } catch (err) {
    $("#am-error").textContent = err.message;
  }
});

function renderStats(s) {
  $("#stats").innerHTML = [
    ["Assets known", s.total_assets],
    ["Alive", s.alive_assets],
    ["Scans running", s.jobs_running],
    ["Scans completed", s.jobs_completed],
    ["Last scan", fmtTime(s.last_scan_at) || "—"],
  ]
    .map(([k, v]) => `<div class="stat card"><div class="stat-k">${k}</div><div class="stat-v">${v}</div></div>`)
    .join("");
}

$("#mode-subnets").addEventListener("click", () => {
  mode = "subnets";
  subnetFilter = null;
  snetPage = 0;
  localStorage.setItem("ucam_mode", mode);
  setModeButtons();
  refreshAssetView();
});
$("#mode-list").addEventListener("click", () => {
  mode = "list";
  subnetFilter = null;
  page = 0;
  localStorage.setItem("ucam_mode", mode);
  setModeButtons();
  refreshAssetView();
});

document.querySelectorAll("#assets-table th[data-sort]").forEach((th) =>
  th.addEventListener("click", () => {
    const key = th.dataset.sort;
    if (sort === key) dir = dir === "asc" ? "desc" : "asc";
    else {
      sort = key;
      dir = key === "ip" ? "asc" : "desc";
    }
    refreshAssets();
  })
);
document.querySelectorAll("#subnets-table th[data-snet]").forEach((th) =>
  th.addEventListener("click", () => {
    const key = th.dataset.snet;
    if (snetSort === key) snetDir = snetDir === "asc" ? "desc" : "asc";
    else {
      snetSort = key;
      snetDir = "asc";
    }
    refreshSubnets();
  })
);

$("#asset-refresh").addEventListener("click", refreshAssetView);
$("#asset-search").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    page = snetPage = 0;
    refreshAssetView();
  }
});
$("#asset-alive").addEventListener("change", () => {
  page = snetPage = 0;
  refreshAssetView();
});
$("#asset-syslog").addEventListener("change", () => {
  page = snetPage = 0;
  refreshAssetView();
});
$("#asset-ntp").addEventListener("change", () => {
  page = snetPage = 0;
  refreshAssetView();
});
$("#asset-geo").addEventListener("change", () => {
  page = snetPage = 0;
  refreshAssetView();
});
$("#asset-virtual").addEventListener("change", () => {
  page = snetPage = 0;
  refreshAssetView();
});
$("#asset-camera").addEventListener("change", () => {
  page = snetPage = 0;
  refreshAssetView();
});
$("#page-prev").addEventListener("click", () => {
  if (page > 0) {
    page--;
    refreshAssets();
  }
});
$("#page-next").addEventListener("click", () => {
  page++;
  refreshAssets();
});
$("#snet-prev").addEventListener("click", () => {
  if (snetPage > 0) {
    snetPage--;
    refreshSubnets();
  }
});
$("#snet-next").addEventListener("click", () => {
  snetPage++;
  refreshSubnets();
});
$("#asset-export").addEventListener("click", async () => {
  // Authenticated download: fetch the CSV as a blob, then hand it to the browser.
  let params = filters();
  if (subnetFilter) params += (params ? "&" : "?") + "subnet=" + encodeURIComponent(subnetFilter);
  try {
    const res = await fetch("/api/assets/export" + (params ? "?" + params.replace(/^&/, "") : ""), {
      headers: { Authorization: "Bearer " + token },
    });
    if (!res.ok) throw new Error("Export failed (" + res.status + ")");
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download =
      res.headers.get("Content-Disposition")?.match(/filename="([^"]+)"/)?.[1] || "ucam-assets.csv";
    a.click();
    URL.revokeObjectURL(a.href);
  } catch (err) {
    console.error(err);
  }
});

/* ---------- scans ---------- */
async function refreshScans() {
  try {
    const data = await api("/scans?limit=50");
    const tbody = $("#scans-table tbody");
    tbody.innerHTML = data.items
      .map((j) => {
        const pct = j.total_subnets ? Math.round(((j.completed_subnets + j.failed_subnets) / j.total_subnets) * 100) : 0;
        const running = j.status === "running" || j.status === "pending";
        return `<tr>
        <td>${j.id}</td>
        <td class="mono">${j.target_cidr}</td>
        <td class="small">${j.depth || "standard"}</td>
        <td>${statusBadge(j.status)}</td>
        <td><div class="bar"><div class="fill" style="width:${pct}%"></div></div>
            <span class="small">${j.completed_subnets}/${j.total_subnets} subnets</span></td>
        <td>${j.failed_subnets || ""}</td>
        <td class="small">${fmtTime(j.started_at)}</td>
        <td>
          <button class="ghost" onclick="showSubnets(${j.id})">Details</button>
          ${running ? `<button class="danger" onclick="cancelScan(${j.id})">Cancel</button>`
                    : `<button class="danger" onclick="deleteScan(${j.id})">Delete</button>`}
        </td>
      </tr>`;
      })
      .join("");
    const anyRunning = data.items.some((j) => j.status === "running" || j.status === "pending");
    stopPolling();
    if (anyRunning && $("#view-scans").classList.contains("hidden") === false) {
      pollTimer = setTimeout(refreshScans, 4000);
    }
  } catch (err) {
    console.error(err);
  }
}

function statusBadge(s) {
  const cls = { completed: "ok", done: "ok", running: "run", pending: "run", failed: "off", cancelled: "off", skipped: "na" }[s] || "";
  return `<span class="badge ${cls}">${s}</span>`;
}

$("#scan-start").addEventListener("click", async () => {
  $("#scan-error").textContent = "";
  try {
    await api("/scans", {
      method: "POST",
      body: JSON.stringify({ target: $("#scan-target").value.trim(), depth: $("#scan-depth").value }),
    });
    $("#scan-target").value = "";
    refreshScans();
  } catch (err) {
    $("#scan-error").textContent = err.message;
  }
});

window.cancelScan = async (id) => {
  if (!confirm(`Cancel scan #${id}?`)) return;
  await api(`/scans/${id}/cancel`, { method: "POST" });
  refreshScans();
};

window.deleteScan = async (id) => {
  if (!confirm(`Forget scan #${id} from the history?\nWhat it found stays in the inventory.`)) return;
  try {
    await api(`/scans/${id}`, { method: "DELETE" });
  } catch (err) {
    alert(err.message);
  }
  refreshScans();
};

let detailJob = null;
window.showSubnets = async (id) => {
  detailJob = id;
  const job = await api(`/scans/${id}`);
  const done = job.subnets.filter((t) => t.status === "done").length;
  const live = job.subnets.reduce((n, t) => n + (t.live_hosts || 0), 0);
  $("#detail-title").textContent =
    `— job #${id} (${job.target_cidr}, ${job.depth || "standard"} depth) · ` +
    `${done}/${job.subnets.length} subnets · ${live} live hosts`;
  const fmtDur = (s) => (s == null ? "" : s < 60 ? s + "s" : Math.floor(s / 60) + "m" + String(s % 60).padStart(2, "0"));
  const rows = job.subnets
    .slice(0, 60)
    .map((t) => {
      const s = t.stats || {};
      const dropped = Object.entries(s.dropped_by_trust_filter || {}).map(([r, n]) => `${n}× ${r}`).join(", ");
      return `<tr>
        <td class="mono">${t.subnet}</td>
        <td>${statusBadge(t.status)}</td>
        <td class="small">${t.status === "done" ? "" : (t.phase || "") + (s.hosts_ported != null && s.hosts_to_port ? ` ${s.hosts_ported}/${s.hosts_to_port}` : "")}</td>
        <td class="small">${fmtDur(t.duration_s)}</td>
        <td>${t.live_hosts ?? ""}</td>
        <td class="small" title="${escAttr("How the scanner probed: raw = ARP+SYN+ICMP (full power); connect = TCP fallback (Docker without raw sockets — slower, coarser)")}">${s.mode ? (s.mode.startsWith("raw") ? "raw" : "connect") : ""}</td>
        <td class="small" title="${escAttr(dropped ? "nmap called these UP, but only a middlebox could explain it (answered on someone else's behalf) — ignored as ghosts" : "No middlebox-answered hosts: every UP was attested by the target itself")}">${dropped || ""}</td>
        <td class="small">${t.error ? `<span style="color:#e5484d" title="${escAttr(t.error)}">${escAttr((t.error.startsWith("TIMEOUT") ? "⏱ " : "") + t.error.slice(0, 120))}</span>` : ""}</td>
      </tr>`;
    })
    .join("");
  const more = job.subnets.length > 60 ? `<p class="muted small">… ${job.subnets.length - 60} more subnets not listed.</p>` : "";
  $("#subnet-list").innerHTML =
    `<table><thead><tr><th>Subnet</th><th>Status</th><th>Phase</th><th>Duration</th>` +
    `<th>Live</th><th>Mode</th><th title="Hosts nmap marked up on a middlebox's answer and we ignored">Ghosts ignored</th>` +
    `<th>Error / hint</th></tr></thead><tbody>${rows}</tbody></table>${more}`;
  $("#scan-detail").classList.remove("hidden");
  if (["running", "pending"].includes(job.status)) {
    setTimeout(() => {
      if (detailJob === id && !$("#scan-detail").classList.contains("hidden")) showSubnets(id);
    }, 5000);
  }
};

/* ---------- syslog gate + Hikvision audit/apply ---------- */
let gateVerified = false;
let gateStatus = "none";
let gatePoll = null;
let hikPoll = null;

function syslogBadge(status, server) {
  if (!status) return '<span class="badge na" title="never checked">—</span>';
  const cls = { configured: "ok", would_change: "run", needs_review: "run", failed: "off", not_hikvision: "na", not_axis: "na", no_credentials: "run" }[status] || "na";
  const label = { not_hikvision: "not Hik", not_axis: "not Axis", no_credentials: "no creds" }[status] || status.replace(/_/g, " ");
  return `<span class="badge ${cls}" title="${server || ""}">${label}</span>`;
}

/* ---------- per-subnet NTP ---------- */
let ntpCtx = null; // { subnet }
let ntpPoll = null;

function ntpBadge(status, server) {
  if (!status) return '<span class="badge na" title="time sync never checked">—</span>';
  const cls = { configured: "ok", would_change: "run", needs_review: "run", failed: "off", not_hikvision: "na", not_axis: "na", no_credentials: "run" }[status] || "na";
  const label = { configured: "synced", not_hikvision: "not Hik", not_axis: "not Axis", no_credentials: "no creds" }[status] || status.replace(/_/g, " ");
  return `<span class="badge ${cls}" title="${server || ""}">${label}</span>`;
}

function ntpCell(s) {
  if (!s.ntp_status) {
    if (!(s.camera_candidates > 0)) return '<span class="badge na" title="no NTP configured; this subnet has no selected cameras">—</span>';
    return `<button class="ghost ntp-btn">Set NTP…</button>`;
  }
  const ok = s.ntp_status === "verified";
  const tzs = [s.ntp_timezone && `Hik ${s.ntp_timezone}`, s.ntp_timezone_iana && `Axis ${s.ntp_timezone_iana}`].filter(Boolean).join(", ");
  const t = `NTP ${s.ntp_host}:${s.ntp_port}${tzs ? ", timezone " + tzs : ""} — ${s.ntp_status}` +
    (s.ntp_verified_at ? ` (proven by SNTP answer at ${fmtTime(s.ntp_verified_at)})` : "");
  const badgeHtml = ok
    ? `<span class="badge ok" title="${t}">✓ ${s.ntp_host}</span>`
    : `<span class="badge off" title="${t}">🔒 ${s.ntp_status}</span>`;
  return `${badgeHtml} <button class="ghost ntp-btn">Configure</button>`;
}

async function openNtpModal(subnet) {
  ntpCtx = { subnet };
  $("#ntp-modal-title").textContent = `NTP for ${subnet}`;
  $("#ntp-error").textContent = "";
  $("#ntp-result").textContent = "";
  try {
    const d = await api("/ntp/endpoint?subnet=" + encodeURIComponent(subnet));
    const ep = d.endpoint;
    if (ep) {
      $("#ntp-host").value = ep.host;
      $("#ntp-port").value = ep.port;
      $("#ntp-tz").value = ep.timezone;
      $("#ntp-tz-iana").value = ep.timezone_iana || "";
      renderNtpGate(ep);
    } else {
      $("#ntp-host").value = "";
      $("#ntp-port").value = "123";
      $("#ntp-tz").value = "SGT-8:00:00";
      $("#ntp-tz-iana").value = "";
      $("#ntp-gate-line").textContent = "No NTP server configured for this subnet yet. Set the address and test it.";
    }
  } catch (err) {
    $("#ntp-error").textContent = err.message;
  }
  $("#ntp-modal").classList.remove("hidden");
}

function renderNtpGate(ep) {
  const line = $("#ntp-gate-line"), res = $("#ntp-result");
  if (!ep) { line.textContent = ""; res.textContent = ""; return; }
  if (ep.status === "verified") {
    const tzs = [ep.timezone && `Hik ${ep.timezone}`, ep.timezone_iana && `Axis ${ep.timezone_iana}`]
      .filter(Boolean).join(", ");
    line.textContent = `🔓 Ready — the server answered UCAM's SNTP query at ${fmtTime(ep.verified_at)}. ` +
      `Audit/Apply NTP are enabled for ${ep.subnet}. Timezone enforced on apply: ${tzs || "none set"}.`;
    const r = ep.test_result || {};
    res.textContent = `Evidence: stratum ${r.stratum}, ref ${r.ref_id}, server time ${r.server_time}, ` +
      `clock offset ${r.offset_ms} ms, round trip ${r.round_trip_ms} ms`;
  } else if (ep.status === "failed") {
    line.textContent = `🔒 Test failed: ${ep.test_error || "no usable NTP answer"}. Cameras stay untouched until the server answers a query.`;
    res.textContent = "";
  } else {
    line.textContent = "🔒 Not verified — run Test NTP server. One SNTP query; only an answered query unlocks Audit/Apply.";
    res.textContent = "";
  }
}

async function saveNtpEndpoint() {
  await api("/ntp/endpoint", {
    method: "PUT",
    body: JSON.stringify({
      subnet: ntpCtx.subnet,
      host: $("#ntp-host").value.trim(),
      port: parseInt($("#ntp-port").value, 10) || 123,
      timezone: $("#ntp-tz").value.trim(),
      timezone_iana: $("#ntp-tz-iana").value.trim() || null,
    }),
  });
}

function pollNtpUntilSettled(n = 8) {
  clearTimeout(ntpPoll);
  let left = n;
  const tick = async () => {
    try {
      const d = await api("/ntp/endpoint?subnet=" + encodeURIComponent(ntpCtx.subnet));
      renderNtpGate(d.endpoint);
      if (--left > 0 && d.endpoint && d.endpoint.status === "unverified") {
        ntpPoll = setTimeout(tick, 1500);
      } else if (d.endpoint && d.endpoint.status === "verified") {
        refreshSubnets();
        refreshNtpSubnets();
      }
    } catch (err) {
      $("#ntp-error").textContent = err.message;
    }
  };
  ntpPoll = setTimeout(tick, 1500);
}

$("#ntp-modal-close").addEventListener("click", () => {
  clearTimeout(ntpPoll);
  $("#ntp-modal").classList.add("hidden");
  refreshSubnets();
});
$("#ntp-save").addEventListener("click", async () => {
  $("#ntp-error").textContent = "";
  try {
    const d = await saveNtpEndpoint();
    renderNtpGate(d.endpoint);
  } catch (err) {
    $("#ntp-error").textContent = err.message;
  }
});
$("#ntp-test").addEventListener("click", async () => {
  $("#ntp-error").textContent = "";
  try {
    await saveNtpEndpoint();          // always test exactly what is in the form
    await api("/ntp/test", { method: "POST", body: JSON.stringify({ subnet: ntpCtx.subnet }) });
    $("#ntp-gate-line").textContent = "Sending one SNTP query…";
    $("#ntp-result").textContent = "";
    pollNtpUntilSettled();
  } catch (err) {
    $("#ntp-error").textContent = err.message;
  }
});

/* Camera columns: Nmap flags RTSP camera assets; a vendor dropdown classifies them;
   enrichment (read-only ISAPI) fills identity for those resolved as Hikvision. */
let vendorList = null; // registry rows, fetched once after login

async function ensureVendors() {
  if (vendorList) return vendorList;
  try {
    vendorList = await api("/assets/vendors");
  } catch (err) {
    vendorList = [];
  }
  return vendorList;
}

function vendorOptions(a) {
  const opts = ['<option value="">— Select vendor… —</option>'];
  for (const v of vendorList || []) {
    const dis = v.engine ? "" : " disabled";
    const suffix = v.engine ? "" : " (planned)";
    opts.push(`<option value="${v.code}"${dis}${a.camera_vendor === v.code ? " selected" : ""}>${v.display_name}${suffix}</option>`);
  }
  opts.push(`<option value="none"${a.camera_vendor === "none" ? " selected" : ""}>Not a camera</option>`);
  return opts.join("");
}

function cameraCellAsset(a) {
  const identity = a.device_model
    ? `<div class="small"><span class="strong">${a.device_model}</span>${a.firmware_version ? " · fw " + a.firmware_version : ""}</div>`
    : "";
  if (!a.camera_asset && !a.hik_suggested && !a.camera_suggested) return identity;
  const hint = a.hik_suggested && !a.camera_vendor ? ' style="border-color: var(--run)"' : "";
  const suggest = a.hik_suggested && !a.camera_vendor
    ? '<div class="small" style="color:var(--run)">Additional camera configuration</div>'
    : "";
  const camHint = a.camera_suggested && !a.camera_vendor
    ? `<div class="small" title="${escAttr("Scanner suggests a camera — evidence: " + (a.camera_suggested_reason || "—") + ". Classification stays yours; pick a vendor to activate an engine.")}" style="color:var(--run)">📷 camera likely</div>`
    : "";
  const title =
    "Which camera API should UCAM use for this asset? Selecting a vendor activates that vendor's " +
    "engine (syslog configuration/audit, enrichment, NTP time sync). UCAM never calls a " +
    "vendor API for an asset you have not selected. 'Not a camera' silences it.";
  return (
    `<select class="vendor-select small" data-id="${a.id}"${hint} title="${title}">${vendorOptions(a)}</select>` +
    suggest + camHint + identity
  );
}

function bindVendorSelects(scope) {
  scope.querySelectorAll(".vendor-select").forEach((sel) =>
    sel.addEventListener("change", async () => {
      try {
        await api(`/assets/${sel.dataset.id}`, {
          method: "PATCH",
          body: JSON.stringify({ camera_vendor: sel.value || null }),
        });
        refreshAssets();
      } catch (err) {
        alert("Could not set vendor: " + err.message);
        refreshAssets();
      }
    })
  );
}

function cameraCell(s) {
  const sel = s.camera_candidates || 0, done = s.cameras_enriched || 0;
  const sugg = s.hik_suggested || 0, rtsp = s.rtsp_cameras || 0;
  if (!sel && !done && !sugg && !rtsp) return '<span class="badge na">—</span>';
  const parts = [];
  if (done) parts.push(`<span class="badge ok" title="camera identity (model/firmware/serial) pulled via ISAPI">${done} enriched</span>`);
  if (sel > done)
    parts.push(
      `<span class="badge ok" title="${sel} asset(s) you selected a camera vendor for — that vendor's API is active. Provide camera credentials once and UCAM reads model, firmware version and serial over it — read-only, nothing is written.">` +
      `${sel} cameras selected</span>` +
      `<button class="ghost hik-btn" data-mode="deviceinfo">Enrich ⌕</button>`
    );
  if (sugg)
    parts.push(
      `<span class="badge run" title="Scan flagged ${sugg} camera(s) here, but no vendor has been selected yet — open the asset list and choose the vendor for additional camera configuration.">${sugg} additional camera configuration</span>`
    );
  if (rtsp) parts.push(`<span class="badge na" title="assets with RTSP port 554 open — select a vendor in the asset list to activate camera APIs">${rtsp} RTSP</span>`);
  return parts.join(" ");
}

async function refreshGate() {
  try {
    const d = await api("/syslog/endpoint");
    gateStatus = d.endpoint ? d.endpoint.status : "none";
    gateVerified = d.gate.verified;
    renderGate(d.endpoint);
  } catch (err) {
    console.error(err);
  }
}

function renderGate(ep) {
  const b = $("#gate-badge");
  const map = {
    none: ["na", "no endpoint"],
    unverified: ["off", "🔒 not verified"],
    pending_confirm: ["run", "🔒 awaiting confirmation"],
    verified: ["ok", "🔓 verified"],
    failed: ["off", "🔒 test failed"],
  };
  const [cls, label] = map[ep ? ep.status : "none"] || map.unverified;
  b.innerHTML = `<span class="badge ${cls}">${label}</span>`;
  $("#sl-test").disabled = !ep;
  if (ep) {
    $("#sl-host").value = $("#sl-host").value || ep.host;
    $("#sl-port").value = $("#sl-port").value || ep.port;
  }
  $("#gate-confirm").classList.toggle("hidden", !ep || ep.status !== "pending_confirm");
  if (ep && ep.status === "pending_confirm") $("#gate-dest").textContent = `${ep.host}:${ep.port}`;
  const hints = {
    none: "Configure the syslog receiver (e.g. Kiwi Syslog Server, TCP 1468), then run a test.",
    unverified: "Run a test: UCAM sends a tokened message to the receiver. Applying stays locked until you confirm the token on the receiver.",
    pending_confirm: "Look at the receiver log, then type the token from the UCAM test line below.",
    verified: ep ? `Verified ${fmtTime(ep.verified_at)}. Subnet Audit/Apply buttons are enabled on the Assets page.` : "",
    failed: ep ? `Last test failed: ${ep.test_error || "unknown error"}. Fix the receiver/firewall and test again.` : "",
  };
  $("#gate-hint").textContent = hints[ep ? ep.status : "none"] || "";
  if (ep && ep.status === "failed") $("#sl-error").textContent = "";
}

function pollGateUntilSettled(n = 10) {
  clearTimeout(gatePoll);
  let left = n;
  const tick = async () => {
    await refreshGate();
    if (--left > 0 && (gateStatus === "unverified")) gatePoll = setTimeout(tick, 2000);
  };
  gatePoll = setTimeout(tick, 1500);
}

async function refreshSyslog() {
  await refreshGate();
  refreshNtpSubnets();
  refreshVault();
  refreshHikJobs();
  refreshTokens();
}

/* ---------- NTP per-subnet table on the Additional configuration tab ---------- */
async function refreshNtpSubnets() {
  try {
    const data = await api("/assets/subnets?limit=200&offset=0&sort=ip&dir=asc");
    const rows = data.items.filter((s) => s.camera_candidates > 0);
    const tbody = $("#ntp-subnets-table tbody");
    tbody.innerHTML = rows
      .map((s) => {
        const gate = !s.ntp_status
          ? '<span class="badge na">no server</span>'
          : s.ntp_status === "verified"
            ? '<span class="badge ok">🔓 verified</span>'
            : `<span class="badge off">🔒 ${s.ntp_status}</span>`;
        const server = s.ntp_host ? `<span class="mono">${s.ntp_host}:${s.ntp_port || 123}</span>` : '<span class="muted">—</span>';
        const tzs = [s.ntp_timezone && `Hik ${s.ntp_timezone}`, s.ntp_timezone_iana && `Axis ${s.ntp_timezone_iana}`]
          .filter(Boolean).join(" · ") || "—";
        const proof = s.ntp_verified_at
          ? `SNTP answered ${fmtTime(s.ntp_verified_at)}`
          : s.ntp_status === "failed" ? "last test failed" : "—";
        const run = s.ntp_status === "verified"
          ? `<button class="ghost ntp-run-btn" data-mode="audit">Audit NTP</button>
             <button class="primary ntp-run-btn" data-mode="apply">Apply NTP ▸</button>`
          : "";
        return `<tr>
          <td class="mono strong">${s.subnet}</td>
          <td>${s.camera_candidates}</td>
          <td>${server}</td>
          <td class="small">${tzs}</td>
          <td>${gate}</td>
          <td class="small">${proof}</td>
          <td class="rowactions"><button class="ghost ntp-cfg-btn">Configure…</button> ${run}</td>
        </tr>`;
      })
      .join("") || '<tr><td colspan="7" class="muted">No subnets with selected cameras yet.</td></tr>';
    tbody.querySelectorAll("tr").forEach((tr, i) => { if (rows[i]) tr.dataset.subnet = rows[i].subnet; });
    tbody.querySelectorAll(".ntp-cfg-btn").forEach((btn) =>
      btn.addEventListener("click", () => openNtpModal(btn.closest("tr").dataset.subnet))
    );
    tbody.querySelectorAll(".ntp-run-btn").forEach((btn) =>
      btn.addEventListener("click", () =>
        openNtpRunModal(btn.closest("tr").dataset.subnet, btn.dataset.mode)
      )
    );
  } catch (err) {
    console.error(err);
  }
}

async function refreshHikJobs() {
  try {
    const [hik, ntp] = await Promise.all([api("/syslog/jobs"), api("/ntp/jobs")]);
    const jobs = [
      ...hik.map((j) => ({ ...j, kind: "syslog" })),
      ...ntp.map((j) => ({ ...j, kind: "ntp" })),
    ].sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
    const tbody = $("#hik-jobs-table tbody");
    tbody.innerHTML = jobs
      .map(
        (j) => {
          const pct = j.total ? Math.round((j.done / j.total) * 100) : 0;
          const running = j.status === "running" || j.status === "pending";
          const mode = j.kind === "ntp" ? `ntp ${j.mode}` : j.mode;
          return `<tr>
          <td>${j.id}</td>
          <td class="mono">${j.subnet}</td>
          <td>${mode}</td>
          <td>${hikStatusBadge(j.status)}</td>
          <td><div class="bar"><div class="fill" style="width:${pct}%"></div></div><span class="small">${j.done}/${j.total}</span></td>
          <td>${j.configured || ""}</td>
          <td>${j.would_change || ""}</td>
          <td>${[j.failed && j.failed + " err", j.auth_failed && j.auth_failed + " auth"].filter(Boolean).join(", ")}</td>
          <td class="small">${fmtTime(j.started_at)}</td>
          <td><button class="ghost" onclick="showHik(${j.id}, '${j.kind}')">Results</button></td>
        </tr>`;
        }
      )
      .join("") || '<tr><td colspan="10" class="muted">No audit/apply runs yet.</td></tr>';
    clearTimeout(hikPoll);
    if (jobs.some((j) => j.status === "running" || j.status === "pending")) {
      hikPoll = setTimeout(refreshHikJobs, 3000);
    }
  } catch (err) {
    console.error(err);
  }
}

function hikStatusBadge(s) {
  const cls = { completed: "ok", running: "run", pending: "run", aborted: "run", failed: "off", Enriched: "ok" }[s] || "";
  return `<span class="badge ${cls}">${s}</span>`;
}

window.showHik = async (id, kind = "syslog") => {
  const j = await api(`/${kind}/jobs/${id}`);
  $("#hik-detail-title").textContent = `— ${kind === "ntp" ? "NTP " : ""}job #${id} (${j.subnet}, ${j.mode})${j.error ? " · " + j.error : ""}`;
  const authFails = j.results.filter((r) => r.status === "AuthenticationFailed").map((r) => r.ip);
  const noCreds = j.results.filter((r) => r.status === "NoCredentials").map((r) => r.ip);
  const af = $("#hik-authfail");
  af.classList.toggle("hidden", authFails.length === 0 && noCreds.length === 0);
  af.innerHTML =
    (authFails.length
      ? `Authentication failed on: <span class="mono">${authFails.join(", ")}</span> — the saved (or typed) credentials are wrong for these cameras.<br>`
      : "") +
    (noCreds.length
      ? `No saved credentials for: <span class="mono">${noCreds.join(", ")}</span> — add them on this tab (vault card) and rerun.`
      : "");
  $("#hik-results-table tbody").innerHTML = j.results
    .map(
      (r) => `<tr>
      <td class="mono">${r.ip}</td>
      <td>${r.model || ""}</td>
      <td class="mono small">${kind === "ntp"
        ? [r.previous_ntp_server, r.previous_timezone].filter(Boolean).join(" · ")
        : [r.previous_server, r.previous_port].filter(Boolean).join(":") || ""}</td>
      <td>${hikStatusBadge(r.status)}</td>
      <td class="small">${r.detail || ""}</td>
      <td class="small">${fmtTime(r.checked_at)}</td>
    </tr>`
    )
    .join("");
  $("#hik-detail").classList.remove("hidden");
};

/* gate actions */
$("#sl-save").addEventListener("click", async () => {
  $("#sl-error").textContent = "";
  try {
    await api("/syslog/endpoint", {
      method: "PUT",
      body: JSON.stringify({ host: $("#sl-host").value.trim(), port: parseInt($("#sl-port").value, 10) }),
    });
    await refreshGate();
  } catch (err) {
    $("#sl-error").textContent = err.message;
  }
});
$("#sl-test").addEventListener("click", async () => {
  $("#sl-error").textContent = "";
  try {
    await api("/syslog/endpoint/test", { method: "POST" });
    pollGateUntilSettled();
  } catch (err) {
    $("#sl-error").textContent = err.message;
  }
});
$("#sl-confirm").addEventListener("click", async () => {
  $("#sl-error").textContent = "";
  try {
    await api("/syslog/endpoint/confirm", { method: "POST", body: JSON.stringify({ token: $("#sl-token").value.trim() }) });
    $("#sl-token").value = "";
    await refreshGate();
  } catch (err) {
    $("#sl-error").textContent = err.message;
    await refreshGate();
  }
});

/* Hikvision run dialog (syslog or NTP audit/apply for a subnet) */
let hikCtx = null; // { kind: 'syslog'|'ntp', subnet, mode, covered, candidates }
function openHikModal(subnet, mode) {
  hikCtx = { kind: "syslog", subnet, mode };
  const titles = {
    apply: "Apply syslog to " + subnet,
    audit: "Audit syslog on " + subnet,
    deviceinfo: "Enrich camera details — " + subnet,
  };
  $("#hik-modal-title").textContent = titles[mode];
  const subs = {
    apply: `The cameras you selected a vendor for in ${subnet} are pointed at the verified syslog receiver via that vendor's API (Hikvision ISAPI or Axis VAPIX), with read-back verification. This WRITES camera settings.`,
    audit: `Read-only: ${subnet}'s selected cameras are read over their vendor API and compared against the verified syslog receiver. Nothing is written.`,
    deviceinfo: `Read-only: the cameras you selected a vendor for in ${subnet} get their exact model, firmware version, hardware version and serial pulled over that vendor's API (ISAPI or VAPIX). Nothing is written to the cameras, and no syslog verification is needed.`,
  };
  $("#hik-modal-sub").textContent = subs[mode];
  showModalCommon(subnet, mode);
}

function openNtpRunModal(subnet, mode) {
  hikCtx = { kind: "ntp", subnet, mode };
  $("#hik-modal-title").textContent = (mode === "apply" ? "Apply NTP to " : "Audit NTP on ") + subnet;
  const subs = {
    audit: `Read-only: the cameras you classified in ${subnet} are read over their vendor API and compared against this subnet's verified NTP server and timezone. Nothing is written.`,
    apply: `The cameras you classified in ${subnet} get NTP-synced to this subnet's verified server with the enforced timezone (POSIX for Hikvision, IANA for Axis), with read-back verification. Only cameras whose vendor you selected are touched. This WRITES camera settings.`,
  };
  $("#hik-modal-sub").textContent = subs[mode];
  showModalCommon(subnet, mode);
}

function showModalCommon(subnet, mode) {
  $("#hik-apply-confirm").classList.toggle("hidden", mode !== "apply");
  $("#hik-apply-confirm").value = "";
  $("#hik-user").value = "";
  $("#hik-pass").value = "";
  $("#hik-modal-error").textContent = "";
  $("#hik-modal").classList.remove("hidden");
  // credential section: default to "vault covers it", reveal fields only when needed
  hikCtx.covered = 0;
  hikCtx.candidates = 0;
  $("#hik-cred-fields").classList.add("hidden");
  $("#hik-cred-save-row").classList.add("hidden");
  $("#hik-cred-save").checked = true;
  $("#hik-cred-override").classList.add("hidden");
  $("#hik-cred-line").textContent = "Checking saved credentials…";
  api("/vault/coverage?subnet=" + encodeURIComponent(subnet))
    .then((c) => {
      hikCtx.covered = c.covered;
      hikCtx.candidates = c.candidates;
      if (!c.candidates) {
        $("#hik-cred-line").textContent = "No selected cameras in this subnet yet.";
      } else if (c.covered >= c.candidates) {
        $("#hik-cred-line").textContent = `Vault: all ${c.candidates} selected cameras have saved credentials (${c.username || "one account"}) — nothing to type.`;
        $("#hik-cred-override").classList.remove("hidden");
      } else if (c.covered > 0) {
        $("#hik-cred-line").textContent =
          `Vault: ${c.covered} of ${c.candidates} selected cameras have saved credentials. ` +
          `${c.candidates - c.covered} need credentials for this run — they fail as NoCredentials unless you enter them below.`;
        revealCredFields();
      } else {
        $("#hik-cred-line").textContent =
          `Vault: none of the ${c.candidates} selected cameras have saved credentials. ` +
          "Enter the batch account once below — it can be saved for every future run.";
        revealCredFields();
      }
    })
    .catch((err) => {
      $("#hik-cred-line").textContent = "Credential vault unavailable: " + err.message;
      revealCredFields();
    });
}

function revealCredFields() {
  $("#hik-cred-fields").classList.remove("hidden");
  $("#hik-cred-save-row").classList.remove("hidden");
  $("#hik-cred-override").classList.add("hidden");
}
$("#hik-cred-override").addEventListener("click", () => {
  $("#hik-cred-override").classList.add("hidden");
  $("#hik-cred-fields").classList.remove("hidden");
  if (hikCtx && hikCtx.covered < hikCtx.candidates) $("#hik-cred-save-row").classList.remove("hidden");
});
$("#hik-modal-cancel").addEventListener("click", () => $("#hik-modal").classList.add("hidden"));
$("#hik-modal-run").addEventListener("click", async () => {
  $("#hik-modal-error").textContent = "";
  const body = { subnet: hikCtx.subnet, mode: hikCtx.mode };
  const user = $("#hik-user").value.trim();
  const pass = $("#hik-pass").value;
  const inline = !$("#hik-cred-fields").classList.contains("hidden") && (user || pass);
  if (inline) {
    body.camera_username = user;
    body.camera_password = pass;
    if ($("#hik-cred-save").checked) body.save_credentials = true;
  }
  if (!inline && hikCtx.covered === 0 && hikCtx.candidates > 0) {
    $("#hik-modal-error").textContent = "No saved credentials for this subnet — enter the camera account (and save it) first.";
    return;
  }
  if (hikCtx.mode === "apply") body.confirm = $("#hik-apply-confirm").value.trim();
  try {
    await api(hikCtx.kind === "ntp" ? "/ntp/jobs" : "/syslog/jobs", { method: "POST", body: JSON.stringify(body) });
    $("#hik-modal").classList.add("hidden");
    show("syslog");
  } catch (err) {
    $("#hik-modal-error").textContent = err.message;
  }
});

/* ---------- camera credential vault ---------- */
async function refreshVault() {
  try {
    const sub = $("#vault-subnet").value.trim();
    const rows = await api("/vault" + (sub ? "?subnet=" + encodeURIComponent(sub) : ""));
    $("#vault-table tbody").innerHTML = rows
      .map(
        (r) => `<tr>
        <td class="mono">${r.ip}</td><td>${r.username}</td>
        <td class="small">${fmtTime(r.created_at)}</td><td class="small">${fmtTime(r.updated_at)}</td>
        <td><button class="danger vault-del-btn" data-ip="${r.ip}">Remove</button></td>
      </tr>`
      )
      .join("") || '<tr><td colspan="5" class="muted">No saved credentials yet — add a batch account and runs stop asking.</td></tr>';
    $("#vault-table tbody").querySelectorAll(".vault-del-btn").forEach((btn) =>
      btn.addEventListener("click", () => vaultDelete(btn.dataset.ip))
    );
  } catch (err) {
    console.error(err);
  }
}
$("#vault-filter").addEventListener("click", refreshVault);
$("#vault-subnet").addEventListener("keydown", (e) => { if (e.key === "Enter") refreshVault(); });
$("#vault-add").addEventListener("click", () => {
  $("#vault-ips").value = "";
  $("#vault-user").value = "";
  $("#vault-pass").value = "";
  $("#vault-error").textContent = "";
  $("#vault-modal").classList.remove("hidden");
});
$("#vault-modal-cancel").addEventListener("click", () => $("#vault-modal").classList.add("hidden"));
$("#vault-save").addEventListener("click", async () => {
  $("#vault-error").textContent = "";
  const ips = $("#vault-ips").value.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
  if (!ips.length) { $("#vault-error").textContent = "Enter at least one camera IP."; return; }
  if (!$("#vault-user").value.trim() || !$("#vault-pass").value) {
    $("#vault-error").textContent = "Username and password are required."; return;
  }
  try {
    const r = await api("/vault", {
      method: "PUT",
      body: JSON.stringify({ ips, username: $("#vault-user").value.trim(), password: $("#vault-pass").value }),
    });
    $("#vault-modal").classList.add("hidden");
    $("#vault-pass").value = "";
    refreshVault();
    console.info("vault saved for", r.saved, "cameras");
  } catch (err) {
    $("#vault-error").textContent = err.message;
  }
});
window.vaultDelete = async (ip) => {
  if (!confirm(`Remove saved credentials for ${ip}? Runs covering it will ask again.`)) return;
  try {
    await api("/vault/" + ip, { method: "DELETE" });
    refreshVault();
  } catch (err) {
    alert(err.message);
  }
};

/* API tokens */
async function refreshTokens() {
  try {
    const toks = await api("/tokens");
    $("#tokens-table tbody").innerHTML = toks
      .map(
        (t) => `<tr>
        <td>${t.id}</td><td>${t.name}</td><td class="mono small">${t.scopes.join(", ")}</td>
        <td class="small">${fmtTime(t.created_at)}</td><td class="small">${fmtTime(t.last_used_at) || "—"}</td>
        <td><button class="danger" onclick="revokeToken(${t.id}, '${t.name.replace(/'/g, "")}')">Revoke</button></td>
      </tr>`
      )
      .join("") || '<tr><td colspan="6" class="muted">No tokens.</td></tr>';
  } catch (err) {
    console.error(err);
  }
}
$("#tok-create").addEventListener("click", async () => {
  const scopes = $("#tok-scopes").value.split(",").map((s) => s.trim()).filter(Boolean);
  try {
    const t = await api("/tokens", { method: "POST", body: JSON.stringify({ name: $("#tok-name").value.trim(), scopes }) });
    $("#tok-new").textContent = `New token (shown once — store it now): ${t.token}`;
    $("#tok-name").value = "";
    refreshTokens();
  } catch (err) {
    $("#tok-new").textContent = err.message;
  }
});
window.revokeToken = async (id, name) => {
  if (!confirm(`Revoke token '${name}'? Users of it stop working immediately.`)) return;
  await api(`/tokens/${id}`, { method: "DELETE" });
  refreshTokens();
};

/* ---------- boot ---------- */
if (token) {
  $("#whoami").textContent = me;
  refreshGate();
  show("assets");
} else {
  show("login");
}
