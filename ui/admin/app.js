const CSRF = document.querySelector('meta[name="rigport-csrf"]')?.content || "";
let currentBrowsePath = "";
let activeTotpSetupId = null;
let activePushId = null;
let currentKillSwitch = false;

async function api(path, opts = {}) {
  const headers = Object.assign({ "X-RigPort-CSRF": CSRF }, opts.headers || {});
  if (opts.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function fmtBytes(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

// Tabs
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

async function refreshStatus() {
  const s = await api("/api/status");
  currentKillSwitch = !!s.kill_switch;

  const lamp = document.getElementById("status-lamp");
  const pill = document.getElementById("status-pill");
  const killBtn = document.getElementById("kill-switch-btn");
  const hubState = document.getElementById("svg-hub-state");
  const hubLamp = document.getElementById("svg-hub-lamp");

  lamp.classList.toggle("paused", currentKillSwitch);
  hubLamp.classList.toggle("kill", currentKillSwitch);
  killBtn.classList.toggle("armed", currentKillSwitch);
  killBtn.textContent = currentKillSwitch ? "Resume Hub" : "Pause Hub";
  hubState.textContent = currentKillSwitch ? "PAUSED" : "ARMED";
  pill.textContent = s.mode.toUpperCase();

  document.getElementById("mcp-url-display").textContent = s.mcp_url;
  document.getElementById("svg-ingress-mode").textContent = s.mode;
  document.getElementById("svg-ingress-host").textContent = s.base_url.replace(/^https?:\/\//, "");
  document.getElementById("svg-token-count").textContent = `${s.active_tokens} active sessions`;
  document.getElementById("svg-rss-readout").textContent = `RSS ${fmtBytes(s.rss_bytes)}`;

  document.getElementById("tel-uptime").textContent = `${s.uptime_secs}s`;
  document.getElementById("tel-rss").textContent = fmtBytes(s.rss_bytes);
  document.getElementById("tel-spokes").textContent = `${s.active_spokes} / ${s.total_spokes}`;
  document.getElementById("tel-rpid").textContent = s.rp_id;
}

function renderPatchbaySpokes(spokes) {
  const group = document.getElementById("svg-spokes-group");
  const lines = document.getElementById("bus-spoke-lines");
  group.innerHTML = "";
  lines.innerHTML = "";

  const visible = spokes.slice(0, 4);
  visible.forEach((sp, idx) => {
    const y = idx * 45;
    const line = document.createElementNS("http://www.w3.org/2000/svg", "path");
    line.setAttribute("d", `M 720 105 C 742 105, 742 ${y + 39}, 765 ${y + 39}`);
    line.setAttribute("class", `bus-line ${sp.enabled ? "active" : ""}`);
    lines.appendChild(line);

    const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
    g.setAttribute("class", "node-box");
    g.setAttribute("transform", `translate(0, ${y})`);
    g.innerHTML = `
      <rect width="130" height="34" rx="3" />
      <circle class="node-lamp ${sp.enabled ? "" : "off"}" cx="14" cy="17" r="3.5" />
      <text x="26" y="21" class="node-title">${sp.id.toUpperCase()}</text>
    `;
    group.appendChild(g);
  });
}

function triggerSignalPulse() {
  const dot = document.getElementById("pulse-in");
  if (!dot) return;
  dot.setAttribute("opacity", "1");
  dot.setAttribute("cx", "195");
  let x = 195;
  const step = () => {
    x += 22;
    dot.setAttribute("cx", String(x));
    if (x < 600) {
      requestAnimationFrame(step);
    } else {
      dot.setAttribute("opacity", "0");
    }
  };
  requestAnimationFrame(step);
}

// Top Rail actions
document.getElementById("copy-mcp-btn").addEventListener("click", async () => {
  const url = document.getElementById("mcp-url-display").textContent;
  await navigator.clipboard.writeText(url);
});

document.getElementById("client-guide-btn").addEventListener("click", () => {
  document.getElementById("client-guide-modal").classList.remove("hidden");
});
document.getElementById("close-guide-btn").addEventListener("click", () => {
  document.getElementById("client-guide-modal").classList.add("hidden");
});

document.getElementById("kill-switch-btn").addEventListener("click", async () => {
  await api("/api/kill-switch", {
    method: "POST",
    body: JSON.stringify({ paused: !currentKillSwitch, revoke_all: false }),
  });
  await refreshStatus();
});

document.getElementById("revoke-all-btn").addEventListener("click", async () => {
  await api("/api/kill-switch", {
    method: "POST",
    body: JSON.stringify({ paused: true, revoke_all: true }),
  });
  await Promise.all([refreshStatus(), refreshAuthOverview()]);
});

// Ingress form
const ingressSelect = document.getElementById("ingress-mode-select");
ingressSelect.addEventListener("change", () => {
  const isCustom = ingressSelect.value === "custom_domain";
  document.getElementById("custom-url-wrap").classList.toggle("hidden", !isCustom);
  document.getElementById("cf-token-wrap").classList.toggle("hidden", !isCustom);
});

document.getElementById("save-ingress-btn").addEventListener("click", async () => {
  await api("/api/ingress", {
    method: "POST",
    body: JSON.stringify({
      mode: ingressSelect.value,
      public_url: document.getElementById("custom-url-input").value || null,
      cloudflared_token: document.getElementById("cf-token-input").value || null,
    }),
  });
  await refreshStatus();
});

// Folder explorer & roots
async function loadMounts() {
  const data = await api("/api/fs/mounts");
  const sel = document.getElementById("mount-select");
  sel.innerHTML = "";
  data.mounts.forEach((m) => {
    const opt = document.createElement("option");
    opt.value = m.path;
    opt.textContent = `${m.label} (${m.path})`;
    sel.appendChild(opt);
  });
  if (data.mounts.length > 0) {
    await browsePath(data.mounts[0].path);
  }
}

document.getElementById("mount-select").addEventListener("change", (e) => {
  browsePath(e.target.value);
});

document.getElementById("browse-up-btn").addEventListener("click", () => {
  if (!currentBrowsePath) return;
  const idx = Math.max(currentBrowsePath.lastIndexOf("/"), currentBrowsePath.lastIndexOf("\\"));
  if (idx > 0) browsePath(currentBrowsePath.slice(0, idx));
  else if (idx === 0) browsePath("/");
});

async function browsePath(path) {
  const data = await api(`/api/fs/browse?path=${encodeURIComponent(path)}`);
  currentBrowsePath = data.path;
  document.getElementById("browse-current-path").textContent = data.path;
  const ul = document.getElementById("folder-tree-list");
  ul.innerHTML = "";
  data.folders.forEach((f) => {
    const li = document.createElement("li");
    const nameSpan = document.createElement("span");
    nameSpan.className = `folder-name truncate ${f.denied ? "denied" : ""}`;
    nameSpan.textContent = f.name;
    nameSpan.title = f.path;
    if (!f.denied) {
      nameSpan.addEventListener("click", () => browsePath(f.path));
    }
    li.appendChild(nameSpan);

    if (f.denied) {
      const badge = document.createElement("span");
      badge.className = "badge badge-denied";
      badge.textContent = "LOCKED BY SYSTEM DENYLIST";
      badge.title = f.deny_reason || "";
      li.appendChild(badge);
    } else {
      const addBtn = document.createElement("button");
      addBtn.className = "btn btn-quiet";
      addBtn.type = "button";
      addBtn.textContent = "Allow";
      addBtn.addEventListener("click", async () => {
        try {
          await api("/api/roots", {
            method: "POST",
            body: JSON.stringify({ alias: f.name, path: f.path, read_only: true }),
          });
          await refreshRoots();
        } catch (err) {
          alert(err.message);
        }
      });
      li.appendChild(addBtn);
    }
    ul.appendChild(li);
  });
}

async function refreshRoots() {
  const data = await api("/api/roots");
  const ul = document.getElementById("roots-list");
  ul.innerHTML = "";
  data.roots.forEach((r) => {
    const li = document.createElement("li");
    li.innerHTML = `
      <span class="truncate" title="${r.path}"><strong>${r.alias}</strong> — ${r.path}</span>
      <span class="spoke-actions">
        <button class="btn btn-quiet" data-ro="${r.id}">${r.read_only ? "Read-Only" : "Read-Write"}</button>
        <button class="btn btn-danger-outline" data-del="${r.id}">Remove</button>
      </span>
    `;
    li.querySelector(`[data-ro="${r.id}"]`).addEventListener("click", async () => {
      await api(`/api/roots/${r.id}`, {
        method: "PATCH",
        body: JSON.stringify({ read_only: !r.read_only }),
      });
      await refreshRoots();
    });
    li.querySelector(`[data-del="${r.id}"]`).addEventListener("click", async () => {
      await api(`/api/roots/${r.id}`, { method: "DELETE" });
      await refreshRoots();
    });
    ul.appendChild(li);
  });
}

// Spokes
document.getElementById("toggle-add-spoke-btn").addEventListener("click", () => {
  document.getElementById("add-spoke-form").classList.toggle("hidden");
});

document.getElementById("add-spoke-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = document.getElementById("new-spoke-id").value.trim();
  const name = document.getElementById("new-spoke-name").value.trim();
  const kind = document.getElementById("new-spoke-kind").value;
  const target = document.getElementById("new-spoke-target").value.trim();
  let config_json = {};
  if (kind === "external_stdio") {
    const parts = target.split(/\s+/);
    config_json = { type: "stdio", command: parts[0], args: parts.slice(1), env: {} };
  } else {
    config_json = { type: "http", url: target };
  }
  await api("/api/spokes", {
    method: "POST",
    body: JSON.stringify({ id, name, kind, config_json, enabled: false }),
  });
  document.getElementById("add-spoke-form").reset();
  document.getElementById("add-spoke-form").classList.add("hidden");
  await refreshSpokes();
});

async function refreshSpokes() {
  const data = await api("/api/spokes");
  renderPatchbaySpokes(data.spokes);
  const list = document.getElementById("spokes-list");
  list.innerHTML = "";
  data.spokes.forEach((sp) => {
    const row = document.createElement("div");
    row.className = "spoke-strip";
    row.innerHTML = `
      <div class="spoke-meta">
        <span class="lamp ${sp.enabled ? "" : "paused"}"></span>
        <strong>${sp.name}</strong>
        <span class="status-pill">${sp.id} (${sp.kind})</span>
      </div>
      <div class="spoke-actions">
        <button class="btn ${sp.enabled ? "btn-primary" : "btn-quiet"}" data-toggle="${sp.id}">
          ${sp.enabled ? "ON" : "OFF"}
        </button>
        ${sp.kind !== "builtin" ? `<button class="btn btn-danger-outline" data-del="${sp.id}">Delete</button>` : ""}
      </div>
    `;
    row.querySelector(`[data-toggle="${sp.id}"]`).addEventListener("click", async () => {
      try {
        await api(`/api/spokes/${sp.id}`, {
          method: "PATCH",
          body: JSON.stringify({ enabled: !sp.enabled }),
        });
        await Promise.all([refreshSpokes(), refreshStatus()]);
      } catch (err) {
        alert(err.message);
      }
    });
    const delBtn = row.querySelector(`[data-del="${sp.id}"]`);
    if (delBtn) {
      delBtn.addEventListener("click", async () => {
        await api(`/api/spokes/${sp.id}`, { method: "DELETE" });
        await Promise.all([refreshSpokes(), refreshStatus()]);
      });
    }
    list.appendChild(row);
  });
}

// Profiles & Auth
async function refreshProfiles() {
  const data = await api("/api/profiles");
  const ul = document.getElementById("profiles-list");
  const pushSel = document.getElementById("push-profile-select");
  ul.innerHTML = "";
  pushSel.innerHTML = "";
  data.profiles.forEach((p) => {
    const li = document.createElement("li");
    li.innerHTML = `
      <span class="truncate"><strong>${p.name}</strong> — spokes: ${p.allowed_spokes.join(", ")}</span>
      <span class="badge">${p.allow_write ? "R/W" : "R/O"}</span>
    `;
    ul.appendChild(li);

    const opt = document.createElement("option");
    opt.value = p.id;
    opt.textContent = p.name;
    pushSel.appendChild(opt);
  });
}

async function refreshAuthOverview() {
  const data = await api("/api/auth/overview");

  const pkList = document.getElementById("passkey-list");
  pkList.innerHTML = "";
  data.passkeys.forEach((pk) => {
    const li = document.createElement("li");
    li.innerHTML = `<span class="truncate">${pk.label} (${pk.rp_id})</span><button class="btn btn-danger-outline">Delete</button>`;
    li.querySelector("button").addEventListener("click", async () => {
      await api(`/api/auth/passkey/${pk.id}`, { method: "DELETE" });
      await refreshAuthOverview();
    });
    pkList.appendChild(li);
  });

  const totpList = document.getElementById("totp-list");
  totpList.innerHTML = "";
  data.totp.forEach((t) => {
    const li = document.createElement("li");
    li.innerHTML = `<span>${t.label} (${t.confirmed ? "Active" : "Pending"})</span><button class="btn btn-danger-outline">Delete</button>`;
    li.querySelector("button").addEventListener("click", async () => {
      await api(`/api/auth/totp/${t.id}`, { method: "DELETE" });
      await refreshAuthOverview();
    });
    totpList.appendChild(li);
  });

  const sesList = document.getElementById("sessions-list");
  sesList.innerHTML = "";
  data.tokens.forEach((tok) => {
    const li = document.createElement("li");
    li.innerHTML = `<span class="truncate">${tok.client_name} (${tok.profile_id})</span><button class="btn btn-danger-outline">Revoke</button>`;
    li.querySelector("button").addEventListener("click", async () => {
      await api(`/api/auth/tokens/${tok.id}`, { method: "DELETE" });
      await Promise.all([refreshAuthOverview(), refreshStatus()]);
    });
    sesList.appendChild(li);
  });

  const cliList = document.getElementById("clients-list");
  cliList.innerHTML = "";
  data.clients.forEach((c) => {
    const li = document.createElement("li");
    li.innerHTML = `<span class="truncate">${c.client_name} [${c.source}]</span><button class="btn btn-quiet">Remove</button>`;
    li.querySelector("button").addEventListener("click", async () => {
      await api(`/api/auth/clients/${encodeURIComponent(c.client_id)}`, { method: "DELETE" });
      await refreshAuthOverview();
    });
    cliList.appendChild(li);
  });

  const banner = document.getElementById("push-alert-strip");
  if (data.pending_pushes.length > 0) {
    const p = data.pending_pushes[0];
    activePushId = p.id;
    banner.classList.remove("hidden");
    document.getElementById("push-badge").textContent = p.badge_label;
    document.getElementById("push-badge").className = `badge ${p.badge_verified ? "badge-verified" : "badge-denied"}`;
    document.getElementById("push-client-info").textContent = `${p.client_name} -> ${p.redirect_uri}`;
    document.getElementById("push-match-code").textContent = p.match_code;
  } else {
    activePushId = null;
    banner.classList.add("hidden");
  }
}

document.getElementById("enroll-passkey-btn").addEventListener("click", async () => {
  const res = await api("/api/auth/passkey/ticket", { method: "POST", body: JSON.stringify({}) });
  const box = document.getElementById("passkey-ticket-box");
  box.classList.remove("hidden");
  box.innerHTML = `Open within 30s: <a href="${res.enroll_url}" target="_blank" rel="noreferrer">${res.enroll_url}</a>`;
});

document.getElementById("setup-totp-btn").addEventListener("click", async () => {
  const res = await api("/api/auth/totp/setup", { method: "POST", body: JSON.stringify({}) });
  activeTotpSetupId = res.id;
  document.getElementById("totp-qr-img").src = res.qr_png_data_url;
  document.getElementById("totp-qr-box").classList.remove("hidden");
});

document.getElementById("confirm-totp-btn").addEventListener("click", async () => {
  if (!activeTotpSetupId) return;
  const code = document.getElementById("totp-code-input").value.trim();
  await api("/api/auth/totp/confirm", {
    method: "POST",
    body: JSON.stringify({ id: activeTotpSetupId, code }),
  });
  document.getElementById("totp-qr-box").classList.add("hidden");
  await refreshAuthOverview();
});

document.getElementById("push-approve-btn").addEventListener("click", async () => {
  if (!activePushId) return;
  await api(`/api/auth/push/${activePushId}/approve`, {
    method: "POST",
    body: JSON.stringify({
      profile_id: document.getElementById("push-profile-select").value,
      match_code: document.getElementById("push-code-input").value.trim(),
    }),
  });
  document.getElementById("push-code-input").value = "";
  await refreshAuthOverview();
});

document.getElementById("push-deny-btn").addEventListener("click", async () => {
  if (!activePushId) return;
  await api(`/api/auth/push/${activePushId}/deny`, { method: "POST" });
  await refreshAuthOverview();
});

// Audit table + SSE
function prependAuditRow(ev) {
  const tbody = document.getElementById("audit-tbody");
  const tr = document.createElement("tr");
  tr.innerHTML = `
    <td>${ev.timestamp.slice(11, 19)}</td>
    <td>${ev.spoke}</td>
    <td><code>${ev.tool}</code></td>
    <td><span class="badge ${ev.status === "denied" ? "badge-denied" : ""}">${ev.status}</span></td>
    <td>${ev.latency_ms} ms</td>
    <td class="audit-detail-cell" title="${ev.detail}">${ev.detail}</td>
  `;
  tr.querySelector(".audit-detail-cell").addEventListener("click", (e) => {
    e.currentTarget.classList.toggle("expanded");
  });
  tbody.prepend(tr);
  while (tbody.children.length > 200) {
    tbody.removeChild(tbody.lastChild);
  }
}

async function refreshAuditHistory() {
  const data = await api("/api/audit?limit=100");
  const tbody = document.getElementById("audit-tbody");
  tbody.innerHTML = "";
  data.logs.slice().reverse().forEach(prependAuditRow);
}

document.getElementById("refresh-audit-btn").addEventListener("click", refreshAuditHistory);

function startAuditStream() {
  const es = new EventSource(`/api/audit/stream?csrf=${encodeURIComponent(CSRF)}`);
  es.addEventListener("audit", (msg) => {
    const ev = JSON.parse(msg.data);
    prependAuditRow(ev);
    triggerSignalPulse();
  });
}

(async function init() {
  await Promise.all([
    refreshStatus(),
    loadMounts(),
    refreshRoots(),
    refreshSpokes(),
    refreshProfiles(),
    refreshAuthOverview(),
    refreshAuditHistory(),
  ]);
  startAuditStream();
  setInterval(() => {
    refreshStatus().catch(() => {});
    refreshAuthOverview().catch(() => {});
  }, 4000);
})();
