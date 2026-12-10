const CSRF = document.querySelector('meta[name="rigport-csrf"]')?.content || "";

const VIEW_META = {
  overview: {
    title: "Overview",
    subtitle: "Gateway topology, setup readiness, and live system telemetry",
  },
  ingress: {
    title: "Ingress & Auth",
    subtitle: "Configure your public HTTPS tunnel and hardware authentication factors",
  },
  folders: {
    title: "Allowed Folders",
    subtitle: "Grant sandboxed cap-std access to approved project or vault directories",
  },
  spokes: {
    title: "Spokes & Tools",
    subtitle: "Toggle built-in capabilities and lazy-loaded external MCP servers",
  },
  profiles: {
    title: "Profiles & Sessions",
    subtitle: "Manage least-privilege permission profiles and connected OAuth sessions",
  },
  audit: {
    title: "Live Audit Log",
    subtitle: "Real-time stream of tool executions, latencies, and blocked access attempts",
  },
};

const state = {
  activeView: "overview",
  killSwitch: false,
  activeIngressMode: "localhost_only",
  selectedIngressMode: "localhost_only",
  currentBrowsePath: "",
  browseFolders: [],
  rootsCount: 0,
  hasAuthFactor: false,
  activeTotpSetupId: null,
  activePushId: null,
  profiles: [],
  auditLogs: [],
  auditStatusFilter: "all",
  auditSearch: "",
  expandedSpokes: new Set(),
};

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

function toast(msg, isError = false) {
  const box = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${isError ? "error" : ""}`;
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), 3200);
}

function fmtBytes(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function fmtUptime(secs) {
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m`;
  return `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m`;
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

// ---- Theme Toggle ----
function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("rigport-theme", theme);
  const isLight = theme === "light";
  document.getElementById("theme-icon-sun").classList.toggle("hidden", isLight);
  document.getElementById("theme-icon-moon").classList.toggle("hidden", !isLight);
  document.getElementById("theme-label").textContent = isLight ? "Dark mode" : "Light mode";
}

applyTheme(localStorage.getItem("rigport-theme") || "dark");
document.getElementById("theme-toggle-btn").addEventListener("click", () => {
  const cur = document.documentElement.getAttribute("data-theme");
  applyTheme(cur === "dark" ? "light" : "dark");
});

// ---- Navigation & Mobile Drawer ----
function switchView(view) {
  if (!VIEW_META[view]) return;
  state.activeView = view;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    const active = btn.dataset.view === view;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".view-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `view-${view}`);
  });
  document.getElementById("view-title").textContent = VIEW_META[view].title;
  document.getElementById("view-subtitle").textContent = VIEW_META[view].subtitle;
  closeMobileSidebar();
}

function closeMobileSidebar() {
  document.getElementById("sidebar").classList.remove("open");
  document.getElementById("sidebar-backdrop").classList.add("hidden");
}

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});
document.getElementById("mobile-menu-btn").addEventListener("click", () => {
  document.getElementById("sidebar").classList.add("open");
  document.getElementById("sidebar-backdrop").classList.remove("hidden");
});
document.getElementById("sidebar-backdrop").addEventListener("click", closeMobileSidebar);
document.getElementById("overview-view-audit-btn").addEventListener("click", () => switchView("audit"));

document.querySelectorAll(".arch-node[data-jump]").forEach((node) => {
  node.addEventListener("click", () => switchView(node.dataset.jump));
  node.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      switchView(node.dataset.jump);
    }
  });
});

// ---- Topbar Actions ----
document.getElementById("copy-mcp-btn").addEventListener("click", async () => {
  const url = document.getElementById("mcp-url-display").textContent;
  await navigator.clipboard.writeText(url);
  toast("Copied MCP URL to clipboard");
});

document.getElementById("client-guide-btn").addEventListener("click", () => {
  document.getElementById("client-guide-modal").classList.remove("hidden");
});
document.getElementById("close-guide-btn").addEventListener("click", () => {
  document.getElementById("client-guide-modal").classList.add("hidden");
});

document.getElementById("kill-switch-btn").addEventListener("click", async () => {
  try {
    await api("/api/kill-switch", {
      method: "POST",
      body: JSON.stringify({ paused: !state.killSwitch, revoke_all: false }),
    });
    await refreshStatus();
    toast(state.killSwitch ? "MCP Hub paused" : "MCP Hub armed");
  } catch (e) {
    toast(e.message, true);
  }
});

const revokePopover = document.getElementById("revoke-confirm-popover");
document.getElementById("revoke-all-trigger").addEventListener("click", () => {
  revokePopover.classList.toggle("hidden");
});
document.getElementById("revoke-cancel-btn").addEventListener("click", () => {
  revokePopover.classList.add("hidden");
});
document.getElementById("revoke-confirm-btn").addEventListener("click", async () => {
  try {
    await api("/api/kill-switch", {
      method: "POST",
      body: JSON.stringify({ paused: true, revoke_all: true }),
    });
    revokePopover.classList.add("hidden");
    await Promise.all([refreshStatus(), refreshAuthOverview()]);
    toast("All OAuth sessions revoked and Hub paused");
  } catch (e) {
    toast(e.message, true);
  }
});

// ---- Status & Readiness ----
async function refreshStatus() {
  const s = await api("/api/status");
  state.killSwitch = !!s.kill_switch;
  state.activeIngressMode = s.mode;

  const badge = document.getElementById("sidebar-status-badge");
  badge.classList.toggle("armed", !state.killSwitch);
  badge.classList.toggle("paused", state.killSwitch);
  document.getElementById("sidebar-status-text").textContent = state.killSwitch ? "Paused" : "Armed";

  const modeLabel = {
    localhost_only: "Localhost",
    tailscale_funnel: "Tailscale",
    cloudflared_quick: "Cloudflare",
    custom_domain: "Custom HTTPS",
  }[s.mode] || s.mode;
  document.getElementById("sidebar-mode-chip").textContent = modeLabel;
  const health = `RSS ${fmtBytes(s.rss_bytes)} · Up ${fmtUptime(s.uptime_secs)}`;
  const healthPill = document.getElementById("sidebar-health-pill");
  healthPill.textContent = health;
  healthPill.title = `${health} · RP: ${s.rp_id}`;

  const mcpDisplay = document.getElementById("mcp-url-display");
  mcpDisplay.textContent = s.mcp_url;
  mcpDisplay.title = s.mcp_url;
  const killBtn = document.getElementById("kill-switch-btn");
  killBtn.textContent = state.killSwitch ? "Resume Hub" : "Pause Hub";
  killBtn.classList.toggle("armed", state.killSwitch);

  document.getElementById("nav-spokes-count").textContent = `${s.active_spokes}/${s.total_spokes}`;
  document.getElementById("nav-sessions-count").textContent = String(s.active_tokens);
  document.getElementById("stat-sessions").textContent = String(s.active_tokens);
  document.getElementById("stat-spokes").textContent = `${s.active_spokes} / ${s.total_spokes}`;

  document.getElementById("svg-ingress-mode").textContent = modeLabel;
  const ingressHost = s.base_url.replace(/^https?:\/\//, "");
  const hostEl = document.getElementById("svg-ingress-host");
  hostEl.textContent =
    ingressHost.length > 23 ? `${ingressHost.slice(0, 22)}…` : ingressHost;
  const hostTip = document.createElementNS("http://www.w3.org/2000/svg", "title");
  hostTip.textContent = s.base_url;
  hostEl.appendChild(hostTip);
  document.getElementById("svg-token-count").textContent = `${s.active_tokens} active sessions`;
  document.getElementById("svg-hub-state").textContent = state.killSwitch ? "Paused" : "Armed";
  document.getElementById("svg-hub-lamp").classList.toggle("kill", state.killSwitch);
  document.getElementById("svg-rss-readout").textContent = `RSS ${fmtBytes(s.rss_bytes)}`;

  syncIngressCards();
  renderReadiness();
}

function renderReadiness() {
  const hasRoot = state.rootsCount > 0;
  const hasAuth = state.hasAuthFactor;
  const hasPublicIngress = state.activeIngressMode !== "localhost_only";
  const banner = document.getElementById("readiness-banner");

  if (hasRoot && hasAuth && hasPublicIngress) {
    banner.classList.add("hidden");
    return;
  }
  banner.classList.remove("hidden");

  const steps = [
    { done: hasRoot, label: "1. Add an Allowed Folder", view: "folders" },
    { done: hasAuth, label: "2. Enroll Passkey or TOTP", view: "ingress" },
    { done: hasPublicIngress, label: "3. Enable HTTPS Ingress", view: "ingress" },
  ];
  const container = document.getElementById("readiness-steps");
  container.innerHTML = "";
  steps.forEach((st) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `readiness-step ${st.done ? "done" : ""}`;
    btn.textContent = `${st.done ? "✓" : "○"} ${st.label}`;
    btn.addEventListener("click", () => switchView(st.view));
    container.appendChild(btn);
  });
}

// ---- Ingress Radio Cards ----
function syncIngressCards() {
  const cards = document.querySelectorAll("#ingress-radio-list .radio-card");
  cards.forEach((card) => {
    const mode = card.dataset.mode;
    const radio = card.querySelector("input[type='radio']");
    const selected = mode === state.selectedIngressMode;
    radio.checked = selected;
    card.classList.toggle("selected", selected);
  });
  document
    .getElementById("custom-domain-fields")
    .classList.toggle("hidden", state.selectedIngressMode !== "custom_domain");
  const dirty =
    state.selectedIngressMode !== state.activeIngressMode ||
    state.selectedIngressMode === "custom_domain";
  document.getElementById("save-ingress-btn").disabled = !dirty;
}

document.querySelectorAll("#ingress-radio-list .radio-card").forEach((card) => {
  card.addEventListener("click", () => {
    state.selectedIngressMode = card.dataset.mode;
    syncIngressCards();
  });
});

document.getElementById("save-ingress-btn").addEventListener("click", async () => {
  try {
    await api("/api/ingress", {
      method: "POST",
      body: JSON.stringify({
        mode: state.selectedIngressMode,
        public_url: document.getElementById("custom-url-input").value || null,
        cloudflared_token: document.getElementById("cf-token-input").value || null,
      }),
    });
    await refreshStatus();
    toast("Ingress mode updated");
  } catch (e) {
    toast(e.message, true);
  }
});

// ---- Folder Explorer & Roots ----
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

document.getElementById("mount-select").addEventListener("change", (e) => browsePath(e.target.value));
document.getElementById("folder-search-input").addEventListener("input", renderFolderList);
document.getElementById("show-dotfiles-toggle").addEventListener("change", renderFolderList);

async function browsePath(path) {
  try {
    const data = await api(`/api/fs/browse?path=${encodeURIComponent(path)}`);
    state.currentBrowsePath = data.path;
    state.browseFolders = data.folders;
    renderBreadcrumbs(data.path);
    renderFolderList();
  } catch (e) {
    toast(e.message, true);
  }
}

function cleanDisplayPath(p) {
  return typeof p === "string" ? p.replace(/^\\\\\?\\([A-Za-z]:\\)/, "$1") : "";
}

function renderBreadcrumbs(fullPath) {
  const container = document.getElementById("browse-breadcrumbs");
  container.innerHTML = "";
  const cleaned = cleanDisplayPath(fullPath);
  const isWin = /^[A-Za-z]:\\/.test(cleaned);
  const sep = isWin ? "\\" : "/";
  const parts = cleaned.split(sep).filter(Boolean);

  if (!isWin) {
    const rootBtn = document.createElement("button");
    rootBtn.type = "button";
    rootBtn.className = "crumb-btn";
    rootBtn.textContent = "/";
    rootBtn.addEventListener("click", () => browsePath("/"));
    container.appendChild(rootBtn);
  }

  let acc = isWin ? "" : "";
  parts.forEach((part, idx) => {
    if (isWin && idx === 0) acc = `${part}\\`;
    else acc = isWin ? `${acc}${acc.endsWith("\\") ? "" : "\\"}${part}` : `${acc}/${part}`;

    const target = acc;
    if (idx > 0 || !isWin) {
      const slash = document.createElement("span");
      slash.className = "muted";
      slash.textContent = "/";
      if (idx > 0) container.appendChild(slash);
    }
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "crumb-btn";
    btn.textContent = part;
    btn.addEventListener("click", () => browsePath(target));
    container.appendChild(btn);
  });
}

function renderFolderList() {
  const query = document.getElementById("folder-search-input").value.trim().toLowerCase();
  const showDot = document.getElementById("show-dotfiles-toggle").checked;
  const ul = document.getElementById("folder-tree-list");
  ul.innerHTML = "";

  const filtered = state.browseFolders.filter((f) => {
    if (!showDot && f.name.startsWith(".")) return false;
    if (query && !f.name.toLowerCase().includes(query)) return false;
    return true;
  });

  if (filtered.length === 0) {
    ul.innerHTML = `<li class="empty-state"><p>No matching subdirectories here.</p></li>`;
    return;
  }

  filtered.forEach((f) => {
    const li = document.createElement("li");
    li.className = "folder-row";

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `folder-btn ${f.denied ? "denied" : ""}`;
    btn.title = f.path;
    btn.innerHTML = `
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
      <span class="truncate">${escapeHtml(f.name)}</span>
    `;
    btn.addEventListener("click", () => browsePath(f.path));
    li.appendChild(btn);

    const actions = document.createElement("div");
    actions.className = "folder-actions";
    if (f.denied) {
      const badge = document.createElement("span");
      badge.className = "pill pill-danger";
      badge.textContent = "System Protected";
      badge.title = f.deny_reason || "Blocked by immutable denylist";

      const overrideBtn = document.createElement("button");
      overrideBtn.type = "button";
      overrideBtn.className = "btn btn-ghost btn-sm";
      overrideBtn.textContent = "Override R/O";
      overrideBtn.title = "Allow read-only access (keeps RigPort data dir protected)";
      overrideBtn.addEventListener("click", () => addRoot(f.name, f.path, true, true));

      actions.append(badge, overrideBtn);
    } else {
      const roBtn = document.createElement("button");
      roBtn.type = "button";
      roBtn.className = "btn btn-secondary btn-sm";
      roBtn.textContent = "Allow R/O";
      roBtn.addEventListener("click", () => addRoot(f.name, f.path, true));

      const rwBtn = document.createElement("button");
      rwBtn.type = "button";
      rwBtn.className = "btn btn-ghost btn-sm";
      rwBtn.textContent = "R/W";
      rwBtn.addEventListener("click", () => addRoot(f.name, f.path, false));

      actions.append(roBtn, rwBtn);
    }
    li.appendChild(actions);
    ul.appendChild(li);
  });
}

async function addRoot(alias, path, readOnly, allowOverride = false) {
  try {
    await api("/api/roots", {
      method: "POST",
      body: JSON.stringify({ alias, path, read_only: readOnly, allow_override: allowOverride }),
    });
    await refreshRoots();
    toast(`Added "${alias}" (${readOnly ? "Read-Only" : "Read & Write"})`);
  } catch (e) {
    toast(e.message, true);
  }
}

async function refreshRoots() {
  const data = await api("/api/roots");
  state.rootsCount = data.roots.length;
  document.getElementById("nav-roots-count").textContent = String(state.rootsCount);
  document.getElementById("stat-roots").textContent = String(state.rootsCount);
  document.getElementById("roots-empty-state").classList.toggle("hidden", state.rootsCount > 0);
  renderReadiness();

  const ul = document.getElementById("roots-list");
  ul.innerHTML = "";
  data.roots.forEach((r) => {
    const cleanPath = cleanDisplayPath(r.path);
    const li = document.createElement("li");
    li.innerHTML = `
      <div style="min-width:0;flex:1;">
        <div class="truncate"><strong>${escapeHtml(r.alias)}</strong></div>
        <div class="mono muted truncate" title="${escapeHtml(cleanPath)}">${escapeHtml(cleanPath)}</div>
      </div>
      <div class="folder-actions">
        <button class="btn btn-secondary btn-sm" data-ro>${r.read_only ? "Read-Only" : "Read & Write"}</button>
        <button class="btn btn-danger-ghost btn-sm" data-del>Remove</button>
      </div>
    `;
    li.querySelector("[data-ro]").addEventListener("click", async () => {
      await api(`/api/roots/${r.id}`, {
        method: "PATCH",
        body: JSON.stringify({ read_only: !r.read_only }),
      });
      await refreshRoots();
    });
    li.querySelector("[data-del]").addEventListener("click", async () => {
      await api(`/api/roots/${r.id}`, { method: "DELETE" });
      await refreshRoots();
      toast(`Removed "${r.alias}"`);
    });
    ul.appendChild(li);
  });
}

// ---- Spokes & Tools ----
function renderPatchbaySpokes(spokes) {
  const group = document.getElementById("svg-spokes-group");
  const lines = document.getElementById("bus-spoke-lines");
  group.innerHTML = "";
  lines.innerHTML = "";

  spokes.slice(0, 4).forEach((sp, idx) => {
    const y = idx * 45;
    const line = document.createElementNS("http://www.w3.org/2000/svg", "path");
    line.setAttribute("d", `M 720 100 C 740 100, 740 ${y + 34}, 760 ${y + 34}`);
    line.setAttribute("class", `bus-line ${sp.enabled ? "active" : ""}`);
    lines.appendChild(line);

    const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
    g.setAttribute("class", "arch-node");
    g.setAttribute("transform", `translate(0, ${y})`);
    g.setAttribute("role", "button");
    g.setAttribute("tabindex", "0");
    g.innerHTML = `
      <rect width="125" height="36" rx="6" />
      <circle class="node-lamp ${sp.enabled ? "" : "off"}" cx="14" cy="18" r="3.5" />
      <text x="26" y="22" class="node-title">${escapeHtml(sp.id)}</text>
    `;
    g.addEventListener("click", () => switchView("spokes"));
    group.appendChild(g);
  });
}

async function saveDevCommands(prevCfg, extraBinaries) {
  try {
    await api("/api/spokes/dev", {
      method: "PATCH",
      body: JSON.stringify({
        config_json: { ...prevCfg, extra_binaries: extraBinaries },
      }),
    });
    state.expandedSpokes.add("dev");
    await refreshSpokes();
    toast("Updated allowed dev_exec commands");
  } catch (err) {
    toast(err.message, true);
  }
}

document.getElementById("toggle-add-spoke-btn").addEventListener("click", () => {
  document.getElementById("add-spoke-form").classList.toggle("hidden");
});
document.getElementById("cancel-add-spoke-btn").addEventListener("click", () => {
  document.getElementById("add-spoke-form").classList.add("hidden");
});

document.getElementById("add-spoke-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = document.getElementById("new-spoke-id").value.trim();
  const name = document.getElementById("new-spoke-name").value.trim();
  const kind = document.getElementById("new-spoke-kind").value;
  const target = document.getElementById("new-spoke-target").value.trim();
  const config_json =
    kind === "external_stdio"
      ? { type: "stdio", command: target.split(/\s+/)[0], args: target.split(/\s+/).slice(1), env: {} }
      : { type: "http", url: target };

  try {
    await api("/api/spokes", {
      method: "POST",
      body: JSON.stringify({ id, name, kind, config_json, enabled: false }),
    });
    document.getElementById("add-spoke-form").reset();
    document.getElementById("add-spoke-form").classList.add("hidden");
    await Promise.all([refreshSpokes(), refreshStatus()]);
    toast(`Registered spoke "${id}"`);
  } catch (err) {
    toast(err.message, true);
  }
});

async function refreshSpokes() {
  const data = await api("/api/spokes");
  renderPatchbaySpokes(data.spokes);

  const list = document.getElementById("spokes-list");
  list.innerHTML = "";
  data.spokes.forEach((sp) => {
    const tools = sp.tools || [];
    const expanded = state.expandedSpokes.has(sp.id);
    const kindLabel = sp.kind === "builtin" ? "Built-in" : sp.kind === "external_stdio" ? "Stdio" : "HTTP";

    const card = document.createElement("div");
    card.className = "spoke-card";
    card.innerHTML = `
      <div class="spoke-row">
        <div class="spoke-info">
          <strong>${escapeHtml(sp.name)}</strong>
          <span class="pill">${kindLabel}</span>
          <span class="pill">${tools.length} tools</span>
        </div>
        <div class="spoke-controls">
          <button class="btn btn-ghost btn-sm" data-expand type="button">${expanded ? "Hide Tools" : "View Tools"}</button>
          <button class="switch" role="switch" aria-checked="${sp.enabled}" aria-label="Toggle ${escapeHtml(sp.name)}" data-toggle type="button"></button>
          ${sp.kind !== "builtin" ? `<button class="btn btn-danger-ghost btn-sm" data-del type="button" title="Delete spoke">Delete</button>` : ""}
        </div>
      </div>
      <div class="tools-accordion ${expanded ? "" : "hidden"}" data-tools-box></div>
    `;

    const toolsBox = card.querySelector("[data-tools-box]");
    if (tools.length === 0) {
      toolsBox.innerHTML = `<p class="muted" style="margin:0;">Enable this external spoke to discover its tools.</p>`;
    } else {
      tools.forEach((t) => {
        const chip = document.createElement("div");
        chip.className = "tool-chip-card";
        chip.innerHTML = `
          <div class="tool-chip-head">
            <code class="mono">${escapeHtml(t.name)}</code>
            <span class="pill ${t.read_only ? "pill-success" : t.destructive ? "pill-danger" : "pill-warn"}">
              ${t.read_only ? "Read-Only" : t.destructive ? "Destructive" : "Write"}
            </span>
          </div>
          <p>${escapeHtml(t.description)}</p>
        `;
        toolsBox.appendChild(chip);
      });
    }

    if (sp.id === "dev") {
      const cfg = sp.config_json && typeof sp.config_json === "object" ? sp.config_json : {};
      const customCmds = Array.isArray(cfg.extra_binaries) ? [...cfg.extra_binaries] : [];
      const builtinCmds = Array.isArray(sp.builtin_commands) ? sp.builtin_commands : [];

      const cmdSection = document.createElement("div");
      cmdSection.className = "tool-chip-card";
      cmdSection.style.gridColumn = "1 / -1";
      cmdSection.innerHTML = `
        <div class="tool-chip-head" style="margin-bottom:8px;">
          <strong>Allowed Commands (dev_exec)</strong>
          <span class="pill">${builtinCmds.length} built-in · ${customCmds.length} custom</span>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;" data-cmd-list></div>
        <form style="display:flex;gap:8px;align-items:center;" data-cmd-form>
          <input type="text" placeholder="Add custom command (e.g. vercel, docker, bun)" style="flex:1;min-width:0;" data-cmd-input />
          <button class="btn btn-secondary btn-sm" type="submit">Add Command</button>
        </form>
      `;

      const cmdList = cmdSection.querySelector("[data-cmd-list]");
      builtinCmds.forEach((cmd) => {
        const pill = document.createElement("span");
        pill.className = "pill mono";
        pill.textContent = cmd;
        cmdList.appendChild(pill);
      });
      customCmds.forEach((cmd) => {
        const pill = document.createElement("span");
        pill.className = "pill pill-success mono";
        pill.style.display = "inline-flex";
        pill.style.alignItems = "center";
        pill.style.gap = "5px";
        pill.innerHTML = `<span>${escapeHtml(cmd)}</span><button type="button" aria-label="Remove ${escapeHtml(cmd)}" style="background:none;border:0;color:inherit;cursor:pointer;padding:0;line-height:1;font-weight:700;">×</button>`;
        pill.querySelector("button").addEventListener("click", async () => {
          const next = customCmds.filter((c) => c !== cmd);
          await saveDevCommands(cfg, next);
        });
        cmdList.appendChild(pill);
      });

      cmdSection.querySelector("[data-cmd-form]").addEventListener("submit", async (e) => {
        e.preventDefault();
        const input = cmdSection.querySelector("[data-cmd-input]");
        const val = input.value.trim();
        if (!val) return;
        if (val.includes("/") || val.includes("\\") || /\s/.test(val)) {
          toast("Enter a bare binary name without spaces or slashes", true);
          return;
        }
        if (builtinCmds.includes(val) || customCmds.some((c) => c.toLowerCase() === val.toLowerCase())) {
          toast(`"${val}" is already allowed`);
          return;
        }
        await saveDevCommands(cfg, [...customCmds, val]);
      });

      toolsBox.appendChild(cmdSection);
    }

    card.querySelector("[data-expand]").addEventListener("click", () => {
      if (state.expandedSpokes.has(sp.id)) state.expandedSpokes.delete(sp.id);
      else state.expandedSpokes.add(sp.id);
      refreshSpokes();
    });

    card.querySelector("[data-toggle]").addEventListener("click", async () => {
      try {
        await api(`/api/spokes/${sp.id}`, {
          method: "PATCH",
          body: JSON.stringify({ enabled: !sp.enabled }),
        });
        await Promise.all([refreshSpokes(), refreshStatus()]);
        toast(`${sp.name} ${sp.enabled ? "disabled" : "enabled"}`);
      } catch (err) {
        toast(err.message, true);
      }
    });

    const delBtn = card.querySelector("[data-del]");
    if (delBtn) {
      delBtn.addEventListener("click", async () => {
        if (!confirm(`Delete external spoke "${sp.name}"?`)) return;
        await api(`/api/spokes/${sp.id}`, { method: "DELETE" });
        await Promise.all([refreshSpokes(), refreshStatus()]);
        toast(`Deleted spoke "${sp.name}"`);
      });
    }

    list.appendChild(card);
  });
}

// ---- Profiles & Auth ----
async function refreshProfiles() {
  const data = await api("/api/profiles");
  state.profiles = data.profiles;

  const container = document.getElementById("profiles-list");
  const pushSel = document.getElementById("push-profile-select");
  container.innerHTML = "";
  pushSel.innerHTML = "";

  data.profiles.forEach((p) => {
    const card = document.createElement("div");
    card.className = "profile-card";
    card.innerHTML = `
      <div class="profile-card-top">
        <strong>${escapeHtml(p.name)}</strong>
        <div class="folder-actions">
          <span class="pill ${p.allow_write ? "pill-warn" : "pill-success"}">${p.allow_write ? "Read & Write" : "Read-Only"}</span>
          <button class="btn btn-ghost btn-sm" data-edit type="button">Edit</button>
        </div>
      </div>
      <div class="muted">${escapeHtml(p.description || "No description")}</div>
      <div class="profile-pills">
        <span class="pill">Spokes: ${escapeHtml(p.allowed_spokes.join(", "))}</span>
        <span class="pill">Roots: ${escapeHtml(p.allowed_root_ids.join(", "))}</span>
      </div>
    `;
    card.querySelector("[data-edit]").addEventListener("click", () => openProfileDrawer(p));
    container.appendChild(card);

    const opt = document.createElement("option");
    opt.value = p.id;
    opt.textContent = p.name;
    pushSel.appendChild(opt);
  });
}

function openProfileDrawer(profile = null) {
  document.getElementById("profile-drawer-title").textContent = profile ? "Edit Permission Profile" : "New Permission Profile";
  document.getElementById("pf-id").value = profile ? profile.id : "";
  document.getElementById("pf-name").value = profile ? profile.name : "";
  document.getElementById("pf-desc").value = profile ? profile.description : "";
  document.getElementById("pf-spokes").value = profile ? profile.allowed_spokes.join(",") : "fs,sys";
  document.getElementById("pf-tools").value = profile ? profile.allowed_tools.join(",") : "*";
  document.getElementById("pf-roots").value = profile ? profile.allowed_root_ids.join(",") : "*";
  document.getElementById("pf-allow-write").checked = profile ? !!profile.allow_write : false;
  document.getElementById("pf-allow-unsafe").checked = profile ? !!profile.allow_unsafe_dev_flags : false;
  document.getElementById("profile-drawer-backdrop").classList.remove("hidden");
}

document.getElementById("new-profile-btn").addEventListener("click", () => openProfileDrawer(null));
document.getElementById("close-profile-drawer-btn").addEventListener("click", () => {
  document.getElementById("profile-drawer-backdrop").classList.add("hidden");
});

document.getElementById("profile-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = document.getElementById("pf-id").value.trim();
  const splitCsv = (v) => v.split(",").map((s) => s.trim()).filter(Boolean);
  const payload = {
    name: document.getElementById("pf-name").value.trim(),
    description: document.getElementById("pf-desc").value.trim(),
    allowed_spokes: splitCsv(document.getElementById("pf-spokes").value),
    allowed_tools: splitCsv(document.getElementById("pf-tools").value),
    allowed_root_ids: splitCsv(document.getElementById("pf-roots").value),
    allow_write: document.getElementById("pf-allow-write").checked,
    allow_unsafe_dev_flags: document.getElementById("pf-allow-unsafe").checked,
  };
  try {
    if (id) {
      await api(`/api/profiles/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(payload) });
    } else {
      await api("/api/profiles", { method: "POST", body: JSON.stringify(payload) });
    }
    document.getElementById("profile-drawer-backdrop").classList.add("hidden");
    await refreshProfiles();
    toast("Permission profile saved");
  } catch (err) {
    toast(err.message, true);
  }
});

async function refreshAuthOverview() {
  const data = await api("/api/auth/overview");
  const confirmedTotp = data.totp.some((t) => t.confirmed);
  state.hasAuthFactor = data.passkeys.length > 0 || confirmedTotp;
  document.getElementById("nav-auth-warn").classList.toggle("hidden", state.hasAuthFactor);

  const pkBadge = document.getElementById("passkey-status-badge");
  pkBadge.textContent = data.passkeys.length ? `${data.passkeys.length} Active` : "0 Enrolled";
  pkBadge.className = `pill ${data.passkeys.length ? "pill-success" : "pill-warn"}`;

  const totpBadge = document.getElementById("totp-status-badge");
  totpBadge.textContent = confirmedTotp ? "Configured" : "Not Configured";
  totpBadge.className = `pill ${confirmedTotp ? "pill-success" : ""}`;
  renderReadiness();

  const pkList = document.getElementById("passkey-list");
  pkList.innerHTML = "";
  data.passkeys.forEach((pk) => {
    const li = document.createElement("li");
    li.innerHTML = `
      <span class="truncate"><strong>${escapeHtml(pk.label)}</strong> · <span class="mono muted">${escapeHtml(pk.rp_id)}</span></span>
      <button class="btn btn-danger-ghost btn-sm" type="button">Delete</button>
    `;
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
    li.innerHTML = `
      <span>${escapeHtml(t.label)} <span class="pill ${t.confirmed ? "pill-success" : "pill-warn"}">${t.confirmed ? "Active" : "Pending"}</span></span>
      <button class="btn btn-danger-ghost btn-sm" type="button">Delete</button>
    `;
    li.querySelector("button").addEventListener("click", async () => {
      await api(`/api/auth/totp/${t.id}`, { method: "DELETE" });
      await refreshAuthOverview();
    });
    totpList.appendChild(li);
  });

  document.getElementById("sessions-empty-state").classList.toggle("hidden", data.tokens.length > 0);
  const sesList = document.getElementById("sessions-list");
  sesList.innerHTML = "";
  data.tokens.forEach((tok) => {
    const li = document.createElement("li");
    li.innerHTML = `
      <span class="truncate"><strong>${escapeHtml(tok.client_name)}</strong> · <span class="mono muted">${escapeHtml(tok.profile_id)}</span></span>
      <button class="btn btn-danger-ghost btn-sm" type="button">Revoke</button>
    `;
    li.querySelector("button").addEventListener("click", async () => {
      await api(`/api/auth/tokens/${tok.id}`, { method: "DELETE" });
      await Promise.all([refreshAuthOverview(), refreshStatus()]);
      toast("Session revoked");
    });
    sesList.appendChild(li);
  });

  const cliList = document.getElementById("clients-list");
  cliList.innerHTML = "";
  data.clients.forEach((c) => {
    const li = document.createElement("li");
    li.innerHTML = `
      <span class="truncate">${escapeHtml(c.client_name)} <span class="pill">${escapeHtml(c.source.toUpperCase())}</span></span>
      <button class="btn btn-ghost btn-sm" type="button">Remove</button>
    `;
    li.querySelector("button").addEventListener("click", async () => {
      await api(`/api/auth/clients/${encodeURIComponent(c.client_id)}`, { method: "DELETE" });
      await refreshAuthOverview();
    });
    cliList.appendChild(li);
  });

  const banner = document.getElementById("push-alert-strip");
  if (data.pending_pushes.length > 0) {
    const p = data.pending_pushes[0];
    state.activePushId = p.id;
    banner.classList.remove("hidden");
    const badge = document.getElementById("push-badge");
    badge.textContent = p.badge_label;
    badge.className = `pill ${p.badge_verified ? "pill-success" : "pill-warn"}`;
    document.getElementById("push-client-info").textContent = `${p.client_name} -> ${p.redirect_uri}`;
    document.getElementById("push-match-code").textContent = p.match_code;
  } else {
    state.activePushId = null;
    banner.classList.add("hidden");
  }
}

document.getElementById("enroll-passkey-btn").addEventListener("click", async () => {
  try {
    const res = await api("/api/auth/passkey/ticket", { method: "POST", body: JSON.stringify({}) });
    const box = document.getElementById("passkey-ticket-box");
    box.classList.remove("hidden");
    box.innerHTML = `Open within 30s on active origin: <a href="${escapeHtml(res.enroll_url)}" target="_blank" rel="noreferrer">${escapeHtml(res.enroll_url)}</a>`;
  } catch (e) {
    toast(e.message, true);
  }
});

document.getElementById("setup-totp-btn").addEventListener("click", async () => {
  try {
    const res = await api("/api/auth/totp/setup", { method: "POST", body: JSON.stringify({}) });
    state.activeTotpSetupId = res.id;
    document.getElementById("totp-qr-img").src = res.qr_png_data_url;
    document.getElementById("totp-modal").classList.remove("hidden");
  } catch (e) {
    toast(e.message, true);
  }
});

document.getElementById("close-totp-btn").addEventListener("click", () => {
  document.getElementById("totp-modal").classList.add("hidden");
});

document.getElementById("confirm-totp-btn").addEventListener("click", async () => {
  if (!state.activeTotpSetupId) return;
  try {
    const code = document.getElementById("totp-code-input").value.trim();
    await api("/api/auth/totp/confirm", {
      method: "POST",
      body: JSON.stringify({ id: state.activeTotpSetupId, code }),
    });
    document.getElementById("totp-modal").classList.add("hidden");
    document.getElementById("totp-code-input").value = "";
    await refreshAuthOverview();
    toast("TOTP authenticator activated");
  } catch (e) {
    toast(e.message, true);
  }
});

document.getElementById("push-approve-btn").addEventListener("click", async () => {
  if (!state.activePushId) return;
  try {
    await api(`/api/auth/push/${state.activePushId}/approve`, {
      method: "POST",
      body: JSON.stringify({
        profile_id: document.getElementById("push-profile-select").value,
        match_code: document.getElementById("push-code-input").value.trim(),
      }),
    });
    document.getElementById("push-code-input").value = "";
    await refreshAuthOverview();
    toast("Authorization approved");
  } catch (e) {
    toast(e.message, true);
  }
});

document.getElementById("push-deny-btn").addEventListener("click", async () => {
  if (!state.activePushId) return;
  await api(`/api/auth/push/${state.activePushId}/deny`, { method: "POST" });
  await refreshAuthOverview();
});

// ---- Live Audit Log & Overview Feed ----
function renderAuditViews() {
  const tbody = document.getElementById("audit-tbody");
  tbody.innerHTML = "";

  const filtered = state.auditLogs.filter((ev) => {
    if (state.auditStatusFilter !== "all" && ev.status !== state.auditStatusFilter) return false;
    if (state.auditSearch) {
      const q = state.auditSearch;
      const hay = `${ev.spoke} ${ev.tool} ${ev.detail}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  document.getElementById("audit-empty-state").classList.toggle("hidden", filtered.length > 0);
  filtered.slice(0, 200).forEach((ev) => {
    const tr = document.createElement("tr");
    const pillClass = ev.status === "ok" ? "pill-success" : ev.status === "denied" ? "pill-danger" : "pill-warn";
    tr.innerHTML = `
      <td class="mono">${escapeHtml(ev.timestamp.slice(11, 19))}</td>
      <td>${escapeHtml(ev.spoke)}</td>
      <td class="mono">${escapeHtml(ev.tool)}</td>
      <td><span class="pill ${pillClass}">${escapeHtml(ev.status)}</span></td>
      <td class="mono">${ev.latency_ms} ms</td>
      <td class="audit-detail-cell" title="${escapeHtml(ev.detail)}">${escapeHtml(ev.detail)}</td>
    `;
    tr.querySelector(".audit-detail-cell").addEventListener("click", (e) => {
      e.currentTarget.classList.toggle("expanded");
    });
    tbody.appendChild(tr);
  });

  const recent = document.getElementById("overview-recent-list");
  recent.innerHTML = "";
  const top5 = state.auditLogs.slice(0, 5);
  if (top5.length === 0) {
    recent.innerHTML = `<div class="muted">No tool calls recorded yet.</div>`;
  } else {
    top5.forEach((ev) => {
      const row = document.createElement("div");
      row.className = "recent-row";
      const pillClass = ev.status === "ok" ? "pill-success" : ev.status === "denied" ? "pill-danger" : "pill-warn";
      row.innerHTML = `
        <span class="mono">${escapeHtml(ev.tool)}</span>
        <span class="muted truncate" style="flex:1;">${escapeHtml(ev.detail)}</span>
        <span class="pill ${pillClass}">${escapeHtml(ev.status)}</span>
      `;
      recent.appendChild(row);
    });
  }
}

document.getElementById("audit-search-input").addEventListener("input", (e) => {
  state.auditSearch = e.target.value.trim().toLowerCase();
  renderAuditViews();
});

document.querySelectorAll("#audit-status-filters .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#audit-status-filters .seg-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.auditStatusFilter = btn.dataset.status;
    renderAuditViews();
  });
});

async function refreshAuditHistory() {
  const data = await api("/api/audit?limit=150");
  state.auditLogs = data.logs;
  renderAuditViews();
}

document.getElementById("refresh-audit-btn").addEventListener("click", refreshAuditHistory);

function triggerSignalPulse() {
  const dot = document.getElementById("pulse-in");
  if (!dot) return;
  dot.setAttribute("opacity", "1");
  let x = 195;
  const step = () => {
    x += 20;
    dot.setAttribute("cx", String(x));
    if (x < 595) requestAnimationFrame(step);
    else dot.setAttribute("opacity", "0");
  };
  requestAnimationFrame(step);
}

function startAuditStream() {
  const es = new EventSource(`/api/audit/stream?csrf=${encodeURIComponent(CSRF)}`);
  es.onopen = () => {
    document.getElementById("nav-sse-dot").classList.remove("offline");
    document.getElementById("audit-sse-pill").classList.remove("offline");
  };
  es.onerror = () => {
    document.getElementById("nav-sse-dot").classList.add("offline");
    document.getElementById("audit-sse-pill").classList.add("offline");
  };
  es.addEventListener("audit", (msg) => {
    const ev = JSON.parse(msg.data);
    state.auditLogs.unshift(ev);
    if (state.auditLogs.length > 200) state.auditLogs.pop();
    renderAuditViews();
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
  state.selectedIngressMode = state.activeIngressMode;
  syncIngressCards();
  startAuditStream();
  setInterval(() => {
    refreshStatus().catch(() => {});
    refreshAuthOverview().catch(() => {});
  }, 4000);
})();
