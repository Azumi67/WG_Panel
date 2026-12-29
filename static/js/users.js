(() => {
  function getCookie(name) {
    return (
      document.cookie
        .split("; ")
        .map((v) => v.split("="))
        .find((p) => p[0] === name)?.[1] || ""
    );
  }
  window.addEventListener("hashchange", () => {
    document
      .querySelectorAll(".modal.open")
      .forEach((m) => { m.classList.remove("open"); m.setAttribute("aria-hidden", "true"); });
    document.body.classList.remove("modal-open");
  });

  const API_BASE = document.documentElement.getAttribute("data-api-base") || "";
  const api = (p) => (API_BASE + p).replace(/\/{2,}/g, "/");

  function peerKey(p) {
    const hasNodeScope =
      (typeof getScopeId === "function" && !!getScopeId()) || !!window.NODE_ID;
    return hasNodeScope ? p.public_key || p.id : p.id;
  }

  function peerDomKey(p) {
    return String(peerKey(p) ?? p?.id ?? p?.public_key ?? "");
  }
  function apiPeerPath(idOrPeer, suffix = "") {
    const key = typeof idOrPeer === "object" ? peerKey(idOrPeer) : idOrPeer;
    const scopeId =
      typeof getScopeId === "function" && getScopeId() ? getScopeId() : "";
    const nodeId = window.NODE_ID || scopeId;
    if (nodeId) {
      return `/api/nodes/${encodeURIComponent(String(nodeId))}/peer/${encodeURIComponent(String(key))}${suffix}`;
    }
    return `/api/peer/${encodeURIComponent(String(key))}${suffix}`;
  }
  function fmtDaysHours(d) {
    const n = Number(d);
    if (!Number.isFinite(n) || n <= 0) return "–";
    const days = Math.floor(n);
    let hours = Math.round((n - days) * 24);
    let dd = days,
      hh = hours;
    if (hours === 24) {
      dd += 1;
      hh = 0;
    }
    const parts = [];
    if (dd) parts.push(`${dd}d`);
    if (hh) parts.push(`${hh}h`);
    return parts.length ? parts.join(" ") : "0d";
  }

  function fmtDaysOrHours(d) {
    return fmtDaysHours(d);
  }

  const $ = (sel, r = document) => r.querySelector(sel);
  const $$ = (sel, r = document) => Array.from(r.querySelectorAll(sel));
  const q = (sel) =>
    typeof sel === "string" && sel ? document.querySelector(sel) : null;
  const qs = (sel) => Array.from(document.querySelectorAll(sel));
  const setVal = (sel, v) => {
    const el = q(sel);
    if (el) el.value = v ?? "";
  };
  const getVal = (sel) => (q(sel)?.value ?? "").trim();
  const setChecked = (sel, on) => {
    const el = q(sel);
    if (el) el.checked = !!on;
  };
  const intOrZero = (x) => {
    const n = parseInt(x, 10);
    return Number.isFinite(n) ? n : 0;
  };
  const numOrNull = (x) => {
    const n = Number(x);
    return x === "" || Number.isNaN(n) ? null : n;
  };
  const debounce = (fn, ms) => {
    let t;
    return (...a) => {
      clearTimeout(t);
      t = setTimeout(() => fn(...a), ms);
    };
  };
  const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : "");
  const statusIcon = (s) =>
    s === "online"
      ? "fa-signal"
      : s === "enabled"
        ? "fa-toggle-on"
        : s === "disabled"
          ? "fa-toggle-off"
          : s === "blocked"
            ? "fa-ban"
            : s === "depleting"
              ? "fa-hourglass-half"
              : "fa-times-circle";

  function panelStatus(p) {
    return String(p.status || p.panel_status || "offline").toLowerCase();
  }

  function novaHandshakeAge(value) {
    const n = Math.max(0, Math.floor(Number(value)));
    const d = Math.floor(n / 86400), h = Math.floor(n % 86400 / 3600), m = Math.floor(n % 3600 / 60);
    return d ? `${d}d ${h}h ago` : h ? `${h}h ${m}m ago` : m ? `${m}m ${n % 60}s ago` : `${n}s ago`;
  }
  function connStatus(p) {
    return String(
      p.conn_status || p.connection_status || "offline",
    ).toLowerCase() === "online"
      ? "online"
      : "offline";
  }

  function isBlocked(p) {
    return panelStatus(p) === "blocked";
  }

  function isEnabled(p) {
    return panelStatus(p) === "online";
  }

  function isDisabled(p) {
    return !isEnabled(p);
  }

  function isDepleting(p) {
    if (isBlocked(p) || p.unlimited) return false;

    const remMiB = remainingMiB(p);
    const limMiB = toMiB(p.data_limit, p.limit_unit);

    const dataLow =
      Number.isFinite(remMiB) &&
      Number.isFinite(limMiB) &&
      limMiB > 0 &&
      remMiB <= Math.max(50, limMiB * 0.15);

    const ttl = Number(p.ttl_seconds);
    const timeLow = Number.isFinite(ttl) && ttl > 0 && ttl <= 24 * 3600;

    return dataLow || timeLow;
  }

  function peerTagsHTML(p) {
    const c = connStatus(p);
    const pStatus = panelStatus(p);
    const reason = String(p.conn_reason || "").replace(/_/g, " ");

    const tags = [
      `<span class="peer-tag live-tag live-${c}" title="Live connection: ${cap(c)}${reason ? " · " + peerEsc(reason) : ""}">
      <span class="live-dot" aria-hidden="true"></span>
      <span class="live-word">Live</span>
      <b>${c === "online" ? "Online" : "Offline"}</b>
    </span>`,
    ];

    if (pStatus === "online") {
      tags.push(`
      <span class="peer-tag enabled" title="Panel state: enabled">
        <i class="fas ${statusIcon("enabled")}"></i> Enabled
      </span>
    `);
    } else if (pStatus === "blocked") {
      const blockedReason = String(p.status_reason_label || p.status_reason || "Blocked").replace(/_/g, " ");
      tags.push(`
      <span class="peer-tag blocked" title="${peerEsc(blockedReason)}">
        <i class="fas ${statusIcon("blocked")}"></i> Blocked
      </span>
    `);
    } else {
      tags.push(`
      <span class="peer-tag disabled" title="Panel state: disabled">
        <i class="fas ${statusIcon("disabled")}"></i> Disabled
      </span>
    `);
    }

    if (isDepleting(p)) {
      tags.push(`
      <span class="peer-tag depleting" title="Depleting: low data or time remaining">
        <i class="fas ${statusIcon("depleting")}" aria-hidden="true"></i>
        <span>Near limit</span>
      </span>
    `);
    }

    return tags.join("");
  }

  const pick = (keys) =>
    Array.isArray(keys) ? keys.find((sel) => !!q(sel)) || keys[0] : keys;

  const SEL = {
    use_profile_toggle: [
      "#use-profile-toggle",
      '[name="use_profile"]',
      '[name="use_profile_toggle"]',
    ],

    save_profile_btn: [
      "#save-profile-btn",
      "#profile-save-btn",
      "[data-profile-save]",
    ],

    profile_select: [
      "#profile-select",
      '[name="profile"]',
      '[name="profile_select"]',
    ],

    allowed_ips: [
      "#peer-allowed-ips",
      "#peer-allowed_ips",
      '#peer-modal [name="allowed_ips"]',
    ],

    endpoint: ["#peer-endpoint", '#peer-modal [name="endpoint"]'],

    dns: ["#peer-dns", '#peer-modal [name="dns"]'],

    mtu: ["#peer-mtu", '#peer-modal [name="mtu"]'],

    keepalive: ["#peer-keepalive", '#peer-modal [name="persistent_keepalive"]'],

    data_limit_value: [
      "#peer-data-limit-value",
      '#peer-modal [name="data_limit"]',
      '#peer-modal [name="data_limit_value"]',
    ],

    data_limit_unit: [
      "#peer-data-limit-unit",
      '#peer-modal [name="limit_unit"]',
      '#peer-modal [name="data_limit_unit"]',
    ],

    start_on_first_use: [
      "#peer-start-first-use",
      '#peer-modal [name="start_on_first_use"]',
    ],

    unlimited: ["#peer-unlimited", '#peer-modal [name="unlimited"]'],

    time_days: [
      "#time_limit_days",
      "#peer-time-days",
      '#peer-modal [name="time_limit_days"]',
    ],

    time_hours: [
      "#time_limit_hours",
      "#peer-time-hours",
      '#peer-modal [name="time_limit_hours"]',
    ],
  };

  let __profileCache = null;
  let __profileSnapshot = null;

  function snapForm() {
    return {
      allowed_ips: getVal(pick(SEL.allowed_ips)),
      endpoint: getVal(pick(SEL.endpoint)),
      dns: getVal(pick(SEL.dns)),
      mtu: getVal(pick(SEL.mtu)),
      keepalive: getVal(pick(SEL.keepalive)),
      data_limit_value: getVal(pick(SEL.data_limit_value)),
      data_limit_unit: getVal(pick(SEL.data_limit_unit)),
      start_on_first_use: !!q(pick(SEL.start_on_first_use))?.checked,
      unlimited: !!q(pick(SEL.unlimited))?.checked,
      time_days: getVal(pick(SEL.time_days)),
      time_hours: getVal(pick(SEL.time_hours)),
    };
  }

  function restoreForm(s) {
    if (!s) return;
    setVal(pick(SEL.allowed_ips), s.allowed_ips);
    setVal(pick(SEL.endpoint), s.endpoint);
    setVal(pick(SEL.dns), s.dns);
    setVal(pick(SEL.mtu), s.mtu);
    setVal(pick(SEL.keepalive), s.keepalive);
    setVal(pick(SEL.data_limit_value), s.data_limit_value);
    setVal(pick(SEL.data_limit_unit), s.data_limit_unit || "Mi");
    setChecked(pick(SEL.start_on_first_use), !!s.start_on_first_use);
    setChecked(pick(SEL.unlimited), !!s.unlimited);
    setVal(pick(SEL.time_days), s.time_days);
    setVal(pick(SEL.time_hours), s.time_hours);
  }

  async function loadProfile(name = null, force = false) {
    if(window.RESELLER_PERMISSIONS && !window.RESELLER_PERMISSIONS.includes("profiles"))return {};
    if (
      !force &&
      __profileCache &&
      (__profileCache.__name || "Default") === (name || "Default")
    ) {
      return __profileCache;
    }
    const url = name
      ? `/api/peer_profile?name=${encodeURIComponent(name)}`
      : `/api/peer_profile`;
    const r = await fetch(url, { credentials: "same-origin" });
    if (!r.ok) return (__profileCache = {});
    const prof = await r.json();
    prof.__name = name || prof.name || "Default";
    return (__profileCache = prof);
  }

  function keepaliveMtu(profile) {
    const kaEl = q("#peer-keepalive");
    const mtuEl = q("#peer-mtu");

    if (kaEl) {
      const ka = profile?.persistent_keepalive;
      kaEl.placeholder = ka == null || ka === "" ? "—" : String(ka);
    }
    if (mtuEl) {
      const mtu = profile?.mtu;
      mtuEl.placeholder = mtu == null || mtu === "" ? "—" : String(mtu);
    }
  }

  function applyProfile(p) {
    setVal(pick(SEL.allowed_ips), p.allowed_ips);
    setVal(pick(SEL.endpoint), p.endpoint);
    setVal(pick(SEL.dns), p.dns);
    setVal(pick(SEL.mtu), p.mtu ?? "");
    setVal(pick(SEL.keepalive), p.persistent_keepalive ?? "");
    setVal(pick(SEL.data_limit_value), p.data_limit_value ?? 0);
    setVal(pick(SEL.data_limit_unit), p.data_limit_unit || "Mi");
    setChecked(pick(SEL.start_on_first_use), !!p.start_on_first_use);
    setChecked(pick(SEL.unlimited), !!p.unlimited);
    setVal(pick(SEL.time_days), p.time_limit_days ?? 0);
    setVal(pick(SEL.time_hours), p.time_limit_hours ?? 0);
  }

  function clearProfile() {
    setVal(pick(SEL.allowed_ips), "");
    setVal(pick(SEL.endpoint), "");
    setVal(pick(SEL.dns), "");
    setVal(pick(SEL.mtu), "");
    setVal(pick(SEL.keepalive), "");
    setVal(pick(SEL.data_limit_value), "");
    setVal(pick(SEL.data_limit_unit), "Mi");
    setChecked(pick(SEL.start_on_first_use), false);
    setChecked(pick(SEL.unlimited), false);
    setVal(pick(SEL.time_days), "");
    setVal(pick(SEL.time_hours), "");
  }

  async function profileToggle() {
    const tog = q(pick(SEL.use_profile_toggle));
    const on = !!tog?.checked;

    if (on) {
      if (!__profileSnapshot) __profileSnapshot = snapForm();
      const name = q(pick(SEL.profile_select))?.value || "Default";
      const p = await loadProfile(name,           true);
      applyProfile(p);
    } else {
      if (__profileSnapshot) {
        restoreForm(__profileSnapshot);
        __profileSnapshot = null;
      }
    }
  }

  async function saveProfile(saveAsName = null) {
    const name = saveAsName || q("#profile-select")?.value || "Default";

    const payload = {
      name,
      allowed_ips: getVal(pick(SEL.allowed_ips)),
      endpoint: getVal(pick(SEL.endpoint)),
      dns: getVal(pick(SEL.dns)),
      mtu: numOrNull(getVal(pick(SEL.mtu))),
      persistent_keepalive: numOrNull(getVal(pick(SEL.keepalive))),
      data_limit_value: intOrZero(getVal(pick(SEL.data_limit_value))),
      data_limit_unit: getVal(pick(SEL.data_limit_unit)) || "Mi",
      start_on_first_use: !!q(pick(SEL.start_on_first_use))?.checked,
      unlimited: !!q(pick(SEL.unlimited))?.checked,
      time_limit_days: intOrZero(getVal(pick(SEL.time_days))),
      time_limit_hours: intOrZero(getVal(pick(SEL.time_hours))),
    };

    const r = await fetch("/api/peer_profile", {
      method: "POST",
      headers: Object.assign(
        { "Content-Type": "application/json" },
        window.csrfHeaders?.(true) || {},
      ),
      credentials: "same-origin",
      body: JSON.stringify(payload),
    });

    if (r.ok) {
      const j = await r.json().catch(() => ({}));
      __profileCache = j.saved || payload;
      __profileCache.__name = name;
      await populateProfile(name);
      toastSafe(`Profile “${name}” saved`, "success");
    } else {
      toastSafe("Could not save profile", "error");
    }
  }

  async function populateProfile(preselect = null) {
    if(window.RESELLER_PERMISSIONS && !window.RESELLER_PERMISSIONS.includes("profiles"))return;
    const sel = q("#profile-select");
    if (!sel) return;
    try {
      const r = await fetch("/api/peer_profiles", {
        credentials: "same-origin",
      });
      if (!r.ok) throw 0;
      const j = await r.json();
      const names = j.profiles && j.profiles.length ? j.profiles : ["Default"];
      const active = j.active || "Default";
      const chosen = preselect || sel.value || active;

      sel.innerHTML = names
        .map((n) => {
          const star = n === active ? " ★" : "";
          return `<option value="${peerEsc(n)}" ${n === chosen ? "selected" : ""}>${peerEsc(n)}${star}</option>`;
        })
        .join("");

      await loadProfile(sel.value,           true);
    } catch (_) {
      sel.innerHTML = `<option value="Default" selected>Default</option>`;
    }
  }

  function closeProfileMenu() {
    const m = q("#profile-menu");
    if (m) m.style.display = "none";
  }
  function openProfileMenu() {
    const m = q("#profile-menu");
    if (m) m.style.display = "block";
  }

  async function prompt(title, def = "") {
    if (typeof inputText === "function") {
      return await inputText(title, def);
    }
    const v = await window.wgPrompt(title, def);
    return v == null ? null : v.trim();
  }

  async function profileAction(act) {
    const sel = q("#profile-select");
    if (!sel) return;
    const current = sel.value || "Default";

    if (act === "new") {
      const name = await prompt("New profile name", "");
      if (!name) return;
      await saveProfile(name);
      await populateProfile(name);
      toastSafe(`Profile “${name}” created`, "success");
    }

    if (act === "saveas") {
      const name = await prompt("Save current values as…", `${current}-copy`);
      if (!name) return;
      await saveProfile(name);
      await populateProfile(name);
      toastSafe(`Saved as “${name}”`, "success");
    }

    if (act === "activate") {
      const r = await fetch("/api/peer_profile/activate", {
        method: "POST",
        headers: Object.assign(
          { "Content-Type": "application/json" },
          window.csrfHeaders?.(true) || {},
        ),
        credentials: "same-origin",
        body: JSON.stringify({ name: current }),
      });
      if (r.ok) {
        await populateProfile(current);
        toastSafe(`“${current}” set active`, "success");
      } else {
        toastSafe("Could not activate profile", "error");
      }
    }

    if (act === "rename") {
      const name = await prompt("Rename profile", current);
      if (!name || name === current) return;
      const r = await fetch("/api/peer_profile/rename", {
        method: "POST",
        headers: Object.assign(
          { "Content-Type": "application/json" },
          window.csrfHeaders?.(true) || {},
        ),
        credentials: "same-origin",
        body: JSON.stringify({ old: current, new: name }),
      });
      if (r.ok) {
        await populateProfile(name);
        toastSafe(`Renamed to “${name}”`, "success");
      } else {
        const j = await r.json().catch(() => ({}));
        toastSafe(j.error || "Rename failed", "error");
      }
    }

    if (act === "delete") {
      if (current === "Default") {
        toastSafe("Cannot delete “Default”", "error");
        return;
      }
      if (!(await confirmBox(`Delete profile “${current}”?`))) return;
      const r = await fetch(
        `/api/peer_profile?name=${encodeURIComponent(current)}`,
        {
          method: "DELETE",
          credentials: "same-origin",
        },
      );
      if (r.ok) {
        await populateProfile("Default");
        toastSafe(`Deleted “${current}”`, "success");
      } else {
        const j = await r.json().catch(() => ({}));
        toastSafe(j.error || "Delete failed", "error");
      }
    }
  }

  async function createPeerModal() {
    const togSel = pick(SEL.use_profile_toggle);
    const btnSel = pick(SEL.save_profile_btn);
    const selSel = pick(SEL.profile_select);
    const tog = q(togSel);
    const btn = q(btnSel);
    const sel = q(selSel);

    if (tog && !tog.__wired) {
      tog.addEventListener("change", profileToggle);
      tog.__wired = true;
    }
    if (btn && !btn.__wired) {
      btn.addEventListener("click", saveProfile);
      btn.__wired = true;
    }

    if (sel && !sel.__wired) {
      sel.addEventListener("change", async () => {
        const name = sel.value || "Default";
        const prof = await loadProfile(name,           true);
        if (q(togSel)?.checked) {
          applyProfile(prof);
        }
        keepaliveMtu(prof);
      });
      sel.__wired = true;
    }
    if (!window.__profile_menu_wired) {
      const btn = q("#profile-menu-btn");
      const menu = q("#profile-menu");
      if (btn && menu) {
        btn.addEventListener("click", (e) => {
          e.stopPropagation();
          const open = menu.style.display === "block";
          if (open) closeProfileMenu();
          else openProfileMenu();
        });
        menu.addEventListener("click", async (e) => {
          const b = e.target.closest("button[data-act]");
          if (!b) return;
          closeProfileMenu();
          await profileAction(b.dataset.act);
        });
        document.addEventListener("click", (e) => {
          if (!menu.contains(e.target) && e.target !== btn) closeProfileMenu();
        });
        window.__profile_menu_wired = true;
      }
    }
    __profileSnapshot = null;

    await populateProfile();
    setChecked(togSel, false);

    const activeName = q(selSel)?.value || "Default";
    const prof = await loadProfile(activeName);
    keepaliveMtu(prof);
  }

  window.createPeerModal = createPeerModal;

  async function afterPeerCreated() {
    const tog = q(pick(SEL.use_profile_toggle));
    if (tog?.checked) {
      await saveProfile();
    }
  }
  window.afterPeerCreated = afterPeerCreated;
  function peerEsc(s) {
    return String(s ?? "").replace(
      /[&<>"']/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[c],
    );
  }

  function toastSafe(msg, type = "info", flag = false) {
    const kind =
      type === "warning" || type === "warn"
        ? "warn"
        : type === "ok" || type === "good"
          ? "success"
          : type === "bad"
            ? "error"
            : type || "info";

    const loading = !!flag && kind === "info";
    const persist = !!flag;

    if (typeof window.toast === "function") {
      return window.toast(String(msg ?? ""), kind, {
        loading,
        persist,
        duration: persist ? 0 : 3000,
        source: "peers",
      });
    }

    const fn =
      kind === "error"
        ? console.error
        : kind === "warn"
          ? console.warn
          : console.log;
    fn.call(console, msg);
    return null;
  }

  async function copyTo(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch {}
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      return true;
    } catch {
      return false;
    }
  }

  function apiPath(p) {
    const nid = getScopeId();
    return nid ? `/api/nodes/${encodeURIComponent(nid)}${p}` : `/api${p}`;
  }
  function itStarted(p) {
    return !p.start_on_first_use || !!p.first_used_at_ts || !!p.first_used_at;
  }
  function fmtDurShort(sec) {
    if (sec == null) return "–";
    sec = Math.max(0, Math.floor(sec));
    const d = Math.floor(sec / 86400);
    sec -= d * 86400;
    const h = Math.floor(sec / 3600);
    sec -= h * 3600;
    const m = Math.floor(sec / 60);
    if (d > 0) return `${d}d${h ? ` ${h}h` : ""}`;
    if (h > 0) return `${h}h${m ? ` ${m}m` : ""}`;
    return `${m}m`;
  }
  function ipv4NetworkFromCidr(cidr) {
    const raw = String(cidr || "")
      .split(",")[0]
      .trim();

    const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(raw);

    if (!match) return "";

    const octets = match[1].split(".").map(Number);

    const prefix = Number(match[2]);

    if (
      octets.length !== 4 ||
      octets.some((x) => !Number.isInteger(x) || x < 0 || x > 255) ||
      prefix < 0 ||
      prefix > 32
    ) {
      return "";
    }

    const ip =
      (((octets[0] << 24) >>> 0) |
        (octets[1] << 16) |
        (octets[2] << 8) |
        octets[3]) >>>
      0;

    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;

    const network = (ip & mask) >>> 0;

    return (
      [
        (network >>> 24) & 255,
        (network >>> 16) & 255,
        (network >>> 8) & 255,
        network & 255,
      ].join(".") + `/${prefix}`
    );
  }

  function appendAllowedIp(current, subnet) {
    const values = String(current || "")
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);

    const normalizedSubnet = String(subnet || "").trim();

    if (!normalizedSubnet || values.includes(normalizedSubnet)) {
      return values.join(", ");
    }

    values.push(normalizedSubnet);

    return values.join(", ");
  }

  function selectedInterfaceObject() {
    const all = Array.isArray(window.IFACES)
      ? window.IFACES
      : Array.isArray(IFACES)
        ? IFACES
        : [];

    return (
      all.find((iface) => {
        const idMatch =
          SELECTED_IFACE_ID != null &&
          String(iface.id ?? "") === String(SELECTED_IFACE_ID);

        const nameMatch =
          !!SELECTED_IFACE_NAME &&
          String(iface.name || "") === String(SELECTED_IFACE_NAME);

        return idMatch || nameMatch;
      }) || null
    );
  }

  function interfaceDefaultEndpoint(ifaceOverride = null) {
    const iface = ifaceOverride || selectedInterfaceObject();
    if (!iface) return "";

    const direct = [
      iface.default_endpoint,
      iface.client_endpoint,
      iface.server_endpoint,
      iface.endpoint,
      iface.public_endpoint,
      iface.endpoint_default,
    ]
      .map((v) => String(v || "").trim())
      .find(Boolean);
    if (direct) return direct;

    const host = [
      iface.endpoint_host,
      iface.default_endpoint_host,
      iface.client_endpoint_host,
      iface.public_endpoint_host,
      iface.server_public_ip,
      iface.public_ip,
      iface.host,
    ]
      .map((v) => String(v || "").trim())
      .find(Boolean);

    const port = [
      iface.endpoint_port,
      iface.default_endpoint_port,
      iface.client_endpoint_port,
      iface.public_endpoint_port,
      iface.listen_port,
    ]
      .map((v) => String(v ?? "").trim())
      .find(Boolean);

    if (!host) return "";
    if (!port) return host;
    return host.includes(":") && !host.startsWith("[")
      ? `[${host}]:${port}`
      : `${host}:${port}`;
  }

  function updateEndpointInheritanceUI() {
    const inherited = interfaceDefaultEndpoint();
    const targets = [
      [
        "#peer-endpoint",
        "#peer-endpoint-effective",
        "#peer-endpoint-effective-value",
      ],
      [
        '#edit-peer-form [name="endpoint"]',
        "#edit-endpoint-effective",
        "#edit-endpoint-effective-value",
      ],
      [
        "#bulk-endpoint",
        "#bulk-endpoint-effective",
        "#bulk-endpoint-effective-value",
      ],
    ];

    for (const [inputSel, boxSel, valueSel] of targets) {
      const input = document.querySelector(inputSel);
      const box = document.querySelector(boxSel);
      const value = document.querySelector(valueSel);
      if (!input || !box || !value) continue;

      const refresh = () => {
        const custom = String(input.value || "").trim();
        if (custom && inherited && custom === inherited) {
          box.dataset.state = "inherited";
          box.querySelector("span").textContent = input.readOnly ? "Assigned server endpoint:" : "Using interface default:";
          value.textContent = inherited;
        } else if (custom) {
          box.dataset.state = "override";
          box.querySelector("span").textContent = "Custom override:";
          value.textContent = custom;
        } else if (inherited) {
          box.dataset.state = "inherited";
          box.querySelector("span").textContent = "Using interface default:";
          value.textContent = inherited;
        } else {
          box.dataset.state = "missing";
          box.querySelector("span").textContent = "Interface default:";
          value.textContent = "Not configured";
        }
      };

      if (input.dataset.endpointPreviewWired !== "1") {
        input.addEventListener("input", refresh);
        input.addEventListener("change", refresh);
        input.dataset.endpointPreviewWired = "1";
      }
      refresh();
    }
  }
  window.updateEndpointInheritanceUI = updateEndpointInheritanceUI;

  function applyInternalNetworkToAllowedIps(
    allowedInput,
    checkbox,
    ifaceOverride = null,
  ) {
    if (!allowedInput || !checkbox || !checkbox.checked) {
      return true;
    }

    const iface = ifaceOverride || selectedInterfaceObject();

    if (!iface) {
      toastSafe("No WireGuard interface is selected.", "warning");
      return false;
    }

    const interfaceCidr = String(
      iface.address ||
        iface.server_cidr ||
        iface.interface_address ||
        iface.cidr ||
        "",
    ).trim();

    const subnet = ipv4NetworkFromCidr(interfaceCidr);

    if (!subnet) {
      toastSafe(
        `Could not detect the internal network for ${iface.name || "the selected interface"}.`,
        "warning",
      );
      return false;
    }

    const currentValues = String(allowedInput.value || "")
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean);

    if (currentValues.includes("0.0.0.0/0")) {
      return true;
    }

    allowedInput.value = appendAllowedIp(allowedInput.value, subnet);

    allowedInput.dispatchEvent(new Event("input", { bubbles: true }));

    allowedInput.dispatchEvent(new Event("change", { bubbles: true }));

    return true;
  }

  function routingModeValue(prefix) {
    return (
      document.querySelector(`input[name="${prefix}_routing_mode"]:checked`)
        ?.value || "full"
    );
  }

  function routingInterfaceNetwork(ifaceOverride = null) {
    const iface = ifaceOverride || selectedInterfaceObject();
    if (!iface) return "";
    return ipv4NetworkFromCidr(
      iface.address ||
        iface.server_cidr ||
        iface.interface_address ||
        iface.cidr ||
        "",
    );
  }

  function updateRoutingControl(prefix, allowedInput, ifaceOverride = null) {
    const mode = routingModeValue(prefix);
    const customToggle = document.getElementById(
      `${prefix}-routing-custom-toggle`,
    );
    const preview = document.getElementById(`${prefix}-routing-preview`);
    const help = document.getElementById(`${prefix}-routing-help`);
    const subnet = routingInterfaceNetwork(ifaceOverride);

    if (customToggle) customToggle.hidden = mode !== "custom";

    if (allowedInput) {
      allowedInput.readOnly = mode !== "custom";
      allowedInput.classList.toggle("routing-readonly", mode !== "custom");
    }

    if (mode === "full") {
      if (allowedInput) allowedInput.value = "0.0.0.0/0, ::/0";
      if (preview) preview.textContent = "Full tunnel";
      if (help)
        help.textContent =
          "Internet access and the internal WireGuard network are already included.";
      return true;
    }

    if (mode === "internal") {
      if (!subnet) {
        if (allowedInput) allowedInput.value = "";
        if (preview) preview.textContent = "Network unavailable";
        if (help)
          help.textContent =
            "Select a WireGuard interface so its internal network can be detected.";
        return false;
      }
      if (allowedInput) allowedInput.value = subnet;
      if (preview) preview.textContent = subnet;
      if (help)
        help.textContent = `Detected from the selected interface: ${subnet}`;
      return true;
    }

    if (preview) preview.textContent = subnet || "Custom routes";
    if (help)
      help.textContent = subnet
        ? `Enter custom routes. Optional detected network: ${subnet}`
        : "Enter one or more comma-separated routes.";
    return true;
  }

  function applyRoutingMode(prefix, allowedInput, ifaceOverride = null) {
    const mode = routingModeValue(prefix);
    const subnet = routingInterfaceNetwork(ifaceOverride);

    if (!allowedInput) return false;

    if (mode === "full") {
      allowedInput.value = "0.0.0.0/0, ::/0";
      return true;
    }

    if (mode === "internal") {
      if (!subnet) {
        toastSafe(
          "The selected WireGuard interface network could not be detected.",
          "warning",
        );
        return false;
      }
      allowedInput.value = subnet;
      return true;
    }

    if (document.getElementById(`${prefix}-custom-add-internal`)?.checked) {
      if (!subnet) {
        toastSafe(
          "The selected WireGuard interface network could not be detected.",
          "warning",
        );
        return false;
      }
      allowedInput.value = appendAllowedIp(allowedInput.value, subnet);
    }

    if (!String(allowedInput.value || "").trim()) {
      toastSafe("Enter at least one custom AllowedIPs route.", "warning");
      return false;
    }

    return true;
  }

  function wireRoutingControl(prefix, allowedSelector, ifaceProvider = null) {
    const allowedInput = document.querySelector(allowedSelector);
    const update = () =>
      updateRoutingControl(
        prefix,
        allowedInput,
        typeof ifaceProvider === "function" ? ifaceProvider() : null,
      );

    document
      .querySelectorAll(`input[name="${prefix}_routing_mode"]`)
      .forEach((radio) => {
        if (radio.dataset.routingWired === "1") return;
        radio.addEventListener("change", update);
        radio.dataset.routingWired = "1";
      });

    update();
  }

  function ensureInternalNetworkRoute(allowedInput, ifaceOverride = null) {
    if (!allowedInput) return true;

    const current = String(allowedInput.value || "")
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean);

    if (current.includes("0.0.0.0/0") || current.includes("::/0")) {
      return true;
    }

    const iface = ifaceOverride || selectedInterfaceObject();

    if (!iface) {
      toastSafe(
        "Select a WireGuard interface before creating the peer.",
        "warning",
      );
      return false;
    }

    const subnet = ipv4NetworkFromCidr(
      iface.address ||
        iface.server_cidr ||
        iface.interface_address ||
        iface.cidr ||
        "",
    );

    if (!subnet) {
      toastSafe(
        `Could not detect the WireGuard network for ${iface.name || "the selected interface"}.`,
        "warning",
      );
      return false;
    }

    allowedInput.value = appendAllowedIp(allowedInput.value, subnet);

    return true;
  }

  function peerRouteList(value) {
    return String(value || "")
      .split(",")
      .map((v) => v.trim())
      .filter(Boolean);
  }
  function peerUniqueRoutes(value) {
    return [...new Set(peerRouteList(value))];
  }
  function peerScopeNetworks(ifaceOverride = null) {
    const interfaces = Array.isArray(window.IFACES)
      ? window.IFACES
      : typeof IFACES !== "undefined" && Array.isArray(IFACES)
        ? IFACES
        : [];
    const out = [];
    const add = (value) => {
      const n = ipv4NetworkFromCidr(value);
      if (n && !out.includes(n)) out.push(n);
    };
    for (const iface of interfaces) {
      const scope = iface?.scope_networks;
      if (Array.isArray(scope)) scope.forEach(add);
      else if (scope) String(scope).split(",").forEach(add);
      add(
        iface?.address ||
          iface?.server_cidr ||
          iface?.interface_address ||
          iface?.cidr ||
          "",
      );
    }
    if (!out.length && ifaceOverride) {
      const scope = ifaceOverride?.scope_networks;
      if (Array.isArray(scope)) scope.forEach(add);
      else if (scope) String(scope).split(",").forEach(add);
      add(
        ifaceOverride?.address ||
          ifaceOverride?.server_cidr ||
          ifaceOverride?.interface_address ||
          ifaceOverride?.cidr ||
          "",
      );
    }
    return out;
  }
  function setDetectedInternalNetwork(prefix, ifaceOverride = null) {
    const input = document.getElementById(`${prefix}-internal-network`);
    if (!input) return "";
    const networks = peerScopeNetworks(
      ifaceOverride || selectedInterfaceObject(),
    );
    input.value = networks.join(", ");
    return input.value;
  }
  function applyInternalNetworks(prefix, allowedInput, ifaceOverride = null) {
    if (!allowedInput) return false;
    const hidden = document.getElementById(`${prefix}-internal-network`);
    const toggle = document.getElementById(
      `${prefix}-include-internal-network`,
    );
    if (!hidden) return true;

    setDetectedInternalNetwork(prefix, ifaceOverride);
    const previouslyAdded = peerUniqueRoutes(
      allowedInput.dataset.autoInternalNetworks || "",
    );
    let current = peerUniqueRoutes(allowedInput.value);

    if (prefix === "peer" && current.length === 0) {
      current = ["0.0.0.0/0", "::/0"];
    }

    if (previouslyAdded.length) {
      const remove = new Set(previouslyAdded);
      current = current.filter((route) => !remove.has(route));
    }

    const enabled = !!toggle?.checked;
    const networks = [];
    if (enabled) {
      for (const raw of peerRouteList(hidden.value)) {
        const norm = ipv4NetworkFromCidr(raw);
        if (norm && !networks.includes(norm)) networks.push(norm);
      }
      for (const network of networks) {
        if (!current.includes(network)) current.push(network);
      }
    }

    allowedInput.dataset.autoInternalNetworks = enabled
      ? networks.join(", ")
      : "";
    allowedInput.value = current.join(", ");
    allowedInput.dispatchEvent(new Event("input", { bubbles: true }));
    allowedInput.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  }
  function applyEditInternalNetworks() {
    const allowedInput = document.querySelector(
      '#edit-peer-form [name="allowed_ips"], #edit-peer-allowed-ips',
    );
    const toggle = document.getElementById("edit-include-internal-network");

    if (!allowedInput || !toggle) return true;

    const previouslyAdded = peerUniqueRoutes(
      allowedInput.dataset.autoInternalNetworks || "",
    );
    let current = peerUniqueRoutes(allowedInput.value);

    if (current.length === 0) {
      current = ["0.0.0.0/0", "::/0"];
    }

    if (previouslyAdded.length) {
      const remove = new Set(previouslyAdded);
      current = current.filter((route) => !remove.has(route));
    }

    const networks = toggle.checked
      ? peerScopeNetworks(selectedInterfaceObject())
      : [];

    for (const network of networks) {
      if (!current.includes(network)) current.push(network);
    }

    allowedInput.dataset.autoInternalNetworks = toggle.checked
      ? networks.join(", ")
      : "";
    allowedInput.value = current.join(", ");
    allowedInput.dispatchEvent(new Event("input", { bubbles: true }));
    allowedInput.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  }

  function getScopeId() {
    const el = document.getElementById("peer-scope");
    const v = el && el.value;
    return v && v !== "local" ? v : "";
  }

  const unitName = (u) =>
    ({ Ki: "KiB", Mi: "MiB", Gi: "GiB", Ti: "TiB", Pi: "PiB" })[u] || u || "";
  const toMiB = (v, u) => {
    const n = Number(v) || 0;
    if (u === "Gi") return n * 1024;
    if (u === "Mi") return n;
    return n;
  };
  const fmtAmountMiB = (mib, preferUnit) => {
    if (mib === Infinity) return "Unlimited";
    if (!isFinite(mib)) return "–";
    const useGi = mib >= 1024 || preferUnit === "Gi";
    if (useGi) {
      const x = mib / 1024;
      let s = x
        .toFixed(x >= 10 ? 1 : 2)
        .replace(/\.0+$/, "")
        .replace(/(\.\d*[1-9])0+$/, "$1");
      return `${s} GiB`;
    }
    return `${Math.max(0, Math.round(mib))} MiB`;
  };
  const fmtLimit = (p) => {
    if (p.unlimited) return "Unlimited";
    if (
      p.data_limit !== null &&
      p.data_limit !== undefined &&
      p.data_limit !== ""
    )
      return `${p.data_limit} ${unitName(p.limit_unit)}`.trim();
    return "–";
  };
  const usedBytes = (p) => {
    return Math.max(
      0,
      Number(
        p.used_effective_bytes ??
          p.used_bytes_total ??
          p.used_bytes ??
          p.used_bytes_db ??
          0,
      ) || 0,
    );
  };
  const remainingMiB = (p) => {
    if (p.unlimited) return Infinity;

    const limMiB = toMiB(p.data_limit, p.limit_unit);

    if (!Number.isFinite(limMiB) || limMiB <= 0) {
      return 0;
    }

    const usedMiB = usedBytes(p) / 1048576;
    return Math.max(0, limMiB - usedMiB);
  };

  const nowSec = () => Math.floor(Date.now() / 1000);
  const normEpoch = (x) => (x > 1e12 ? Math.floor(x / 1000) : Math.floor(x));
  function tsFrom(v) {
    if (v == null) return null;
    if (typeof v === "number") return normEpoch(v);
    const s = String(v).trim();
    if (/^\d{10,13}$/.test(s)) return normEpoch(Number(s));
    const d =
      typeof window.wgPanelDate === "function"
        ? window.wgPanelDate(s)
        : new Date(
            /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?$/.test(
              s,
            )
              ? s.replace(" ", "T") + "Z"
              : s,
          );
    if (!d) return null;
    return isNaN(d) ? null : Math.floor(d.getTime() / 1000);
  }
  function effectiveExpiryTs(p) {
    const raw =
      p.expires_at_ts != null && p.expires_at_ts !== ""
        ? normEpoch(Number(p.expires_at_ts))
        : tsFrom(p.expires_at);
    const started =
      !p.start_on_first_use || !!p.first_used_at_ts || !!p.first_used_at;
    const ttl =
      p.ttl_seconds != null && p.ttl_seconds !== ""
        ? Number(p.ttl_seconds)
        : null;
    if (!p.unlimited && started && Number.isFinite(ttl)) {
      const fromCountdown = nowSec() + Math.max(0, Math.floor(ttl));
      if (!raw || Math.abs(raw - fromCountdown) > 5) return fromCountdown;
    }
    return raw;
  }
  const formatEventDetails = (value) =>
    typeof window.wgPanelFormatDateTimesInText === "function"
      ? window.wgPanelFormatDateTimesInText(value)
      : String(value ?? "");
  function fmtLocalTs(ts) {
    if (ts == null) return "–";
    if (typeof window.wgPanelFormatDateTime === "function") {
      return window.wgPanelFormatDateTime(Number(ts), { fallback: "–" });
    }
    const d = new Date(Number(ts) * 1000);
    return new Intl.DateTimeFormat("en-CA", {
      timeZone: String(window.WG_PANEL_TIMEZONE || "UTC"),
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    })
      .format(d)
      .replace(",", "");
  }
  function leftTtl(ttl) {
    const s = Math.max(0, Math.floor(ttl || 0));
    return {
      total: s,
      days: Math.floor(s / 86400),
      hours: Math.floor((s % 86400) / 3600),
      minutes: Math.floor((s % 3600) / 60),
      seconds: s % 60,
    };
  }
  function prettyTtl(ttl) {
    const p = leftTtl(ttl);
    if (p.total === 0) return "expired";
    if (p.days > 0) return `${p.days}d ${p.hours}h`;
    if (p.hours > 0) return `${p.hours}h ${p.minutes}m`;
    return `${Math.max(1, p.minutes)}m ${p.seconds}s`;
  }
  function timeLimitCapSeconds(p) {
    const d = Number(p.time_limit_days ?? p.time_days ?? 0) || 0;
    const h = Number(p.time_limit_hours ?? p.time_hours ?? 0) || 0;
    const m = Number(p.time_limit_minutes ?? p.time_minutes ?? 0) || 0;
    return Math.max(0, Math.floor(d * 86400 + h * 3600 + m * 60));
  }

  function fmtCapDuration(sec) {
    sec = Math.max(0, Math.floor(Number(sec) || 0));
    if (!sec) return "";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const parts = [];
    if (d) parts.push(`${d}d`);
    if (h) parts.push(`${h}h`);
    if (!d && !h && m) parts.push(`${m}m`);
    return parts.join(" ");
  }

  function timeBadge(p) {
    if (p.unlimited) {
      const firstTs =
        p.first_used_at_ts != null
          ? Number(p.first_used_at_ts)
          : tsFrom(p.first_used_at);

      if (firstTs) {
        return `Active since ${fmtLocalTs(firstTs)}`;
      }

      return "Unlimited · not used yet";
    }

    const started = itStarted(p);
    const capSec = timeLimitCapSeconds(p);
    const capTxt = fmtCapDuration(capSec);
    let ttl = null;

    if (started) {
      if (p.ttl_seconds != null && p.ttl_seconds !== "") {
        ttl = Number(p.ttl_seconds);
      } else if (p.expires_at_ts != null && p.expires_at_ts !== "") {
        ttl = Math.max(0, Number(p.expires_at_ts) - nowSec());
      } else if (p.expires_at) {
        const ts = tsFrom(p.expires_at);
        ttl = ts ? Math.max(0, ts - nowSec()) : null;
      }
    }

    if (!started) {
      return capTxt ? `Starts on use · ${capTxt}` : "Starts on use";
    }

    if (ttl == null || !Number.isFinite(ttl)) {
      const remMiB = remainingMiB(p);
      const looksTimeBlocked =
        isBlocked(p) && (capSec > 0 || (Number.isFinite(remMiB) && remMiB > 1));
      if (looksTimeBlocked) return "Expired";
      return capTxt ? `${capTxt} cap` : "No timer";
    }

    if (ttl <= 0 || (isBlocked(p) && capSec > 0 && Number(ttl) === 0))
      return "Expired";
    const d = Math.floor(ttl / 86400);
    const h = Math.floor((ttl % 86400) / 3600);
    const m = Math.floor((ttl % 3600) / 60);
    if (d > 0) return `${d}d ${h}h left`;
    if (h > 0) return `${h}h ${m}m left`;
    return `${Math.max(1, m)}m left`;
  }

  function endpointDisplay(p) {
    if (p.endpoint && p.endpoint.trim()) return p.endpoint;
    if (p.server_public_ip && p.listen_port)
      return `${p.server_public_ip}:${p.listen_port}`;
    return "";
  }
  function getEndpoint(v) {
    v = (v || "").trim();
    if (!v) return null;
    if (v.startsWith("[")) {
      const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(v);
      if (!m) return null;
      return { host: m[1], port: m[2] ? parseInt(m[2], 10) : null };
    }
    let host = "",
      port = "";
    if (v.includes(":")) {
      const parts = v.split(":");
      host = parts.slice(0, -1).join(":");
      port = parts.slice(-1)[0];
    } else host = v;
    if (port && !/^\d+$/.test(port)) return null;
    return { host, port: port ? parseInt(port, 10) : null };
  }

  let endpointPresets = [];

  async function getPresets() {
    if(window.RESELLER_PERMISSIONS && !window.RESELLER_PERMISSIONS.includes("network_options"))return;
    try {
      const r = await fetch(api("/api/endpoint_presets"), {
        credentials: "same-origin",
      });
      if (!r.ok) return;
      const j = await r.json();
      endpointPresets = j.presets || [];
      document.dispatchEvent(
        new CustomEvent("endpoint-presets-updated", {
          detail: endpointPresets,
        }),
      );
    } catch {}
  }

  function inputText(message, defText = "") {
    return new Promise((resolve) => {
      const modal = document.createElement("div");
      modal.className = "modal open";
      modal.innerHTML = `
        <div class="modal-content" style="max-width:420px">
          <h3 style="margin:0 0 .5rem 0">${message}</h3>
          <input id="dlg-input" class="input" placeholder="${defText.replace(/"/g, "&quot;")}" style="width:100%;margin:.25rem 0 .75rem 0">
          <div style="display:flex;gap:8px;justify-content:flex-end">
            <button id="dlg-cancel" class="btn secondary">Cancel</button>
            <button id="dlg-ok" class="btn">OK</button>
          </div>
        </div>`;
      document.body.appendChild(modal);
      const inp = modal.querySelector("#dlg-input");
      const ok = modal.querySelector("#dlg-ok");
      const no = modal.querySelector("#dlg-cancel");
      const close = (v) => {
        modal.classList.remove("open");
        setTimeout(() => modal.remove(), 120);
        resolve(v);
      };
      ok.onclick = () => close((inp.value || "").trim() || defText);
      no.onclick = () => close(null);
      modal.addEventListener("click", (e) => {
        if (e.target === modal) close(null);
      });
      setTimeout(() => inp && inp.focus(), 10);
    });
  }

  function attachEndpoint(modalEl) {
    if (!modalEl) return;
    const input = modalEl.querySelector(
      'input[name="endpoint"], #bulk-endpoint',
    );
    if (!input || input.dataset.enhanced === "1") return;
    input.dataset.enhanced = "1";

    const row = document.createElement("div");
    row.className = "ep-row endpoint-presets-compact";
    row.innerHTML = `
      <div class="endpoint-presets-copy">
        <i class="fas fa-bookmark" aria-hidden="true"></i>
        <span><b>Saved endpoint</b><small>Select a preset only when this peer should override the interface default.</small></span>
      </div>
      <select id="ep-saved" class="input" aria-label="Saved endpoint">
        <option value="">No override — use interface default</option>
      </select>
      <button type="button" class="btn secondary" id="ep-apply" title="Use selected endpoint" aria-label="Use selected endpoint"><i class="fas fa-check"></i></button>
      <button type="button" class="btn secondary endpoint-preset-action" id="ep-save" title="Save current endpoint" aria-label="Save current endpoint"><i class="fas fa-save"></i></button>
      <button type="button" class="btn secondary danger endpoint-preset-action" id="ep-del" title="Delete selected endpoint" aria-label="Delete selected endpoint"><i class="fas fa-trash"></i></button>`;
    input.parentElement.appendChild(row);
    updateEndpointInheritanceUI();

    const fire = () => {
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.dispatchEvent(new Event("change", { bubbles: true }));
    };

    row.querySelector("#ep-save").addEventListener("click", async () => {
      const parsed = getEndpoint(input.value);
      if (!parsed || !parsed.host || !parsed.port) {
        toastSafe("Use host:port to save", "error");
        return;
      }
      const def = `${parsed.host}:${parsed.port}`;
      const label = await inputText("Label for this endpoint", def);
      if (label === null) return;
      try {
        const r = await fetch(api("/api/endpoint_presets"), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({ host: parsed.host, port: parsed.port, label }),
        });
        if (!r.ok) throw new Error("HTTP " + r.status);
        const j = await r.json();
        endpointPresets = j.presets || [];
        refreshSavedOptions();
        toastSafe("Saved", "success");
      } catch {
        toastSafe("Save failed", "error");
      }
    });
    function refreshSavedOptions() {
      const sel = row.querySelector("#ep-saved");
      const opts = (endpointPresets || [])
        .map(
          (p, idx) =>
            `<option value="${idx}">${peerEsc(p.label || `${p.host}:${p.port}`)} (${peerEsc(p.host)}:${peerEsc(p.port)})</option>`,
        )
        .join("");
      sel.innerHTML = `<option value="">No override — use interface default</option>${opts}`;
    }
    refreshSavedOptions();

    document.addEventListener("endpoint-presets-updated", refreshSavedOptions);

    row.querySelector("#ep-apply").addEventListener("click", () => {
      const sel = row.querySelector("#ep-saved");
      if (!sel.value) return;
      const p = endpointPresets[parseInt(sel.value, 10)];
      if (!p) return;
      input.value = `${p.host}:${p.port}`;
      fire();
    });

    row.querySelector("#ep-del").addEventListener("click", async () => {
      const sel = row.querySelector("#ep-saved");
      if (!sel.value) {
        toastSafe("Pick a saved endpoint", "error");
        return;
      }
      const p = endpointPresets[parseInt(sel.value, 10)];
      if (!p) return;
      const name = p.label || p.host + ":" + p.port;
      if (!(await confirmBoxIn(modalEl, `Delete endpoint preset “${name}”?`)))
        return;
      try {
        const r = await fetch(api("/api/endpoint_presets"), {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({ host: p.host, port: p.port }),
        });
        if (!r.ok) throw new Error("HTTP " + r.status);
        const j = await r.json();
        endpointPresets = j.presets || [];
        refreshSavedOptions();
        sel.value = "";
        toastSafe("Deleted", "success");
      } catch {
        toastSafe("Delete failed", "error");
      }
    });
  }
  const openMore = new Set();

  function closeSections(exceptId = null) {
    document.querySelectorAll(".peer-card").forEach((card) => {
      const id = String(card.dataset.id || "");
      if (!id) return;
      if (exceptId != null && String(exceptId) == id) return;

      const sec = card.querySelector(".peer-more-section");
      if (sec && !sec.hasAttribute("hidden")) sec.setAttribute("hidden", "");

      const btn = card.querySelector(".more-toggle");
      if (btn) btn.setAttribute("aria-expanded", "false");

      openMore.delete(id);
      card.classList.remove("peer-more-open");
    });
  }
  function wireContainedSelect(select) {
    if (!select || select.dataset.containedSelect === "1") return;
    select.dataset.containedSelect = "1";

    const collapse = () => {
      select.size = 1;
      select.classList.remove("is-expanded");
    };

    const expand = () => {
      const count = Math.max(1, Math.min(select.options.length || 1, 8));
      select.size = count;
      select.classList.add("is-expanded");
    };

    select.addEventListener("mousedown", (e) => {
      if (select.size > 1) return;
      e.preventDefault();
      expand();
      select.focus({ preventScroll: true });
    });

    select.addEventListener("focus", () => {
      if (select.matches(":hover")) expand();
    });

    select.addEventListener("change", () => {
      collapse();
      const hiddenAddr = document.getElementById("create-address");
      if (select.id === "create-address-select" && hiddenAddr) {
        hiddenAddr.value = select.value || "";
      }
    });

    select.addEventListener("blur", collapse);
    select.addEventListener("keydown", (e) => {
      if (e.key === "Escape" || e.key === "Enter") collapse();
    });
  }

  function wireContainedPickers() {
    wireContainedSelect(
      document.querySelector("#peer-modal #create-address-select"),
    );
    wireContainedSelect(document.querySelector("#bulk-modal #bulk-iface"));
  }

  function peerDetailInner(icon, label, value) {
    return `
    <span class="peer-detail-icon"><i class="fas fa-${icon}" aria-hidden="true"></i></span>
    <span class="peer-detail-copy">
      <span class="peer-detail-label">${label}</span>
      <span class="peer-detail-value">${value}</span>
    </span>`;
  }

  function peerDetailItem(cls, icon, label, value) {
    return `<div class="peer-detail-item ${cls}">${peerDetailInner(icon, label, value)}</div>`;
  }

  function peerProgressBar(p, ttl, started) {
    if (p.unlimited) return "";

    const limitMiB = toMiB(p.data_limit, p.limit_unit);
    const remainMiB = remainingMiB(p);
    const dataPct =
      Number.isFinite(limitMiB) && limitMiB > 0
        ? Math.max(0, Math.min(100, (remainMiB / limitMiB) * 100))
        : 0;

    let timePct = null;
    const totalSec = timeLimitCapSeconds(p);
    if (started && Number.isFinite(ttl) && totalSec > 0) {
      timePct = Math.max(0, Math.min(100, (ttl / totalSec) * 100));
    }

    return `
    <div class="peer-more-bars" aria-label="Peer limits">
      <div class="peer-limit-bar">
        <span>Data remaining</span>
        <div class="bar"><i class="data-bar" style="width:${dataPct.toFixed(1)}%"></i></div>
        <b>${dataPct.toFixed(0)}%</b>
      </div>
      <div class="peer-limit-bar time-progress">
        <span>Time remaining</span>
        <div class="bar"><i class="time-bar" style="width:${timePct == null ? 0 : timePct.toFixed(1)}%"></i></div>
        <b>${timePct == null ? "—" : `${timePct.toFixed(0)}%`}</b>
      </div>
    </div>`;
  }

  function peerAvatarMeta(p) {
    const raw = String(p?.name || p?.id || p?.public_key || '?').trim();
    const letter = (raw.match(/[A-Za-z0-9]/)?.[0] || '?').toUpperCase();
    let hash = 0;
    for (const ch of String(peerKey(p) ?? raw)) hash = ((hash << 5) - hash + ch.charCodeAt(0)) | 0;
    return { letter, tone: `tone-${Math.abs(hash) % 5 + 1}` };
  }

  function cardHTML(p, i) {
    const limitStr = fmtLimit(p);
    const usedStr = fmtAmountMiB(usedBytes(p) / 1048576, "Mi");
    const remainStr = p.unlimited
      ? `${usedStr} used`
      : fmtAmountMiB(remainingMiB(p), p.limit_unit);
    const timerStr = timeBadge(p);
    const epStr = endpointDisplay(p);
    const avatar = peerAvatarMeta(p);

    const first =
      p.first_used_at_display ||
      (p.first_used_at_ts != null
        ? fmtLocalTs(p.first_used_at_ts)
        : p.first_used_at
          ? fmtLocalTs(tsFrom(p.first_used_at))
          : "–");
    const created =
      p.created_at_display ||
      (p.created_at_ts != null
        ? fmtLocalTs(p.created_at_ts)
        : p.created_at
          ? fmtLocalTs(tsFrom(p.created_at))
          : "–");

    const expTs = effectiveExpiryTs(p);
    const exp = p.expires_at_display || (expTs ? fmtLocalTs(expTs) : "–");
    const ttl =
      p.ttl_seconds != null
        ? p.ttl_seconds
        : expTs
          ? Math.max(0, expTs - nowSec())
          : null;
    const activeSince = first;
    const remainTime = p.unlimited
      ? activeSince !== "–"
        ? `Active since ${activeSince}`
        : "Unlimited · not used yet"
      : ttl != null
        ? prettyTtl(ttl)
        : "–";

    const totalBytes = usedBytes(p);
    const totalMiB = Math.round(totalBytes / 1048576);
    const totalStr = fmtAmountMiB(totalMiB, "Mi");

    const started =
      !p.start_on_first_use || p.first_used_at_ts != null || !!p.first_used_at;

    const dataCapMiB = toMiB(p.data_limit, p.limit_unit);
    const dataRemainMiB = remainingMiB(p);
    const dataRemainPct = p.unlimited
      ? 100
      : Number.isFinite(dataCapMiB) && dataCapMiB > 0
        ? Math.max(0, Math.min(100, (dataRemainMiB / dataCapMiB) * 100))
        : 0;
    const timeCapSeconds = timeLimitCapSeconds(p);
    const timeRemainPct = p.unlimited
      ? 100
      : started && Number.isFinite(ttl) && timeCapSeconds > 0
        ? Math.max(0, Math.min(100, (ttl / timeCapSeconds) * 100))
        : 0;
    const createdSortTs = Number(
      p.created_at_ts != null
        ? p.created_at_ts
        : p.created_at
          ? tsFrom(p.created_at)
          : 0,
    ) || 0;

    const capLabel = "Time limit";
    const capTail =
      !started && p.start_on_first_use ? " (starts on first use)" : "";

    const isOpen = openMore.has(peerDomKey(p));

    const cStatus = connStatus(p);
    const pStatus = panelStatus(p);
    const depleted = isDepleting(p);
    const blocked = isBlocked(p);
    const pKey = peerEsc(peerKey(p) ?? p.id ?? p.public_key ?? "");

    return `
  <div class="peer-card"
       data-id="${pKey}"
       data-status="${cStatus}"
       data-panel-status="${pStatus}"
       data-blocked="${blocked ? "1" : "0"}"
       data-depleting="${depleted ? "1" : "0"}"
       data-owner-type="${p.reseller_owner ? "reseller" : "admin"}" data-owner-name="${peerEsc(p.reseller_owner?.username || "Administrator")}"
       data-name="${peerEsc((p.name || "").toLowerCase())}"
       data-phone="${peerEsc((p.phone_number || "").toLowerCase())}"
       data-tg="${peerEsc((p.telegram_id || "").toLowerCase())}"
       data-address="${peerEsc((p.address || "").toLowerCase())}"
       data-endpoint="${peerEsc((epStr || "").toLowerCase())}"
       data-iface="${p.iface || ""}"
       data-order="${i}"
       data-created="${createdSortTs}"
       data-expiry="${Number(expTs || 0)}"
       data-used="${Number(totalBytes || 0)}">

    <div class="peer-main peer-main-nowrap">
      <span class="peer-index">${i + 1})</span>

      <div class="peer-identity-block peer-row-identity">
        <span class="peer-avatar ${avatar.tone}" aria-hidden="true">${peerEsc(avatar.letter)}</span>
        <div class="peer-identity-copy">
          <span class="peer-name" title="${peerEsc(p.name || "")}">${peerEsc(p.name || "")}</span>
          <span class="peer-owner-label">${p.reseller_owner ? "Reseller · " + peerEsc(p.reseller_owner.username) : "Administrator"}</span>
          <span class="peer-iface-line"><i class="fas fa-network-wired"></i>${peerEsc(p.iface || "—")}</span>
        </div>
        <div class="peer-row-status">${peerTagsHTML(p)}</div>
      </div>

      <div class="peer-live-block peer-row-traffic">
        <span class="peer-row-label">Traffic</span>
        <div class="peer-traffic">
          <span><i class="fas fa-download"></i><b class="rx">${(p.runtime_sample_available === false ? "—" : String(p.rx || "0"))}</b><small>MiB RX</small></span>
          <span><i class="fas fa-upload"></i><b class="tx">${(p.runtime_sample_available === false ? "—" : String(p.tx || "0"))}</b><small>MiB TX</small></span>
        </div>
      </div>

      <div class="peer-usage-block peer-row-usage">
        <span class="peer-row-label">Usage &amp; expiry</span>
        <div class="peer-limit-head">
          <div class="peer-data" title="${p.unlimited ? `${usedStr} used · No data cap` : `${remainStr} remaining · ${limitStr} limit`}">
            <i class="fas fa-database"></i>
            <span class="data-summary">${p.unlimited ? `${usedStr} used · No cap` : `${remainStr} left · ${limitStr} limit`}</span>
          </div>
          <div class="peer-timer" title="${
            p.unlimited && activeSince !== "–"
              ? `Active since ${activeSince}`
              : timerStr
          }">
            <i class="fas fa-clock"></i>
            <span class="timer-text">${timerStr}</span>
          </div>
        </div>
        ${(() => {
          const remainingPct = p.unlimited ? 100 : Math.max(0, Math.min(100, dataRemainPct));
          const usedPct = p.unlimited ? 0 : Math.max(0, Math.min(100, 100 - remainingPct));
          const usageTone = p.unlimited
            ? 'usage-unlimited'
            : remainingPct <= 10
              ? 'usage-danger'
              : remainingPct <= 25
                ? 'usage-warning'
                : 'usage-normal';
          return `<div class="peer-usage-meter ${usageTone}" title="${p.unlimited ? 'Unlimited data remaining' : `${remainingPct.toFixed(0)}% remaining · ${usedPct.toFixed(0)}% used`}" data-remaining-pct="${remainingPct.toFixed(1)}">
            <span class="peer-usage-meter-label">Remaining</span>
            <span class="peer-usage-meter-track" role="progressbar" aria-label="Data remaining" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${remainingPct.toFixed(0)}"><i style="width:${remainingPct.toFixed(1)}%"></i></span>
            <em>${p.unlimited ? 'Unlimited' : `${remainingPct.toFixed(0)}%`}</em>
          </div>`;
        })()}
      </div>

      <div class="peer-network-block peer-row-network">
        <span class="peer-row-label">Network</span>
        <div class="peer-address-line" title="${peerEsc(p.address || "")}">
          <i class="fas fa-network-wired"></i><span class="address">${peerEsc(p.address || "—")}</span>
        </div>
        <div class="endpoint-wrap"${epStr ? "" : ' style="display:none"'} title="${peerEsc(epStr)}">
          <i class="fas fa-globe"></i><span class="endpoint">${peerEsc(epStr)}</span>
        </div>
      </div>

      <div class="peer-info-wrap" data-id="${pKey}">
        <button
          type="button"
          class="more-toggle icon-only"
          data-id="${pKey}"
          title="Peer details and actions"
          aria-label="Peer details and actions"
          aria-expanded="${isOpen ? "true" : "false"}"
        >
          <i class="fas fa-ellipsis" aria-hidden="true"></i>
          <span class="sr-only">Peer details and actions</span>
        </button>
      </div>
    </div>

    <div class="peer-more-section" ${isOpen ? "" : "hidden"}>
      <div class="peer-more-hdr">
        <div class="peer-more-title"><i class="fas fa-info-circle" aria-hidden="true"></i> More information</div>
        <button type="button" class="more-close icon-only" data-id="${pKey}" title="Close" aria-label="Close">
          <i class="fas fa-times" aria-hidden="true"></i>
        </button>
      </div>

      ${peerProgressBar(p, ttl, started)}

      <div class="peer-more-grid">
        ${peerDetailItem("mi-limit", "database", "Limit", limitStr)}
        ${peerDetailItem("mi-remain", "hourglass-half", "Time remaining", remainTime)}
        ${peerDetailItem("mi-days", "calendar-alt", capLabel, `${fmtDaysOrHours(p.time_limit_days)}${capTail}`)}
        ${peerDetailItem("mi-first", "play-circle", "First used", first)}
        ${peerDetailItem("mi-created", "calendar-plus", "Created", created)}
        ${peerDetailItem("mi-exp", "calendar-times", "Expires", exp)}
        ${peerDetailItem("mi-total", "exchange-alt", "Total usage", totalStr)}
        ${peerDetailItem("mi-phone", "phone", "Phone", peerEsc(p.phone_number || "–"))}
        ${peerDetailItem("mi-tg", "paper-plane", "Telegram", peerEsc(p.telegram_id || "–"))}
        ${peerDetailItem("mi-iface", "network-wired", "Interface", `<span class="mi-iface-name">${peerEsc(p.iface || "–")}</span>`)}
      </div>
    </div>

    <div class="peer-actions-row">
      <div class="peer-actions peer-action-dock" role="group" aria-label="Peer actions">
        <button type="button" class="peer-action-button" data-peer-action="edit" title="Edit peer" aria-label="Edit peer" data-id="${pKey}"><i class="fas fa-edit" aria-hidden="true"></i><span class="peer-action-label">Edit</span></button>
        <button type="button" class="peer-action-button" data-peer-action="logs" title="Peer logs" aria-label="Peer logs" data-id="${pKey}"><i class="fas fa-list" aria-hidden="true"></i><span class="peer-action-label">Logs</span></button>
        ${window.RESELLER_PERMISSIONS?.includes('manage_content_protection') && !p.subscription_id && Number.isSafeInteger(Number(p.id)) && Number(p.id)>0 ? `<a class="peer-action-button" href="/r/adguard?kind=peers&amp;customer=${Number(p.id)}" title="AdGuard protection"><i class="fas fa-shield-halved" aria-hidden="true"></i><span class="peer-action-label">AdGuard</span></a>` : ''}
        ${window.WG_PANEL_IS_ADMIN ? `<button type="button" class="peer-action-button peer-diagnose-action" data-peer-action="diagnose" title="Diagnose connection" aria-label="Diagnose connection" data-id="${pKey}"><i class="fas fa-stethoscope" aria-hidden="true"></i><span class="peer-action-label">Diagnose</span></button>` : ""}
        <button type="button" class="peer-action-button" data-peer-action="download" title="Download config" aria-label="Download config" data-id="${pKey}"><i class="fas fa-download" aria-hidden="true"></i><span class="peer-action-label">Download</span></button>
        <button type="button" class="peer-action-button" data-peer-action="qr" title="Show QR and download" aria-label="Show QR and download" data-id="${pKey}"><i class="fas fa-qrcode" aria-hidden="true"></i><span class="peer-action-label">QR code</span></button>
        <button type="button" class="peer-action-button" data-peer-action="link" title="Copy user link" aria-label="Copy user link" data-id="${pKey}"><i class="fas fa-link" aria-hidden="true"></i><span class="peer-action-label">User link</span></button>
        <button type="button" class="peer-action-button" data-peer-action="enable" title="Enable peer" aria-label="Enable peer" data-id="${pKey}" ${pStatus === "online" ? "hidden" : ""}><i class="fas fa-play" aria-hidden="true"></i><span class="peer-action-label">Enable</span></button>
        <button type="button" class="peer-action-button" data-peer-action="disable" title="Disable peer" aria-label="Disable peer" data-id="${pKey}" ${pStatus === "online" ? "" : "hidden"}><i class="fas fa-ban" aria-hidden="true"></i><span class="peer-action-label">Disable</span></button>
        <button type="button" class="peer-action-button" data-peer-action="reset-data" title="Reset data" aria-label="Reset data" data-id="${pKey}"><i class="fas fa-tachometer-alt" aria-hidden="true"></i><span class="peer-action-label">Reset data</span></button>
        <button type="button" class="peer-action-button" data-peer-action="reset-timer" title="Reset timer" aria-label="Reset timer" data-id="${pKey}"><i class="fas fa-history" aria-hidden="true"></i><span class="peer-action-label">Reset timer</span></button>
        <button type="button" class="peer-action-button" data-peer-action="delete" title="Delete peer" aria-label="Delete peer" data-id="${pKey}"><i class="fas fa-trash" aria-hidden="true"></i><span class="peer-action-label">Delete</span></button>
      </div>
    </div>

    <button type="button" class="peer-mobile-manage" data-peer-manage="${pKey}" aria-label="Manage peer ${peerEsc(p.name || "")}">
      <span class="peer-mobile-manage-main"><i class="fas fa-sliders" aria-hidden="true"></i><b>Manage peer</b></span>
      <span class="peer-mobile-manage-arrow" aria-hidden="true"><i class="fas fa-chevron-down"></i></span>
    </button>

  </div>`;
  }

  function ensureMobilePeerActionSheet() {
    let sheet = document.getElementById("peer-mobile-action-sheet");
    if (sheet) return sheet;

    sheet = document.createElement("div");
    sheet.id = "peer-mobile-action-sheet";
    sheet.className = "peer-mobile-action-sheet";
    sheet.hidden = true;
    sheet.innerHTML = `
    <div class="peer-mobile-action-backdrop" data-peer-sheet-close></div>
    <section class="peer-mobile-action-panel" role="dialog" aria-modal="true" aria-labelledby="peer-mobile-action-title">
      <div class="peer-mobile-action-handle" aria-hidden="true"></div>
      <header class="peer-mobile-action-header">
        <div>
          <small>Peer actions</small>
          <h3 id="peer-mobile-action-title">Manage peer</h3>
        </div>
        <button type="button" class="peer-mobile-action-close" data-peer-sheet-close aria-label="Close peer actions"><i class="fas fa-xmark"></i></button>
      </header>
      <div class="peer-mobile-action-list"></div>
    </section>`;
    document.body.appendChild(sheet);

    const close = () => {
      sheet.hidden = true;
      sheet.classList.remove("open");
      document.body.classList.remove("peer-mobile-sheet-open");
      delete sheet.dataset.peerId;
    };

    sheet.addEventListener("click", async (event) => {
      if (event.target.closest("[data-peer-sheet-close]")) {
        event.preventDefault();
        close();
        return;
      }

      const item = event.target.closest("button[data-mobile-peer-action]");
      if (!item) return;

      event.preventDefault();
      event.stopPropagation();

      const peerId = sheet.dataset.peerId || "";
      const action = item.dataset.mobilePeerAction || "";
      if (!peerId || !action) return;

      const card = document.querySelector(
        `.peer-card[data-id="${CSS.escape(peerId)}"]`,
      );
      const source = card?.querySelector(
        `button[data-peer-action="${CSS.escape(action)}"]`,
      );
      if (!source) {
        toastSafe("That peer action is not available right now.", "warning");
        return;
      }

      close();

      await new Promise((resolve) =>
        setTimeout(resolve, action === "delete" ? 180 : 80),
      );

      await clickList({
        target: source,
        preventDefault() {},
        stopPropagation() {},
        stopImmediatePropagation() {},
        ctrlKey: false,
        metaKey: false,
        button: 0,
      });
    });

    sheet.closeSheet = close;
    return sheet;
  }

  function openMobilePeerActionSheet(card) {
    if (!card) return;
    const sheet = ensureMobilePeerActionSheet();
    const peerId = String(card.dataset.id || "");
    const peer = findPeer(peerId) || {};
    const list = sheet.querySelector(".peer-mobile-action-list");
    const title = sheet.querySelector("#peer-mobile-action-title");
    if (!list) return;

    sheet.dataset.peerId = peerId;
    if (title)
      title.textContent = peer.name ? `Manage ${peer.name}` : "Manage peer";

    const defs = [
      ["edit", "fa-pen-to-square", "Edit", "Change peer settings"],
      ["logs", "fa-list", "Logs", "View peer activity"],
      ...(window.WG_PANEL_IS_ADMIN ? [["diagnose", "fa-stethoscope", "Diagnose", "Check this peer connection path"]] : []),
      ["download", "fa-download", "Download", "Download WireGuard config"],
      ["qr", "fa-qrcode", "QR code", "Show QR and config tools"],
      ["link", "fa-link", "User link", "Copy the public user link"],
      [
        panelStatus(peer) === "online" ? "disable" : "enable",
        panelStatus(peer) === "online" ? "fa-ban" : "fa-play",
        panelStatus(peer) === "online" ? "Disable" : "Enable",
        panelStatus(peer) === "online"
          ? "Disable this peer"
          : "Enable this peer",
      ],
      [
        "reset-data",
        "fa-gauge-high",
        "Reset data",
        "Clear used traffic counter",
      ],
      [
        "reset-timer",
        "fa-clock-rotate-left",
        "Reset timer",
        "Restart peer time allowance",
      ],
      ["delete", "fa-trash", "Delete", "Permanently remove this peer"],
    ];

    list.innerHTML = defs
      .map(
        ([action, icon, label, hint]) => `
    <button type="button" class="peer-mobile-action-item${action === "delete" ? " danger" : ""}" data-mobile-peer-action="${action}">
      <span class="peer-mobile-action-item-icon"><i class="fas ${icon}" aria-hidden="true"></i></span>
      <span class="peer-mobile-action-item-copy"><b>${label}</b><small>${hint}</small></span>
      <i class="fas fa-chevron-right peer-mobile-action-item-arrow" aria-hidden="true"></i>
    </button>`,
      )
      .join("");

    if(window.RESELLER_PERMISSIONS?.includes('manage_content_protection') && !peer.subscription_id && Number.isSafeInteger(Number(peer.id)) && Number(peer.id)>0){const a=document.createElement('a');a.className='peer-mobile-action-item';a.href='/r/adguard?kind=peers&customer='+Number(peer.id);a.innerHTML='<span class="peer-mobile-action-item-icon"><i class="fas fa-shield-halved" aria-hidden="true"></i></span><span class="peer-mobile-action-item-copy"><b>AdGuard</b><small>Manage customer protection</small></span>';list.prepend(a);}
    sheet.hidden = false;
    requestAnimationFrame(() => sheet.classList.add("open"));
    document.body.classList.add("peer-mobile-sheet-open");
  }

  document.addEventListener(
    "click",
    (event) => {
      const manage = event.target.closest(".peer-mobile-manage");
      if (!manage) return;
      if (!window.matchMedia("(max-width: 820px)").matches) return;
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
      openMobilePeerActionSheet(manage.closest(".peer-card"));
    },
    true,
  );

  function ensureStablePeerActionDockStyle() {
    if (document.getElementById("peer-action-dock-stable-style")) return;

    const style = document.createElement("style");
    style.id = "peer-action-dock-stable-style";
    style.textContent = `
    .peer-owner-label{display:block;font-size:10px;color:var(--pf-muted,var(--muted));overflow-wrap:anywhere}
    @media(min-width:1100px){html[data-design][data-theme] body.peers-page .peer-filter-row{grid-template-columns:minmax(200px,1.7fr) repeat(3,minmax(120px,.7fr)) auto!important}}
    
    .peer-card {
      position: relative !important;
    }

    .peer-card .peer-actions-row {
      display: flex !important;
      width: 100% !important;
      min-height: 42px !important;
      height: 42px !important;
      max-height: 42px !important;
      margin: 0 !important;
      padding: 5px 8px !important;
      overflow: visible !important;

      opacity: 0 !important;
      visibility: hidden !important;
      pointer-events: none !important;
      transform: none !important;

      transition:
        opacity 120ms ease,
        visibility 0s linear 120ms !important;
    }

    .peer-card:hover .peer-actions-row,
    .peer-card:focus-within .peer-actions-row,
    .peer-card.peer-actions-open .peer-actions-row,
    .peer-card.peer-actions-locked .peer-actions-row {
      opacity: 1 !important;
      visibility: visible !important;
      pointer-events: auto !important;
      transform: none !important;
      transition:
        opacity 120ms ease,
        visibility 0s !important;
    }

    .peer-card .peer-action-dock {
      display: flex !important;
      width: 100% !important;
      min-height: 32px !important;
      align-items: center !important;
      justify-content: flex-end !important;
      flex-wrap: nowrap !important;
      gap: 6px !important;
      margin: 0 !important;
      padding: 0 !important;
      overflow-x: auto !important;
      overflow-y: hidden !important;
      scrollbar-width: thin;
    }

    .peer-card .peer-action-dock > button {
      flex: 0 0 auto !important;
    }

    @media (max-width: 980px), (hover: none), (pointer: coarse) {
      .peer-card .peer-action-dock > button {
        position: static !important;
        inset: auto !important;
        top: auto !important;
        right: auto !important;
        bottom: auto !important;
        left: auto !important;
        transform: none !important;
        translate: none !important;
        z-index: auto !important;
        pointer-events: auto !important;
        touch-action: manipulation !important;
      }
    }

    .peer-card.peer-action-busy .peer-actions-row {
      opacity: 1 !important;
      visibility: visible !important;
      pointer-events: auto !important;
    }

    .peer-card.peer-action-busy .peer-action-dock > button {
      pointer-events: none !important;
    }

    @media (hover: none), (pointer: coarse) {
      .peer-card .peer-actions-row {
        opacity: 1 !important;
        visibility: visible !important;
        pointer-events: auto !important;
      }
    }

    @media (max-width: 820px) {
      .peer-card .peer-actions-row {
        height: auto !important;
        max-height: none !important;
        min-height: 0 !important;
        padding: 7px 8px 9px !important;
        overflow: visible !important;
        opacity: 1 !important;
        visibility: visible !important;
        pointer-events: auto !important;
      }
      .peer-card .peer-action-dock {
        display: grid !important;
        grid-template-columns: repeat(3, minmax(0, 1fr)) !important;
        gap: 6px !important;
        min-height: 0 !important;
        overflow: visible !important;
      }
      .peer-card .peer-action-dock > button {
        width: 100% !important;
        min-width: 0 !important;
        height: 42px !important;
      }
    }
    .peer-card .peer-action-dock > button > i,
    .peer-card .peer-action-dock > button > .peer-action-label {
      pointer-events: none !important;
    }
    .peer-action-label { display: none; }
    @media (max-width: 820px), (hover: none) and (pointer: coarse) {
      .peer-action-label {
        display: inline !important;
        min-width: 0 !important;
        overflow: hidden !important;
        text-overflow: ellipsis !important;
        white-space: nowrap !important;
        font-size: 10px !important;
        font-weight: 800 !important;
      }
      .peer-card .peer-action-dock > button {
        display: flex !important;
        align-items: center !important;
        justify-content: flex-start !important;
        gap: 7px !important;
        padding: 0 9px !important;
      }
    }
    @media (max-width: 520px) {
      .peer-card .peer-action-dock {
        grid-template-columns: repeat(2, minmax(0, 1fr)) !important;
      }
    }
  `;

    document.head.appendChild(style);

    if (!document.getElementById("peer-mobile-action-mode-style")) {
      const mobileStyle = document.createElement("style");
      mobileStyle.id = "peer-mobile-action-mode-style";
      mobileStyle.textContent = `
      .peer-mobile-manage { display: none !important; }
      @media (max-width: 820px) {
        .peer-card > .peer-actions-row {
          display: none !important;
          height: 0 !important; min-height: 0 !important; max-height: 0 !important;
          padding: 0 !important; margin: 0 !important; border: 0 !important;
          opacity: 0 !important; visibility: hidden !important; pointer-events: none !important;
          overflow: hidden !important;
        }
        .peer-card > .peer-mobile-manage { display: flex !important; }
      }
    `;
      document.head.appendChild(mobileStyle);
    }
  }

  function unlockPeerActionCards() {
    document
      .querySelectorAll(
        ".peer-card.peer-actions-locked, .peer-card.peer-action-busy",
      )
      .forEach((card) => {
        card.classList.remove("peer-actions-locked", "peer-action-busy");

        if (!card.matches(":hover") && !card.contains(document.activeElement)) {
          card.classList.remove("peer-actions-open");
        }
      });
  }

  function hover(card) {
    if (!card) return;

    ensureStablePeerActionDockStyle();

    if (card.dataset.enhancedToolbar === "1") return;
    card.dataset.enhancedToolbar = "1";

    let closeTimer = null;

    const cancelClose = () => {
      if (closeTimer) {
        clearTimeout(closeTimer);
        closeTimer = null;
      }
    };

    const keepOpen = () => {
      cancelClose();
      card.classList.add("peer-actions-open");
    };

    const mayClose = () => {
      cancelClose();

      closeTimer = setTimeout(() => {
        const locked =
          card.classList.contains("peer-actions-locked") ||
          card.classList.contains("peer-action-busy");

        const modalOpen = !!document.querySelector(
          '.modal.open, .peer-confirm-overlay.open, .peer-confirm-overlay[style*="display: flex"]',
        );

        const pointerInside = card.matches(":hover");
        const focusInside = card.contains(document.activeElement);

        if (!locked && !modalOpen && !pointerInside && !focusInside) {
          card.classList.remove("peer-actions-open");
        }
      }, 350);
    };

    card.addEventListener("pointerenter", keepOpen);
    card.addEventListener("pointermove", keepOpen);
    card.addEventListener("pointerleave", mayClose);

    card.addEventListener("focusin", keepOpen);
    card.addEventListener("focusout", mayClose);

    card.addEventListener(
      "pointerdown",
      (event) => {
        const action = event.target.closest(
          ".peer-actions-row button[data-peer-action], .peer-info-wrap button",
        );

        if (!action) return;

        keepOpen();
        card.classList.add("peer-actions-locked");





        setTimeout(() => {
          const modalOpen = !!document.querySelector(
            '.modal.open, .peer-confirm-overlay.open, .peer-confirm-overlay[style*="display: flex"]',
          );

          if (!modalOpen && !card.classList.contains("peer-action-busy")) {
            card.classList.remove("peer-actions-locked");
            mayClose();
          }
        }, 900);
      },
      true,
    );

    card.addEventListener("click", (event) => {
      if (event.target.closest(".peer-actions-row, .peer-info-wrap")) {
        keepOpen();
      }
    });
  }

  // Nova is a separate presentation of the authorized, scoped peer inventory.
  // Original cards, form handlers, filters and permission selectors remain authoritative.
  const novaPeerState = {scope:null, ready:false, selected:null, tab:'overview', baseline:null, points:[], range:300, latest:null, stale:false};
  const novaOn = () => document.documentElement.dataset.layout === 'nova';
  const novaBytes = b => fmtAmountMiB(Number(b)/1048576, 'Mi');
  function novaRuntime(p, direction) {
    if (p.runtime_sample_available === false) return null;
    const raw = p[direction+'_bytes'];
    // Do not derive rates from rounded MiB or missing runtime counters.
    return raw != null && raw !== '' && Number.isSafeInteger(Number(raw)) && Number(raw)>=0 ? Number(raw) : null;
  }
  function novaTransfer(p, dir) {
    const v=novaRuntime(p,dir);
    if(v!==null) return novaBytes(v);
    const n=p[dir] ?? p[dir+'_mib'];
    return p.runtime_sample_available!==false && n!=null && n!=='' && Number.isFinite(Number(n)) ? fmtAmountMiB(Number(n),'Mi') : '—';
  }
  function novaQuota(p) {
    const used=usedBytes(p), cap=toMiB(p.data_limit,p.limit_unit)*1048576;
    if(p.unlimited) return `<strong>${novaBytes(used)}</strong><small>No data cap</small>`;
    if(!Number.isFinite(cap)||cap<=0) return `<strong>${novaBytes(used)}</strong><small>Limit not reported</small>`;
    const pct=Math.min(100,Math.max(0,100*used/cap));
    return `<strong>${novaBytes(used)} <small>/ ${novaBytes(cap)}</small></strong><progress max="100" value="${pct}" aria-label="Data used"></progress><small>${novaBytes(Math.max(0,cap-used))} left</small>`;
  }
  function novaStatus(p) {
    const state=panelStatus(p), online=connStatus(p)==='online';
    const label=state==='blocked'?'Blocked':state!=='online'?'Disabled':online?'Online':'Offline';
    return `<span class="nova-peer-pill ${label.toLowerCase()}"><i></i>${label}</span>`;
  }
  function novaExpiry(p) {
    if(p.unlimited) return 'No expiry';
    if(!itStarted(p)) return 'On first use';
    const exp=effectiveExpiryTs(p);
    return p.expires_at_display || (exp?fmtLocalTs(exp):'—');
  }
  function novaFirst(p) {return p.first_used_at_display || (p.first_used_at_ts?fmtLocalTs(p.first_used_at_ts):p.first_used_at?fmtLocalTs(tsFrom(p.first_used_at)):'Not recorded');}
  function novaProtocolBadge(p) {
    const protocol = p.protocol;
    return protocol === "amneziawg" || protocol === "awg" ? '<span class="nova-proto awg">AWG</span>' : protocol === "wireguard" || protocol === "wg" ? '<span class="nova-proto wg">WG</span>' : '';
  }
  function novaPeerRow(card,p) {
    // Build for all modes so switching layouts needs no new fetch or backend state.
    if(!document.getElementById('nova-peer-inspector')) return;
    let row=card.querySelector('.nova-peer-row');
    if(!row){row=document.createElement('div');row.className='nova-peer-row';card.prepend(row);}
    const key=peerEsc(peerDomKey(p)), avatar=peerAvatarMeta(p);
    const name=peerEsc(p.name||'Unnamed peer'), owner=peerEsc(p.reseller_owner?.username||'Administrator');
    const markup=`<button type="button" class="nova-peer-select" data-nova-select="${key}" aria-pressed="${novaPeerState.selected===peerDomKey(p)}"><span class="nova-peer-avatar ${avatar.tone}">${peerEsc(avatar.letter)}</span><span><strong>${name}</strong><small>${owner}</small></span></button><div class="nova-peer-cell nova-row-status">${novaStatus(p)}${panelStatus(p)==='online'?'<small>Enabled</small>':''}${isDepleting(p)?'<small class="nova-near-limit">Near limit</small>':''}</div><div class="nova-peer-cell nova-row-network"><strong>${peerEsc(p.address||'—')} ${novaProtocolBadge(p)}</strong><small title="${peerEsc(endpointDisplay(p))}">${peerEsc(endpointDisplay(p)||'—')}</small></div><div class="nova-peer-cell nova-row-transfer"><span><i class="fas fa-arrow-down"></i>${novaTransfer(p,'rx')}</span><span><i class="fas fa-arrow-up"></i>${novaTransfer(p,'tx')}</span></div><div class="nova-peer-cell nova-row-quota">${novaQuota(p)}</div><div class="nova-peer-cell nova-row-expiry">${peerEsc(novaExpiry(p))}</div><button type="button" class="nova-peer-more" data-nova-tools="${key}" aria-label="Manage ${name}" title="Peer actions" aria-haspopup="dialog"><i class="fas fa-ellipsis"></i></button>`;
    if(row.dataset.novaMarkup!==markup){if(window.WGWorkspace&&row.childNodes.length){const next=document.createElement('div');next.className=row.className;next.innerHTML=markup;window.WGWorkspace.patch(row,next);}else row.innerHTML=markup;row.dataset.novaMarkup=markup;}
  }
  function novaCard(key){return $$('.peers-container .peer-card').find(c=>c.dataset.id===String(key));}
  function novaAllowed(card,act,checkPermissions=true) {
    if(!card)return null;
    if(window.WGTeamActionAllowed&&!window.WGTeamActionAllowed(act,'peer'))return null;
    if(document.documentElement.hasAttribute('data-reseller-workspace')&&!window.applyResellerPermissions)return null;
    if(checkPermissions)window.applyResellerPermissions?.(card);
    if(!['edit','qr','enable','disable','delete','download','link','logs','diagnose','reset-data','reset-timer'].includes(act))return null;
    const b=card.querySelector(`.peer-actions-row [data-peer-action="${act}"]`);
    return b&&!b.hidden&&!b.disabled&&b.style.display!=='none'?b:null;
  }
  // The same action menu is opened from the row or the inspector. It lives
  // outside the refreshed inventory so polling never replaces a focused item.
  let novaMenu=null, novaMenuKey=null, novaMenuAnchor=null;
  let novaLogView=null;
  function novaCloseMenu() { if(novaMenu?.open)novaMenu.close(); }
  function novaClearLogView(){novaLogView?.controller?.abort();novaLogView=null;}
  function novaMenuItems(card,p){
    const group=(title,items)=>{
      const rows=items.filter(([action])=>novaAllowed(card,action,false)).map(([action,label,icon,tone=''])=>`<button type="button" class="nova-menu-item ${tone}" data-nova-action="${action}"><i class="fas ${icon}" aria-hidden="true"></i><span>${label}</span></button>`).join('');
      return rows?`<section class="nova-menu-group"><h3>${title}</h3>${rows}</section>`:'';
    };
    return [window.RESELLER_PERMISSIONS?.includes('manage_content_protection') && !p.subscription_id && Number.isSafeInteger(Number(p.id)) && Number(p.id)>0 ? `<section class="nova-menu-group"><h3>Protection</h3><a class="nova-menu-item" href="/r/adguard?kind=peers&amp;customer=${Number(p.id)}"><i class="fas fa-shield-halved"></i><span>AdGuard protection</span></a></section>` : '',group('Management',[['edit','Edit peer','fa-pen'],panelStatus(p)==='online'?['disable','Disable access','fa-ban','caution']:['enable','Enable access','fa-play']]),group('Configuration',[['download','Download configuration','fa-download'],['qr','Show QR code','fa-qrcode'],['link','Copy user link','fa-link']]),group('Activity &amp; maintenance',[['logs','View activity logs','fa-list'],['diagnose','Diagnose connection','fa-stethoscope'],['reset-data','Reset data usage','fa-gauge','caution'],['reset-timer','Reset validity timer','fa-clock','caution']]),group('Danger zone',[['delete','Delete peer','fa-trash','danger']])].join('');
  }
  function novaOpenMenu(anchor){
    const key=novaPeerState.selected,card=novaCard(key),p=card&&findPeer(key);
    if(!p||card.style.display==='none'||card.dataset._match!=='1'||card.classList.contains('peer-action-busy'))return;
    window.applyResellerPermissions?.(card);
    const items=novaMenuItems(card,p);
    if(!novaMenu){
      novaMenu=document.createElement('dialog');novaMenu.id='nova-peer-action-menu';novaMenu.setAttribute('aria-labelledby','nova-peer-menu-title');document.body.append(novaMenu);
      novaMenu.addEventListener('click',e=>{if(e.target===novaMenu||e.target.closest('[data-nova-menu-close]'))novaCloseMenu();});
      novaMenu.addEventListener('close',()=>{if(novaMenu.open)return;const previous=novaMenuAnchor;novaMenuKey=null;novaMenuAnchor=null;if(previous?.isConnected){previous.setAttribute('aria-expanded','false');if(document.activeElement===document.body)previous.focus({preventScroll:true});}});
    }
    if(novaMenu.open)novaCloseMenu();
    novaMenuKey=key;novaMenuAnchor=anchor;anchor.setAttribute('aria-expanded','true');
    novaMenu.innerHTML=`<div class="nova-menu-shell"><header class="nova-menu-head"><div><strong id="nova-peer-menu-title">Peer actions</strong><small>${peerEsc(p.name||'Unnamed peer')} · ${peerEsc(p.address||'—')}</small></div><button type="button" data-nova-menu-close aria-label="Close peer actions"><i class="fas fa-times" aria-hidden="true"></i></button></header><div class="nova-menu-list">${items||'<p class="nova-menu-empty">No actions available in this workspace.</p>'}</div></div>`;
    novaMenu.style.removeProperty('--na-peer-menu-max');
    novaMenu.showModal();
    const rect=anchor.getBoundingClientRect(),width=novaMenu.offsetWidth;
    const below=Math.max(0,innerHeight-rect.bottom-14),above=Math.max(0,rect.top-14);
    const up=below<novaMenu.offsetHeight&&above>below;
    if(!matchMedia('(max-width:740px)').matches)novaMenu.style.setProperty('--na-peer-menu-max',`${Math.max(80,innerHeight-16)}px`);
    const height=novaMenu.offsetHeight;
    novaMenu.style.setProperty('--nova-menu-x',`${Math.max(8,Math.min(document.documentElement.clientWidth-width-8,rect.right-width))}px`);
    novaMenu.style.setProperty('--nova-menu-y',`${Math.max(8,Math.min(innerHeight-height-8,up?rect.top-height-6:rect.bottom+6))}px`);
    novaMenu.querySelector('[data-nova-menu-close]').focus({preventScroll:true});
  }
  function novaLoadLogs(card){
    const key=novaPeerState.selected,scope=novaPeerState.scope;
    if(!novaAllowed(card,'logs',false))return;
    if(novaLogView?.key===key&&novaLogView.scope===scope)return;
    novaClearLogView();
    const controller=new AbortController(),view={key,scope,controller,state:'loading',events:[]};novaLogView=view;
    fetch(api(apiPeerPath(key,'/logs')),{credentials:'same-origin',signal:controller.signal}).then(r=>{if(!r.ok)throw new Error('Logs unavailable');return r.json();}).then(data=>{
      if(novaLogView!==view)return;
      if(!Array.isArray(data?.logs))throw new Error('Invalid logs');
      const eventTime=l=>typeof l.time==='number'?normEpoch(l.time):tsFrom(l.time)||0;view.events=data.logs.filter(l=>l&&typeof l==='object').slice().sort((a,b)=>eventTime(b)-eventTime(a)).slice(0,8);view.state='ready';
    }).catch(()=>{if(novaLogView===view)view.state='error';}).finally(()=>{if(novaLogView===view&&novaOn()&&novaPeerState.tab==='logs'&&novaPeerState.selected===key&&novaPeerState.scope===scope)novaRenderInspector();});
  }
  function novaLogMarkup(card){
    if(!novaAllowed(card,'logs',false))return '<p>Activity logs are not available in this workspace.</p>';
    const v=novaLogView?.key===novaPeerState.selected&&novaLogView.scope===novaPeerState.scope?novaLogView:null;
    if(!v||v.state==='loading')return '<p role="status">Loading recent events…</p>';
    if(v.state==='error')return '<p role="status">Could not load recent events. Reopen this tab to retry.</p>';
    if(!v.events.length)return '<p>No recorded events yet.</p>';
    return `<ol class="nova-inspect-events">${v.events.map(l=>{const t=typeof l.time==='number'?normEpoch(l.time):tsFrom(l.time);return `<li><i class="fas fa-clock" aria-hidden="true"></i><div><strong>${peerEsc(String(l.event||'Event').replace(/_/g,' '))}</strong><small>${peerEsc(l.time_display||(t?fmtLocalTs(t):String(l.time||'—')))}</small></div></li>`;}).join('')}</ol><small class="nova-inspect-log-note">Latest recorded events. Full history and export are in Peer actions.</small>`;
  }
  function novaRenderInspector() {
    const host=$('#nova-peer-inspector');if(!host||!novaOn()||!novaPeerState.ready)return;
    const cards=$$('.peers-container .peer-card').filter(c=>c.style.display!=='none'&&c.dataset._match==='1');
    let card=cards.find(c=>c.dataset.id===novaPeerState.selected)||cards[0];
    novaPeerState.selected=card?.dataset.id||null;
    if(novaMenu?.open&&novaMenuKey!==novaPeerState.selected)novaCloseMenu();
    if(novaLogView&&(novaLogView.key!==novaPeerState.selected||novaPeerState.tab!=='logs'))novaClearLogView();
    $$('.nova-peer-select').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.novaSelect===novaPeerState.selected)));
    const p=card&&findPeer(card.dataset.id);
    if(!p){host.innerHTML='<div class="nova-inspector-empty"><i class="fas fa-user"></i><strong>No peer selected</strong><small>Select an available peer to inspect its access and usage.</small></div>';return;}
    window.applyResellerPermissions?.(card);
    const a=peerAvatarMeta(p), kv=(k,v)=>`<div><dt>${k}</dt><dd>${peerEsc(String(v??'—'))}</dd></div>`;
    const overview=`<section class="nova-inspect-panel"><h3>Connection status</h3><div class="nova-connection-block"><span class="nova-connection-ring ${connStatus(p)}"><i class="fas fa-wifi"></i><b>${connStatus(p)==='online'?'Online':'Offline'}</b></span><dl>${kv('Access',panelStatus(p)==='online'?'Enabled':panelStatus(p)==='blocked'?'Blocked':'Disabled')}${kv('Handshake',p.latest_handshake_age!=null&&Number.isFinite(Number(p.latest_handshake_age))?`${novaHandshakeAge(p.latest_handshake_age)}`:'Not reported')}${isBlocked(p)?kv('Reason',p.status_reason_label||p.status_reason||'Blocked'):''}${kv('Runtime sample',novaRuntime(p,'rx')!==null&&novaRuntime(p,'tx')!==null?'Available':'Unavailable')}</dl></div></section><section class="nova-inspect-panel"><h3>Usage &amp; quota</h3><div class="nova-inspect-quota">${novaQuota(p)}</div><div class="nova-inspect-transfer"><span><i class="fas fa-arrow-down"></i> ${novaTransfer(p,'rx')}<small>Server RX</small></span><span><i class="fas fa-arrow-up"></i> ${novaTransfer(p,'tx')}<small>Server TX</small></span></div></section><dl class="nova-inspect-facts">${kv('Expires',novaExpiry(p))}${kv('First use',novaFirst(p))}${kv('Endpoint',endpointDisplay(p)||'—')}${kv('Interface',p.iface||'—')}${kv('Owner',p.reseller_owner?.username||'Administrator')}${kv('Phone',p.phone_number||'—')}${kv('Telegram',p.telegram_id||'—')}${kv('Time policy',timeBadge(p))}</dl>`;
    const config=`<section class="nova-inspect-panel"><h3>Configuration details</h3><dl>${kv('Address',p.address)}${kv('Server endpoint',endpointDisplay(p)||'—')}${kv('Interface',p.iface)}${kv('Protocol',p.protocol==='amneziawg'?'AmneziaWG':p.protocol==='wireguard'?'WireGuard':'Not reported')}</dl></section>`;
    if(novaPeerState.tab==='logs')novaLoadLogs(card);
    const logs=`<section class="nova-inspect-panel"><h3>Activity history</h3>${novaLogMarkup(card)}</section>`;
    const details=`<section class="nova-inspect-panel"><h3>Peer details</h3><dl>${kv('Phone',p.phone_number||'—')}${kv('Telegram',p.telegram_id||'—')}${kv('Time policy',timeBadge(p))}${kv('Owner',p.reseller_owner?.username||'Administrator')}${kv('First use',novaFirst(p))}${kv('Expires',novaExpiry(p))}</dl></section>`;
    const tabs=[['overview','Overview','fa-chart-simple'],['config','Config','fa-sliders'],['logs','Logs','fa-list'],['details','Details','fa-id-card']];
    const markup=`<header class="nova-inspect-head"><span class="nova-peer-avatar ${a.tone}">${peerEsc(a.letter)}</span><div><h2>${peerEsc(p.name||'Unnamed peer')}</h2><small>${peerEsc(p.address||'—')} ${novaProtocolBadge(p)}</small></div>${novaStatus(p)}<button type="button" class="nova-peer-more nova-inspect-more" data-nova-inspect-menu aria-label="Peer actions" title="Peer actions" aria-haspopup="dialog" aria-expanded="${Boolean(novaMenu?.open&&novaMenuKey===novaPeerState.selected&&novaMenuAnchor?.hasAttribute('data-nova-inspect-menu'))}"><i class="fas fa-ellipsis" aria-hidden="true"></i></button></header><nav class="nova-inspect-tabs" aria-label="Peer information sections">${tabs.map(([k,label,icon])=>`<button type="button" data-nova-tab="${k}" aria-pressed="${novaPeerState.tab===k}"><i class="fas ${icon}" aria-hidden="true"></i>${label}</button>`).join('')}</nav><div class="nova-inspect-body" data-inspector-tab="${novaPeerState.tab}">${({overview,config,logs,details})[novaPeerState.tab]||overview}</div>`;
    if(window.WGWorkspace)window.WGWorkspace.html(host,markup);else if(host.innerHTML!==markup)host.innerHTML=markup;
  }
  function novaResetScope(scope,iface) {
    if(!$('#nova-peer-chart'))return;
    const key=JSON.stringify([scope||'',iface??'',SELECTED_IFACE_NAME||'']);
    if(key===novaPeerState.scope)return;
    novaCloseMenu();novaClearLogView();
    Object.assign(novaPeerState,{scope:key,ready:false,selected:null,tab:'overview',baseline:null,points:[],latest:null,stale:false,coverage:null,trafficNote:"Waiting for the first runtime sample"});
    const deck=$('.nova-peer-workspace');if(deck)deck.dataset.hasOnline="false";
    const host=$('#nova-peer-inspector');if(host)host.innerHTML='<div class="nova-inspector-empty">Loading selected interface…</div>';
    for(const n of $$('.nova-peer-stat strong'))n.textContent='—';
    novaDrawTraffic();
  }
  function novaSampleTraffic(peers,scope,iface) {
    if(!$('#nova-peer-chart'))return;
    novaResetScope(scope,iface);
    novaPeerState.ready=true;
    const c=peerTagCounts(peers), runtimeTotals=peers.map(p=>[novaRuntime(p,'rx'),novaRuntime(p,'tx')]), transfer=runtimeTotals.every(v=>v.every(n=>n!==null))?novaBytes(runtimeTotals.reduce((sum,v)=>sum+v[0]+v[1],0)):'—';
    const values={total:c.total,online:c.online,offline:c.offline,disabled:c.disabled,transfer,access:c.total?`${Math.round(c.enabled/c.total*100)}%`:'—'};
    const deck=$('.nova-peer-workspace'); if(deck) deck.dataset.hasOnline=String(c.online>0);
    for(const [k,v] of Object.entries(values)){const el=$('#nova-peer-'+k);if(el)el.textContent=v;}
    const now=Date.now(), all=new Map(peers.map(p=>[peerDomKey(p),[novaRuntime(p,'rx'),novaRuntime(p,'tx')]]));
    // Disabled/absent peers must not blank the whole chart. Measure only peers
    // with exact counters, report coverage and require identical sets per interval.
    const map=new Map([...all].filter(([,values])=>values.every(n=>n!==null)));
    const coverage=map.size+' of '+all.size+' visible peers measured';
    novaPeerState.coverage=coverage;
    const previous=novaPeerState.baseline, dt=previous?(now-previous.at)/1000:0;
    // Membership changes, unavailable samples, counter resets and long polling gaps
    // start a new baseline instead of generating artificial spikes or zeros.
    let rx=0,tx=0,valid=!!previous&&dt>=0.5&&dt<=90&&map.size>0&&map.size===previous.map.size;
    for(const [k,v] of map){const old=previous?.map.get(k);if(!old||v.some(x=>x===null)||old.some(x=>x===null)||v.some((x,i)=>x<old[i])){valid=false;break;}rx+=v[0]-old[0];tx+=v[1]-old[1];}
    novaPeerState.trafficNote=!all.size?'No visible peers to measure':
      !map.size?'Runtime counters unavailable · check interface and collector status':
      !previous?'Baseline captured · waiting for the next runtime sample · '+coverage:
      !valid?'Runtime baseline changed · waiting for the next comparable sample · '+coverage:'';
    const sample=valid?{at:now,rx:rx*8/dt/1e6,tx:tx*8/dt/1e6}:{at:now,rx:null,tx:null};
    novaPeerState.baseline={at:now,map};novaPeerState.points.push(sample);novaPeerState.points=novaPeerState.points.filter(p=>p.at>=now-900000).slice(-2000);novaPeerState.latest=valid?sample:null;novaPeerState.stale=false;novaDrawTraffic();
  }
  function novaTrafficStale(){const deck=$('.nova-peer-workspace');if(deck)deck.dataset.hasOnline='false';novaPeerState.stale=true;novaPeerState.baseline=null;novaPeerState.latest=null;novaDrawTraffic();}
  function novaDrawTraffic(){
    const svg=$('#nova-peer-chart');if(!svg)return;
    const {points,range,latest,stale}=novaPeerState, end=points.at(-1)?.at||Date.now();
    // Expand only to observed session history, keeping an initial ten-second scale.
    const start=Math.max(end-range*1000,Math.min(end-10000,points[0]?.at??end-range*1000)), span=end-start;
    const samples=points.filter(p=>p.at>=start), valid=samples.filter(p=>p.rx!==null&&p.tx!==null);
    const max=Math.max(1,...valid.map(p=>Math.max(p.rx,p.tx))), top=Math.ceil(max*2)/2;
    const width=Math.max(280,Math.round(svg.getBoundingClientRect().width)||640), left=40, right=width-35, plot=right-left;
    svg.setAttribute('viewBox',`0 0 ${width} 130`);
    const x=t=>left+plot*(t-start)/span, y=v=>105-88*v/top;
    const fmt=v=>`${v.toFixed(v>=10?1:2)} Mbps`;
    $('#nova-rate-rx').textContent=latest?fmt(latest.rx):'—';$('#nova-rate-tx').textContent=latest?fmt(latest.tx):'—';$('#nova-traffic-iface').textContent=SELECTED_IFACE_NAME?`(${SELECTED_IFACE_NAME})`:'';
    $('#nova-chart-note').textContent=stale?'Refresh unavailable · waiting for a new baseline':latest?`${valid.length} observed samples · ${novaPeerState.coverage} · current browser session`:novaPeerState.trafficNote||'Waiting for the first runtime sample';
    let markup='<defs><linearGradient id="novaRxFill" x1="0%" y1="0%" x2="0%" y2="100%"><stop stop-color="var(--ops-teal)" stop-opacity=".20"/><stop offset="1" stop-color="var(--ops-teal)" stop-opacity="0"/></linearGradient><linearGradient id="novaTxFill" x1="0%" y1="0%" x2="0%" y2="100%"><stop stop-color="var(--ops-accent)" stop-opacity=".22"/><stop offset="1" stop-color="var(--ops-accent)" stop-opacity="0"/></linearGradient></defs>';
    for(let i=0;i<5;i++){const yy=17+22*i;markup+=`<path class="nova-chart-grid" d="M${left} ${yy}H${right}"/><text x="${left-7}" y="${yy+3}" text-anchor="end">${(top*(4-i)/4).toFixed(top<10?1:0)}</text>`;}
    const ticks=width<440?2:4;for(let i=0;i<=ticks;i++){const xx=left+plot*i/ticks,t=new Date(start+(end-start)*i/ticks);const label= new Intl.DateTimeFormat([], {hour:'2-digit',minute:'2-digit',...(span<=120000?{second:'2-digit'}:{}),timeZone:window.WG_PANEL_TIMEZONE||'UTC'}).format(t);markup+=`<path class="nova-chart-grid" d="M${xx} 17V105"/><text x="${xx}" y="122" text-anchor="middle">${peerEsc(label)}</text>`;}
    for(const [dir,fill] of [['rx','novaRxFill'],['tx','novaTxFill']]){let seg=[];const flush=()=>{if(seg.length){const d=seg.map((p,i)=>`${i?'L':'M'}${x(p.at).toFixed(2)} ${y(p[dir]).toFixed(2)}`).join(' ');if(seg.length>1)markup+=`<path fill="url(#${fill})" d="${d} L${x(seg.at(-1).at)} 105 L${x(seg[0].at)} 105 Z"/><path class="nova-chart-${dir}" d="${d}"/>`;else markup+=`<circle class="nova-chart-point-${dir}" cx="${x(seg[0].at)}" cy="${y(seg[0][dir])}" r="2.5"/>`;seg=[];}};for(const p of samples){if(p[dir]===null)flush();else seg.push(p);}flush();}
    if(latest&&!stale){for(const dir of ['rx','tx'])markup+=`<circle class="nova-chart-point-${dir} nova-live-point" cx="${x(latest.at)}" cy="${y(latest[dir])}" r="3"/>`;}
    svg.innerHTML=markup;
  }
  if (window.ResizeObserver && $('#nova-peer-chart')) {
    let lastWidth=0;
    new ResizeObserver(entries=>{const width=Math.round(entries[0].contentRect.width);if(width>0&&width!==lastWidth){lastWidth=width;if(novaOn())novaDrawTraffic();}}).observe($('#nova-peer-chart'));
  }
  // Delegate to the existing action controls (including server-side authorization,
  // confirmation, and reseller permission guards); never implement a second mutation path.
  let novaConfirmPending=false;
  document.addEventListener('click',async e=>{
    if(!novaOn())return;
    const b=e.target.closest('button');if(!b)return;
    if((b.hasAttribute('data-nova-select')||b.hasAttribute('data-nova-tools')||b.hasAttribute('data-nova-inspect-menu')||b.dataset.novaAction)&&(!novaPeerState.ready||novaPeerState.scope!==JSON.stringify([getScopeId()||'',SELECTED_IFACE_ID??'',SELECTED_IFACE_NAME||''])))return;
    if(b.hasAttribute('data-nova-select')){novaCloseMenu();novaClearLogView();novaPeerState.selected=b.dataset.novaSelect;novaPeerState.tab='overview';novaRenderInspector();if(matchMedia('(max-width: 1390px)').matches)$('#nova-peer-inspector')?.scrollIntoView({block:'nearest'});return;}
    if(b.hasAttribute('data-nova-tools')){novaCloseMenu();novaClearLogView();novaPeerState.selected=b.dataset.novaTools;novaPeerState.tab='overview';novaRenderInspector();novaOpenMenu(b);return;}
    if(b.hasAttribute('data-nova-inspect-menu')){novaOpenMenu(b);return;}
    if(b.dataset.novaTab){novaCloseMenu();if(novaPeerState.tab!==b.dataset.novaTab)novaClearLogView();novaPeerState.tab=b.dataset.novaTab;novaRenderInspector();return;}
    if(b.dataset.novaAction){
      if(novaConfirmPending||!novaMenu?.open||!novaMenu.contains(b)||novaMenuKey!==novaPeerState.selected)return;
      const key=novaPeerState.selected, scope=novaPeerState.scope, action=b.dataset.novaAction;
      novaCloseMenu();
      const resolveAction=()=>{
        if(!novaOn()||!novaPeerState.ready||novaPeerState.selected!==key||novaPeerState.scope!==scope||scope!==JSON.stringify([getScopeId()||'',SELECTED_IFACE_ID??'',SELECTED_IFACE_NAME||'']))return null;
        const card=novaCard(key);
        return card&&card.style.display!=='none'&&card.dataset._match==='1'&&!card.classList.contains('peer-action-busy')?novaAllowed(card,action):null;
      };
      if(!resolveAction())return;
      const name=findPeer(key)?.name||'this peer';
      const warnings={
        'reset-data':['Reset data usage?','Clear accounted data usage for “'+name+'”? Runtime RX/TX counters are separate.','Reset usage'],
        'reset-timer':['Reset validity timer?','Reset the validity timer for “'+name+'”? This may restore access or restart the shared subscription timer.','Reset timer'],
        'enable':['Enable access?','Enable “'+name+'”? Enabling may reset accounted usage and the validity timer.','Enable access'],
        'disable':['Disable access?','Stop VPN access for “'+name+'”?','Disable access']
      };
      if(warnings[action]){
        novaConfirmPending=true;
        try{
          const [title,message,yesText]=warnings[action];
          if(!await confirmBox(message,{title,yesText,noText:'Cancel',safeDefault:true}))return;
          // Recheck identity, scope and permission after confirmation. A refresh
          // or workspace switch must never redirect a confirmed action.
          const current=resolveAction();
          if(!current){toastSafe('Peer changed or action is no longer available. Review the current selection.','warning');return;}
          current.click();
        }finally{novaConfirmPending=false;}
      }else resolveAction()?.click(); // Delete retains its existing confirmation.
      return;
    }
    if(b.hasAttribute('data-nova-filter')){const select=$('#peer-filter-status');if(select){select.value=b.dataset.novaFilter;select.dispatchEvent(new Event('change',{bubbles:true}));}return;}
    if(b.dataset.novaRange){novaPeerState.range=Number(b.dataset.novaRange);$$('[data-nova-range]').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));novaDrawTraffic();}
  });
  new MutationObserver(()=>{
    const snap=currentPeerSnapshot(), cont=$('.peers-container');
    if(snap && cont && snap.peers.length && !novaOn()) reconcilePeerCards(cont,snap.peers.map(peerInventoryEntry));
    if(snap && cont) applyPagi();
    if(novaOn()){novaRenderInspector();novaDrawTraffic();}else{novaCloseMenu();novaClearLogView();}
  }).observe(document.documentElement,{attributes:true,attributeFilter:['data-layout']});

  function updateCard(card, p, i) {
    const cStatus = connStatus(p);
    const pStatus = panelStatus(p);
    const depleted = isDepleting(p);
    const blocked = isBlocked(p);

    card.dataset.status = cStatus;
    card.dataset.panelStatus = pStatus;
    card.dataset.blocked = blocked ? "1" : "0";
    card.dataset.depleting = depleted ? "1" : "0";
    card.dataset.name = (p.name || "").toLowerCase();
    card.dataset.ownerType = p.reseller_owner ? "reseller" : "admin";
    card.dataset.ownerName = p.reseller_owner?.username || "Administrator";
    card.dataset.phone = (p.phone_number || "").toLowerCase();
    card.dataset.tg = (p.telegram_id || "").toLowerCase();
    card.dataset.iface = p.iface || "";

    const set = (sel, txt) => {
      const el = card.querySelector(sel);
      if (el && el.textContent !== String(txt ?? "")) el.textContent = txt;
    };
    const setHTML = (sel, html) => {
      const el = card.querySelector(sel);
      if (el) { if(window.WGWorkspace) window.WGWorkspace.html(el,html); else el.innerHTML=html; }
    };
    const started = itStarted(p);

    set(".peer-index", `${i + 1})`);
    set(".peer-name", p.name || "");
    const nameEl = card.querySelector('.peer-name');
    if (nameEl) nameEl.title = p.name || '';
    setHTML('.peer-iface-line', `<i class="fas fa-network-wired"></i>${peerEsc(p.iface || '—')}`);
    set(".peer-owner-label", p.reseller_owner ? "Reseller · " + p.reseller_owner.username : "Administrator");
    const avatar = peerAvatarMeta(p);
    const avatarEl = card.querySelector(".peer-avatar");
    if (avatarEl) {
      avatarEl.textContent = avatar.letter;
      avatarEl.className = `peer-avatar ${avatar.tone}`;
    }

    const tagsEl = card.querySelector(".peer-row-status, .peer-tags");
    if (tagsEl) { const markup=peerTagsHTML(p); if(window.WGWorkspace) window.WGWorkspace.html(tagsEl,markup); else tagsEl.innerHTML=markup; }

    set(".peer-traffic .rx", (p.runtime_sample_available === false ? "—" : String(p.rx || "0")));
    set(".peer-traffic .tx", (p.runtime_sample_available === false ? "—" : String(p.tx || "0")));
    set(".peer-address-line .address", p.address || "");
    card.dataset.address = String(p.address || '').toLowerCase();
    card.dataset.endpoint = String(endpointDisplay(p) || '').toLowerCase();
    const addressLine = card.querySelector('.peer-address-line');
    if (addressLine) addressLine.title = p.address || '';

    const epStr = endpointDisplay(p);
    const wrap = card.querySelector(".peer-row-network .endpoint-wrap, .peer-network-block .endpoint-wrap");
    if (wrap) {
      if (epStr) {
        wrap.style.removeProperty("display");
        wrap.title = epStr;
        set(".peer-network-block .endpoint", epStr);
      } else {
        wrap.style.display = "none";
        wrap.title = "";
        set(".peer-network-block .endpoint", "");
      }
    }

    const remMiB = remainingMiB(p);
    const currentUsedStr = fmtAmountMiB(usedBytes(p) / 1048576, "Mi");
    const currentDataText = p.unlimited
      ? `${currentUsedStr} used · No cap`
      : `${fmtAmountMiB(remMiB, p.limit_unit)} left · ${fmtLimit(p)} limit`;
    set(".peer-data .data-summary", currentDataText);
    set(".peer-timer .timer-text", timeBadge(p));
    const dataChip = card.querySelector('.peer-data');
    const timerChip = card.querySelector('.peer-timer');
    if (dataChip) dataChip.title = p.unlimited ? `${currentUsedStr} used · No data cap` : `${fmtAmountMiB(remMiB, p.limit_unit)} remaining · ${fmtLimit(p)} limit`;
    if (timerChip) timerChip.title = timeBadge(p);
    const currentCapMiB = toMiB(p.data_limit, p.limit_unit);
    const currentRemainPct = p.unlimited
      ? 100
      : Number.isFinite(currentCapMiB) && currentCapMiB > 0
        ? Math.max(0, Math.min(100, (remMiB / currentCapMiB) * 100))
        : 0;
    const currentUsedPct = p.unlimited ? 0 : Math.max(0, Math.min(100, 100 - currentRemainPct));
    const usageMeter = card.querySelector('.peer-usage-meter');
    const usageTrack = card.querySelector('.peer-usage-meter-track');
    const usageFill = card.querySelector('.peer-usage-meter-track i');
    const usageText = card.querySelector('.peer-usage-meter em');
    if (usageMeter) {
      usageMeter.classList.remove('usage-unlimited', 'usage-danger', 'usage-warning', 'usage-empty', 'usage-normal');
      usageMeter.classList.add(p.unlimited ? 'usage-unlimited' : currentUsedPct >= 90 ? 'usage-danger' : currentUsedPct >= 75 ? 'usage-warning' : currentUsedPct <= 0 ? 'usage-empty' : 'usage-normal');
      usageMeter.dataset.remainingPct = currentRemainPct.toFixed(1);
      usageMeter.title = p.unlimited ? "Unlimited data remaining" : `${currentRemainPct.toFixed(0)}% remaining · ${currentUsedPct.toFixed(0)}% used`;
    }
    if (usageTrack) { usageTrack.setAttribute('aria-valuenow', currentRemainPct.toFixed(0)); usageTrack.setAttribute('aria-valuetext', p.unlimited ? 'Unlimited' : `${currentRemainPct.toFixed(0)}% remaining`); }
    if (usageFill) usageFill.style.width = `${currentRemainPct.toFixed(1)}%`;
    if (usageText) usageText.textContent = p.unlimited ? 'Unlimited' : `${currentRemainPct.toFixed(0)}%`;

    const en = card.querySelector('[data-peer-action="enable"]');
    const di = card.querySelector('[data-peer-action="disable"]');
    if (en && di) {
      en.hidden = pStatus === "online";
      di.hidden = pStatus !== "online";
      en.style.removeProperty("display");
      di.style.removeProperty("display");
    }

    const first =
      p.first_used_at_display ||
      (p.first_used_at_ts != null
        ? fmtLocalTs(p.first_used_at_ts)
        : p.start_on_first_use
          ? "—"
          : "n/a");

    const created =
      p.created_at_display ||
      (p.created_at_ts != null
        ? fmtLocalTs(p.created_at_ts)
        : p.created_at
          ? fmtLocalTs(tsFrom(p.created_at))
          : "—");

    const expTs = effectiveExpiryTs(p);
    const ttl = started
      ? p.ttl_seconds != null
        ? Number(p.ttl_seconds)
        : expTs
          ? Math.max(0, expTs - nowSec())
          : null
      : null;

    const exp =
      p.expires_at_display || (started && expTs ? fmtLocalTs(expTs) : "—");
    const remainTime = p.unlimited
      ? "Unlimited"
      : started && ttl != null
        ? prettyTtl(ttl)
        : "—";

    const totalBytes = usedBytes(p);
    card.dataset.used = String(totalBytes || 0);
    card.dataset.expiry = String(expTs || 0);
    card.dataset.created = String(p.created_at_ts ?? tsFrom(p.created_at) ?? 0);
    const totalMiB = Math.round(totalBytes / 1048576);
    const totalStr = fmtAmountMiB(totalMiB, "Mi");

    const capDays = p.time_limit_days != null ? p.time_limit_days : null;
    const capTail =
      !started && p.start_on_first_use ? " (starts on first use)" : "";
    const capStr = p.unlimited
      ? "Unlimited"
      : `${capDays != null ? fmtDaysOrHours(capDays) : "–"}${capTail}`;

    setHTML(".mi-limit", peerDetailInner("database", "Limit", fmtLimit(p)));
    setHTML(".mi-days", peerDetailInner("calendar-alt", "Time limit", capStr));
    setHTML(".mi-first", peerDetailInner("play-circle", "First used", first));
    setHTML(
      ".mi-created",
      peerDetailInner("calendar-plus", "Created", created),
    );
    setHTML(".mi-exp", peerDetailInner("calendar-times", "Expires", exp));
    setHTML(
      ".mi-remain",
      peerDetailInner("hourglass-half", "Time remaining", remainTime),
    );
    setHTML(
      ".mi-total",
      peerDetailInner("exchange-alt", "Total usage", totalStr),
    );
    setHTML(
      ".mi-phone",
      peerDetailInner("phone", "Phone", peerEsc(p.phone_number || "–")),
    );
    setHTML(
      ".mi-tg",
      peerDetailInner("paper-plane", "Telegram", peerEsc(p.telegram_id || "–")),
    );
    setHTML(
      ".mi-iface",
      peerDetailInner(
        "network-wired",
        "Interface",
        `<span class="mi-iface-name">${peerEsc(p.iface || "–")}</span>`,
      ),
    );

    const bars = card.querySelector('.peer-more-bars');
    if (p.unlimited) bars?.remove();
    else if (!bars) card.querySelector('.peer-more-grid')?.insertAdjacentHTML('beforebegin', peerProgressBar(p, ttl, started));
    const totalSec = timeLimitCapSeconds(p);
    const timePct =
      started && Number.isFinite(ttl) && totalSec > 0
        ? Math.max(0, Math.min(100, (ttl / totalSec) * 100))
        : null;
    const timeBar = card.querySelector(".time-bar");
    const timeText = card.querySelector(".time-progress b");
    if (timeBar)
      timeBar.style.width = `${timePct == null ? 0 : timePct.toFixed(1)}%`;
    if (timeText)
      timeText.textContent = timePct == null ? "—" : `${timePct.toFixed(0)}%`;
    const dataBar = card.querySelector(".data-bar");
    const dataText = card.querySelector(".peer-limit-bar:first-child b");
    if (dataBar || dataText) {
      const limitMiB = toMiB(p.data_limit, p.limit_unit);
      const remainMiB = remainingMiB(p);
      const pct =
        Number.isFinite(limitMiB) && limitMiB > 0
          ? Math.max(0, Math.min(100, (remainMiB / limitMiB) * 100))
          : 0;
      if (dataBar) dataBar.style.width = `${pct.toFixed(1)}%`;
      if (dataText) dataText.textContent = `${pct.toFixed(0)}%`;
    }

    if (typeof novaPeerRow === "function") novaPeerRow(card, p);
    hover(card);
  }
  function peerTagCounts(peers) {
    const out = {
      total: 0,
      online: 0,
      offline: 0,
      enabled: 0,
      disabled: 0,
      blocked: 0,
      depleting: 0,
    };

    for (const p of peers || []) {
      out.total += 1;

      const c = connStatus(p);
      const ps = panelStatus(p);

      if (c === "online") out.online += 1;
      else out.offline += 1;

      if (ps === "online") out.enabled += 1;
      else out.disabled += 1;

      if (ps === "blocked") out.blocked += 1;
      if (isDepleting(p)) out.depleting += 1;
    }

    return out;
  }

  function ensurePeerSummary() {
    let box = document.getElementById("peer-tag-summary");
    if (box) return box;

    box = document.createElement("section");
    box.id = "peer-tag-summary";
    box.className = "peer-summary-card peer-summary-fluent";
    box.setAttribute("aria-label", "Peer overview");
    box.innerHTML = `
      <div class="peer-overview-head">
        <div class="peer-overview-heading">
          <span class="peer-overview-heading-icon"><i class="fas fa-chart-simple" aria-hidden="true"></i></span>
          <span><strong>Peer overview</strong><small>Quick summary of peers on this interface.</small></span>
        </div>
        <div class="peer-overview-filters" role="group" aria-label="Quick peer filters">
          <button type="button" class="summary-chip total" data-summary-filter="all" title="Show all peers"><i class="fas fa-users" aria-hidden="true"></i><span>All</span><b id="sum-total">0</b></button>
          <button type="button" class="summary-chip online" data-summary-filter="online" title="Recent WireGuard handshake"><i class="fas fa-circle" aria-hidden="true"></i><span>Online</span><b id="sum-online">0</b></button>
          <button type="button" class="summary-chip offline" data-summary-filter="offline" title="No recent WireGuard handshake"><i class="fas fa-circle" aria-hidden="true"></i><span>Offline</span><b id="sum-offline">0</b></button>
          <button type="button" class="summary-chip enabled" data-summary-filter="enabled" title="Enabled in the panel"><i class="fas fa-circle-check" aria-hidden="true"></i><span>Enabled</span><b id="sum-enabled">0</b></button>
          <button type="button" class="summary-chip disabled" data-summary-filter="disabled" title="Disabled in the panel"><i class="fas fa-circle-minus" aria-hidden="true"></i><span>Disabled</span><b id="sum-disabled">0</b></button>
          <button type="button" class="summary-chip depleting" data-summary-filter="depleting" title="Near data or time limit"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i><span>Near limit</span><b id="sum-depleting">0</b></button>
          <button type="button" class="summary-chip blocked" data-summary-filter="blocked" title="Blocked, expired, or out of data"><i class="fas fa-circle-xmark" aria-hidden="true"></i><span>Blocked</span><b id="sum-blocked">0</b></button>
        </div>
      </div>
      <div class="peer-overview-insights">
        <div class="peer-overview-tile inventory">
          <span class="overview-tile-icon"><i class="fas fa-layer-group" aria-hidden="true"></i></span>
          <div class="overview-tile-copy"><strong>Inventory</strong><div class="inventory-line"><b id="ov-total">0</b><span>Total peers<small id="ov-interface">On selected interface</small></span></div></div>
        </div>
        <div class="peer-overview-tile connection">
          <span class="overview-tile-icon"><i class="fas fa-wifi" aria-hidden="true"></i></span>
          <div class="overview-tile-copy"><strong>Connection health</strong><div class="connection-body"><div class="connection-donut" id="ov-donut"><span><b id="ov-donut-total">0</b><small>peers</small></span></div><div class="overview-legend"><span class="online"><i></i>Online <b id="ov-online">0</b><em id="ov-online-pct">0%</em></span><span class="offline"><i></i>Offline <b id="ov-offline">0</b><em id="ov-offline-pct">0%</em></span></div></div></div>
        </div>
        <div class="peer-overview-tile access">
          <span class="overview-tile-icon"><i class="fas fa-shield-halved" aria-hidden="true"></i></span>
          <div class="overview-tile-copy"><strong>Access state</strong><div class="access-bar" id="ov-access-bar"><span class="enabled"></span><span class="disabled"></span></div><div class="overview-legend compact"><span class="enabled"><i></i>Enabled <b id="ov-enabled">0</b><em id="ov-enabled-pct">0%</em></span><span class="disabled"><i></i>Disabled <b id="ov-disabled">0</b><em id="ov-disabled-pct">0%</em></span></div></div>
        </div>
        <div class="peer-overview-tile risk">
          <span class="overview-tile-icon"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i></span>
          <div class="overview-tile-copy"><strong>Risk &amp; attention</strong><div class="risk-metrics"><button type="button" data-summary-filter="depleting" class="risk-mini near"><i class="fas fa-triangle-exclamation"></i><span><b id="ov-near">0</b><small>Near limit</small><em id="ov-near-pct">0% of peers</em></span></button><button type="button" data-summary-filter="blocked" class="risk-mini blocked"><i class="fas fa-circle-xmark"></i><span><b id="ov-blocked">0</b><small>Blocked</small><em id="ov-blocked-pct">0% of peers</em></span></button></div></div>
        </div>
      </div>`;

    const filtersBox = document.querySelector(".peer-filters");
    const list = document.querySelector(".peers-container");
    if (filtersBox) filtersBox.before(box);
    else if (list) list.before(box);

    box.addEventListener("click", (e) => {
      const pill = e.target.closest("[data-summary-filter]");
      if (!pill) return;
      let val = pill.getAttribute("data-summary-filter") || "";
      if (val === "all") val = "";
      if (val && filters.status === val) val = "";
      filters.status = val;
      const statusSel = document.getElementById("peer-filter-status");
      if (statusSel) statusSel.value = val;
      saveFilters();
      pagination.page = 1;
      savePagination();
      applyPagi();
    });
    return box;
  }

  function syncPeerSummaryFilterState() {
    const box = document.getElementById("peer-tag-summary");
    if (!box) return;
    const active = String(filters.status || "");
    box.querySelectorAll("[data-summary-filter]").forEach((el) => {
      const raw = el.getAttribute("data-summary-filter") || "";
      const value = raw === "all" ? "" : raw;
      const selected = value === active;
      el.classList.toggle("is-active", selected);
      el.setAttribute("aria-pressed", selected ? "true" : "false");
    });
  }

  function renderPeerSummary(peers) {
    const box = ensurePeerSummary();
    if (!box) return;

    const c = peerTagCounts(peers || []);
    const pct = (value, total) => total > 0 ? Math.round((value / total) * 100) : 0;
    const set = (id, val) => {
      const el = document.getElementById(id);
      if (el && el.textContent !== String(val ?? 0)) el.textContent = String(val ?? 0);
    };

    set("sum-total", c.total);
    set("sum-online", c.online);
    set("sum-offline", c.offline);
    set("sum-enabled", c.enabled);
    set("sum-disabled", c.disabled);
    set("sum-depleting", c.depleting);
    set("sum-blocked", c.blocked);
    set("ov-total", c.total);
    set("ov-donut-total", c.total);
    set("ov-online", c.online);
    set("ov-offline", c.offline);
    set("ov-enabled", c.enabled);
    set("ov-disabled", c.disabled);
    set("ov-near", c.depleting);
    set("ov-blocked", c.blocked);
    // Nova reads the exact same scoped inventory counts as the existing overview.
    for (const [key,value] of Object.entries({total:c.total,online:c.online,enabled:c.enabled,near:c.depleting,blocked:c.blocked})) set(`nova-peer-${key}`,value);

    const onlinePct = pct(c.online, c.total);
    const offlinePct = pct(c.offline, c.total);
    const enabledPct = pct(c.enabled, c.total);
    const disabledPct = pct(c.disabled, c.total);
    const nearPct = pct(c.depleting, c.total);
    const blockedPct = pct(c.blocked, c.total);
    set("ov-online-pct", `${onlinePct}%`);
    set("ov-offline-pct", `${offlinePct}%`);
    set("ov-enabled-pct", `${enabledPct}%`);
    set("ov-disabled-pct", `${disabledPct}%`);
    set("ov-near-pct", `${nearPct}% of peers`);
    set("ov-blocked-pct", `${blockedPct}% of peers`);

    const donut = document.getElementById("ov-donut");
    if (donut) {
      donut.style.setProperty("--online-angle", `${Math.round((onlinePct / 100) * 360)}deg`);
      donut.style.setProperty("--offline-angle", `${Math.round(((onlinePct + offlinePct) / 100) * 360)}deg`);
    }
    const accessBar = document.getElementById("ov-access-bar");
    if (accessBar) {
      accessBar.style.setProperty("--enabled-pct", `${enabledPct}%`);
      accessBar.style.setProperty("--disabled-pct", `${disabledPct}%`);
    }
    const iface = document.getElementById("ov-interface");
    if (iface) iface.textContent = SELECTED_IFACE_NAME ? `On interface ${SELECTED_IFACE_NAME}` : "On selected interface";

    syncPeerSummaryFilterState();
  }
  const filters = { q: "", status: "", sort: "default" };
  const pagination = { page: 1, pageSize: 8 };
  let peerInventorySnapshot = null;

  function loadFilters() {
    try {
      const s = JSON.parse(localStorage.getItem("peer_filters") || "{}");
      if (typeof s.q === "string") filters.q = s.q;
      if (typeof s.status === "string") filters.status = s.status;
      if (typeof s.sort === "string") filters.sort = s.sort;
    } catch {}
  }

  function saveFilters() {
    localStorage.setItem("peer_filters", JSON.stringify(filters));
  }

  function loadPagination() {
    try {
      const s = JSON.parse(localStorage.getItem("peer_pagination") || "{}");
      if (Number.isInteger(s.page)) pagination.page = s.page;
      if (Number.isInteger(s.pageSize)) pagination.pageSize = s.pageSize;
    } catch {}
    if (![5, 8, 12, 20, 50].includes(Number(pagination.pageSize)))
      pagination.pageSize = 8;
  }

  function savePagination() {
    localStorage.setItem("peer_pagination", JSON.stringify(pagination));
  }

  function ensurePeerListHeader() {
    document.getElementById("peer-list-header")?.remove();
    let header = document.getElementById("nova-peer-list-header");
    if (!header) {
      header = document.createElement("section");
      header.id = "nova-peer-list-header";
      header.className = "nova-ops-only";
      header.innerHTML = `<div class="nova-inventory-title"><div><strong>Peer inventory</strong><small id="nova-peer-list-count">Loading peers…</small></div><i class="fas fa-list" aria-hidden="true"></i></div><div class="nova-inventory-columns" aria-hidden="true"><span>Peer</span><span>Status</span><span>IP / Endpoint</span><span>Transfer (RX / TX)</span><span>Quota / remaining</span><span>Expires</span><span></span></div>`;
    }
    return header;
  }

  function buildFilters() {
    ensureStablePeerActionDockStyle();
    let host = $(".peer-filters");
    if (!host) {
      host = document.createElement("div");
      host.className = "peer-filters";
      host.innerHTML = `
      <div class="peer-filter-row">
        <label class="peer-search-field" for="peer-filter-q">
          <i class="fas fa-magnifying-glass" aria-hidden="true"></i>
          <input id="peer-filter-q" class="input" placeholder="Search name, reseller, IP, or endpoint…">
        </label>

        <select id="peer-filter-status" class="input" aria-label="Filter peers by status">
          <option value="">All statuses</option>
          <option value="online">Online</option>
          <option value="offline">Offline</option>
          <option value="enabled">Enabled</option>
          <option value="disabled">Disabled</option>
          <option value="depleting">Near limit</option>
          <option value="blocked">Blocked</option>
        </select>

        <select id="peer-filter-sort" class="input" aria-label="Sort peers">
          <option value="default">Default order</option>
          <option value="name">Name A → Z</option>
          <option value="attention">Needs attention</option>

          <option value="created">Recently created</option>
          <option value="expiry">Expiring soon</option>
          <option value="usage">Highest usage</option>
        </select>

        <button id="peer-filter-clear" class="btn secondary" type="button"><i class="fas fa-rotate-left" aria-hidden="true"></i><span>Clear</span></button>
      </div>`;

      const list = $(".peers-container");
      if (list) list.before(host);
    }

    const listHeader = ensurePeerListHeader();
    if (listHeader && host.nextElementSibling !== listHeader) host.after(listHeader);

    const q = $("#peer-filter-q", host);
    const s = $("#peer-filter-status", host);
    const sort = $("#peer-filter-sort", host);
    const c = $("#peer-filter-clear", host);

    q.value = filters.q || "";
    s.value = filters.status || "";
    sort.value = filters.sort || "default";

    q.addEventListener(
      "input",
      debounce(() => {
        filters.q = q.value.trim().toLowerCase();
        saveFilters();
        pagination.page = 1;
        savePagination();
        applyPagi();
      }, 150),
    );

    s.addEventListener("change", () => {
      filters.status = s.value;
      saveFilters();
      pagination.page = 1;
      savePagination();
      applyPagi();
    });

    sort.addEventListener("change", () => {
      filters.sort = sort.value || "default";
      saveFilters();
      pagination.page = 1;
      savePagination();
      applyPagi();
    });

    c.addEventListener("click", () => {
      filters.q = "";
      filters.status = "";
      filters.sort = "default";
      q.value = "";
      s.value = "";
      sort.value = "default";
      saveFilters();
      pagination.page = 1;
      savePagination();
      applyPagi();
    });

  }

  function matchPeer(card) {
    if (SELECTED_IFACE_NAME) {
      const name =
        card.querySelector(".mi-iface-name")?.textContent ||
        card.dataset.iface ||
        "";
      if (name !== SELECTED_IFACE_NAME) return false;
    }

    const st = filters.status;
    const status = card.dataset.status;
    const panel = card.dataset.panelStatus;

    const statusOK =
      !st ||
      (st === "online" && status === "online") ||
      (st === "offline" && status === "offline") ||
      (st === "depleting" && card.dataset.depleting === "1") ||
      (st === "blocked" && card.dataset.blocked === "1") ||
      (st === "enabled" && panel === "online") ||
      (st === "disabled" && panel !== "online");

    if (!statusOK) return false;

    const q = filters.q;
    if (!q) return true;

    const name = card.dataset.name || "";
    const phone = card.dataset.phone || "";
    const tg = card.dataset.tg || "";
    const address = card.dataset.address || "";
    const endpoint = card.dataset.endpoint || "";
    const iface = String(card.dataset.iface || "").toLowerCase();

    return String(card.dataset.ownerName || "").toLowerCase().includes(q) || name.includes(q) || phone.includes(q) || tg.includes(q)
      || address.includes(q) || endpoint.includes(q) || iface.includes(q);
  }

  function sortPeerCards(cards) {
    const mode = filters.sort || "default";
    const number = (card, key, fallback = 0) => {
      const value = Number(card.dataset[key]);
      return Number.isFinite(value) ? value : fallback;
    };
    const attentionRank = card => {
      if (card.dataset.blocked === "1") return 0;
      if (card.dataset.depleting === "1") return 1;
      if (card.dataset.status === "offline") return 2;
      return 3;
    };
    cards.sort((a, b) => {
      if (mode === "name") return (a.dataset.name || "").localeCompare(b.dataset.name || "");
      if (mode === "created") return number(b, "created") - number(a, "created");
      if (mode === "usage") return number(b, "used") - number(a, "used");
      if (mode === "expiry") {
        const av = number(a, "expiry") || Number.POSITIVE_INFINITY;
        const bv = number(b, "expiry") || Number.POSITIVE_INFINITY;
        return av - bv;
      }
      if (mode === "attention") {
        const rank = attentionRank(a) - attentionRank(b);
        return rank || number(a, "order") - number(b, "order");
      }
      return number(a, "order") - number(b, "order");
    });
    return cards;
  }

  // Nova only: use the same filter/sort contract on lightweight record metadata.
  // Keep the entire authorized snapshot for totals, traffic and lookup operations;
  // only materialize the visible page of expensive cards.
  function peerInventoryEntry(peer, index) {
    return {peer, index, dataset: {
      iface: peer.iface || "", status: connStatus(peer), panelStatus: panelStatus(peer),
      depleting: isDepleting(peer) ? "1" : "0", blocked: isBlocked(peer) ? "1" : "0",
      name: String(peer.name || "").toLowerCase(), phone: String(peer.phone_number || "").toLowerCase(),
      tg: String(peer.telegram_id || "").toLowerCase(), address: String(peer.address || "").toLowerCase(),
      endpoint: String(endpointDisplay(peer) || "").toLowerCase(),
      ownerName: peer.reseller_owner?.username || "Administrator", order: String(index),
      created: String(peer.created_at_ts ?? tsFrom(peer.created_at) ?? 0),
      expiry: String(effectiveExpiryTs(peer) || 0), used: String(usedBytes(peer) || 0)
    }, querySelector: () => null};
  }

  function currentPeerSnapshot() {
    const snap = peerInventorySnapshot;
    return snap && String(snap.scope || "") === String(getScopeId() || "") &&
      String(snap.iface ?? "") === String(SELECTED_IFACE_ID ?? "") &&
      snap.name === SELECTED_IFACE_NAME ? snap : null;
  }

  function reconcilePeerCards(cont, entries) {
    const existing = new Map($$(".peer-card", cont).map(c => [String(c.dataset.id || ""), c]));
    cont.querySelector(".empty-peers")?.remove();
    entries.forEach(({peer, index}, position) => {
      const key = peerDomKey(peer);
      let card = existing.get(key);
      if (!card) {
        const wrap = document.createElement("div");
        wrap.innerHTML = cardHTML(peer, index);
        card = wrap.firstElementChild;
      }
      const expected = cont.children[position];
      if (expected !== card) cont.insertBefore(card, expected || null);
      card.dataset.order = String(index);
      card.dataset._match = "1";
      card.style.display = "";
      updateCard(card, peer, index);
      window.applyResellerPermissions?.(card);
      existing.delete(key);
    });
    for (const card of existing.values()) card.remove();
  }

  function applyNovaPeerPage(cont, snap) {
    const filtered = sortPeerCards(snap.peers.map(peerInventoryEntry).filter(matchPeer));
    const total = Math.max(1, Math.ceil(filtered.length / pagination.pageSize));
    const page = Math.max(1, Math.min(total, pagination.page));
    if (page !== pagination.page) { pagination.page = page; savePagination(); }
    const start = (page - 1) * pagination.pageSize;
    if (snap.peers.length) {
      reconcilePeerCards(cont, filtered.slice(start, start + pagination.pageSize));
      if (!filtered.length) cont.insertAdjacentHTML('beforeend', '<div class="empty-peers empty-peers-pro peer-filter-empty"><div class="empty-peers-copy"><strong>No matching peers</strong><small>Change the search or status filter to see more peers.</small></div></div>');
    }
    renderPager(total, filtered.length);
    syncPeerSummaryFilterState();
    novaRenderInspector();
  }

  function applyPagi() {
    const cont = $(".peers-container");
    if (!cont) return;
    if (novaOn()) {
      const snap = currentPeerSnapshot();
      if (snap) { applyNovaPeerPage(cont, snap); return; }
      // A scope transition has no valid new inventory yet.
      if (peerInventorySnapshot) return;
    }
    const cards = sortPeerCards($$(".peer-card", cont));
    cards.forEach((card, index) => { if (cont.children[index] !== card) cont.insertBefore(card, cont.children[index] || null); });
    for (const c of cards) c.dataset._match = matchPeer(c) ? "1" : "0";
    const filtered = cards.filter((c) => c.dataset._match === "1");
    const total = Math.max(1, Math.ceil(filtered.length / pagination.pageSize));
    if (pagination.page > total) {
      pagination.page = total;
      savePagination();
    }
    const start = (pagination.page - 1) * pagination.pageSize,
      end = start + pagination.pageSize;
    filtered.forEach((c, idx) => {
      c.style.display = idx >= start && idx < end ? "" : "none";
    });
    cards.forEach((c) => {
      if (c.dataset._match === "0") c.style.display = "none";
    });
    renderPager(total);
    syncPeerSummaryFilterState();
    if (typeof novaRenderInspector === "function") novaRenderInspector();
  }

  function renderPager(total, matchedCount = null) {
    let bar = $("#peer-pagination");

    if (!bar) {
      bar = document.createElement("div");
      bar.id = "peer-pagination";
      bar.className = "peerx-pagination subx-pagination";

      const list = $(".peers-container");
      if (list) list.after(bar);

      bar.addEventListener("click", (e) => {
        const b = e.target.closest("button");
        if (!b) return;

        const maxPage = parseInt(bar.dataset.total || "1", 10) || 1;
        const nav = b.dataset.nav || "";

        if (nav === "first") pagination.page = 1;
        else if (nav === "prev")
          pagination.page = Math.max(1, pagination.page - 1);
        else if (nav === "next")
          pagination.page = Math.min(maxPage, pagination.page + 1);
        else if (nav === "last") pagination.page = maxPage;
        else return;

        savePagination();
        applyPagi();
      });

      bar.addEventListener("change", (e) => {
        const size = e.target.closest("#peer-page-size-pager");
        if (!size) return;

        pagination.pageSize = parseInt(size.value, 10) || 8;
        if (![5, 8, 12, 20, 50].includes(Number(pagination.pageSize)))
          pagination.pageSize = 8;
        pagination.page = 1;
        const oldTop = document.querySelector(".peer-filters #peer-page-size");
        if (oldTop) oldTop.value = String(pagination.pageSize);
        savePagination();
        applyPagi();
      });
    } else {
      bar.className = "peerx-pagination subx-pagination";
    }

    const cur = Math.max(1, Math.min(total, pagination.page));
    pagination.page = cur;
    bar.dataset.total = String(total);

    const cards = $$(".peer-card", $(".peers-container") || document);
    const matched = matchedCount ?? cards.filter((c) => c.dataset._match === "1").length;
    const from = matched ? (cur - 1) * pagination.pageSize + 1 : 0;
    const to = Math.min(matched, cur * pagination.pageSize);
    const novaCount = document.getElementById("nova-peer-list-count");
    if (novaCount) novaCount.textContent = matched ? `Showing ${from}–${to} of ${matched} matching peers` : "No matching peers";

    const sizeOptions = [5, 8, 12, 20, 50]
      .map(
        (n) =>
          `<option value="${n}" ${Number(pagination.pageSize) === n ? "selected" : ""}>${n} / page</option>`,
      )
      .join("");

    const markup = `
    <div class="subx-page-info">${matched ? `${from}-${to} of ${matched} peers` : "0 peers"}</div>
    <div class="subx-page-controls" aria-label="Peer pagination">
      <button type="button" data-nav="first" ${cur <= 1 ? "disabled" : ""} title="First page" aria-label="First page"><i class="fas fa-angles-left"></i></button>
      <button type="button" data-nav="prev" ${cur <= 1 ? "disabled" : ""} title="Previous page" aria-label="Previous page"><i class="fas fa-chevron-left"></i></button>
      <span>Page <b aria-current="page">${cur}</b> of <b>${total}</b></span>
      <button type="button" data-nav="next" ${cur >= total ? "disabled" : ""} title="Next page" aria-label="Next page"><i class="fas fa-chevron-right"></i></button>
      <button type="button" data-nav="last" ${cur >= total ? "disabled" : ""} title="Last page" aria-label="Last page"><i class="fas fa-angles-right"></i></button>
      <select id="peer-page-size-pager" class="input" aria-label="Peers per page">${sizeOptions}</select>
    </div>
  `;
    if(window.WGWorkspace) window.WGWorkspace.html(bar,markup); else bar.innerHTML=markup;
  }

  let refreshTimer = null,
    isRefreshing = false,
    firstLoad = false,
    refreshDelay = document.documentElement.hasAttribute("data-reseller-workspace") ? 20000 : 5000,
    lastErrorAt = 0,
    peersFetchCtrl = null,
    peersLoadingSeq = 0,
    peersLoadingSince = 0;

  const REFRESH_TIMEOUT_MS_LOCAL = 15000;
  const REFRESH_TIMEOUT_MS_NODE = 25000;
  const MAX_BACKOFF_MS = 60000;

  function nextSchedule(ms) {
    if (refreshTimer) clearTimeout(refreshTimer);

    if(!document.hidden)refreshTimer = setTimeout(() => refreshPeers({ quiet: true }), ms);
  }

  function findPeer(id) {
    const key = String(id ?? "");
    return (window._peers || []).find(
      (x) =>
        String(peerKey(x)) === key ||
        String(x.id ?? "") === key ||
        String(x.public_key ?? "") === key,
    );
  }

  function peersLoading(on, title, sub) {
    const el = document.getElementById("spinner-peers");
    if (!el) return;

    if (!el.dataset.enhanced) {
      document.body.appendChild(el);
      el.dataset.enhanced = "1";
    }

    const t = document.getElementById("peers-loading-title");
    const s = document.getElementById("peers-loading-sub");

    if (on) {
      peersLoadingSeq += 1;
      peersLoadingSince = Date.now();
      if (t) t.textContent = title || "Loading peers…";
      if (s) s.textContent = sub || "Fetching latest state.";
      el.hidden = false;
      el.style.setProperty("display", "flex", "important");
      el.setAttribute("aria-busy", "true");
      document.body.classList.add("peers-is-loading");
      return;
    }

    const seq = peersLoadingSeq;
    const elapsed = Date.now() - peersLoadingSince;
    const delay = document.documentElement.dataset.layout === "nova" ? 0 : Math.max(0, 520 - elapsed);

    setTimeout(() => {
      if (seq !== peersLoadingSeq) return;
      el.hidden = true;
      el.style.setProperty("display", "none", "important");
      el.setAttribute("aria-busy", "false");
      document.body.classList.remove("peers-is-loading");
    }, delay);
  }
  function renderPeers(container, count = 2) {
    if (!container) return;
    if (container.dataset.skeleton === "1") return;
    container.dataset.skeleton = "1";

    const parts = [];
    for (let i = 0; i < count; i++) {
      parts.push(`
      <div class="peer-skeleton-card">
        <div class="peer-skel-row">
          <div class="peer-skel-line" style="width:120px"></div>
          <div class="peer-skel-line" style="width:90px"></div>
          <div class="peer-skel-line" style="width:180px"></div>
          <div class="peer-skel-line" style="width:140px"></div>
        </div>
        <div style="height:10px"></div>
        <div class="peer-skel-line" style="width:60%"></div>
      </div>
    `);
    }
    container.innerHTML = parts.join("");
  }

  function clearPeers(container) {
    if (!container) return;

    container
      .querySelectorAll(".peer-skeleton-card")
      .forEach((el) => el.remove());

    if (container.dataset.skeleton === "1") {
      delete container.dataset.skeleton;
    }
  }

  function capturePeerScrollAnchor(container) {
    if (!container || window.scrollY < 1) return null;
    const cards = Array.from(container.querySelectorAll('.peer-card')).filter(card => card.style.display !== 'none');
    const topBoundary = 0;
    let anchor = null;
    for (const card of cards) {
      const rect = card.getBoundingClientRect();
      if (rect.bottom > topBoundary) { anchor = card; break; }
    }
    if (!anchor) return null;
    const rect = anchor.getBoundingClientRect();
    return { id: String(anchor.dataset.id || ''), top: rect.top };
  }

  function restorePeerScrollAnchor(container, anchor) {
    if (!container || !anchor?.id) return;
    const restore = () => {
      const card = Array.from(container.querySelectorAll('.peer-card')).find(el => String(el.dataset.id || '') === anchor.id);
      if (!card) return;
      const delta = card.getBoundingClientRect().top - anchor.top;
      if (Math.abs(delta) > 0.35 && Math.abs(delta) < 500) window.scrollBy({ top: delta, left: 0, behavior: 'instant' });
    };
    requestAnimationFrame(() => {
      restore();
      requestAnimationFrame(restore);
    });
  }

  async function refreshPeers(opts = {}) {

    if (opts.quiet && (document.hidden || document.querySelector('.peerx-form-modal.open, #iface-create-modal.open, dialog[open], .peer-confirm-overlay.open, .peer-action-busy, .iface-picker.is-open, .peer-scope-picker [aria-expanded="true"]') || document.activeElement?.matches('.peers-container input, .peers-container select, .peers-container textarea, #peer-pagination select'))) { window.WGWorkspace?.live(document.querySelector(".peer-hero-live"),"paused","Refresh paused"); nextSchedule(refreshDelay); return; }
    const ifaceId = opts.ifaceId ?? SELECTED_IFACE_ID;
    const ifaceName = SELECTED_IFACE_NAME;
    const abortPrev = !!opts.abortPrev || !opts.quiet;
    const quiet = !!opts.quiet;
    if (isRefreshing && !abortPrev) return;
    if (abortPrev && peersFetchCtrl) {
      try {
        peersFetchCtrl.abort("superseded-by-newer-request");
      } catch {}
    }

    const ctrl = new AbortController();
    peersFetchCtrl = ctrl;
    const { signal } = ctrl;

    const scopeId = getScopeId();
    if (typeof novaResetScope === "function") novaResetScope(scopeId, ifaceId);
    const container = $(".peers-container");
    if (peerInventorySnapshot && !currentPeerSnapshot()) {
      // Do not leave actionable cards from the old node/interface on screen.
      peerInventorySnapshot = null;
      window._peers = [];
      openMore.clear();
      container?.replaceChildren();
    }
    const scrollAnchor = quiet ? capturePeerScrollAnchor(container) : null;
    if (container && quiet) {
      container.style.setProperty('--peer-list-min-height', `${Math.ceil(container.getBoundingClientRect().height)}px`);
    }
    const title = scopeId ? "Loading peers from node…" : "Loading peers…";
    const scopeName = scopeId ? "Remote node" : "Local server";
    const sub = document.documentElement.dataset.layout === "nova"
      ? [scopeName, SELECTED_IFACE_NAME || "All interfaces"].join(" · ")
      : scopeId ? "Contacting node and syncing runtime." : "Fetching latest peers list.";

    let showTimer = null;

    if (!quiet && opts.forceLoading) {
      peersLoading(true, title, sub);
      renderPeers(container, 2);
    } else if (!quiet) {
      showTimer = setTimeout(() => {
        if (peersFetchCtrl !== ctrl || signal.aborted) return;
        peersLoading(true, title, sub);

        if (
          container &&
          (!container.children || container.children.length === 0)
        ) {
          renderPeers(container, 2);
        }
      }, 250);
    }

    isRefreshing = true;
    if(!quiet)window.WGWorkspace?.live(document.querySelector(".peer-hero-live"),"loading","Fetching status");

    const timeoutMs = scopeId
      ? REFRESH_TIMEOUT_MS_NODE
      : REFRESH_TIMEOUT_MS_LOCAL;
    const killer = setTimeout(() => {
      try {
        ctrl.abort("refresh-timeout");
      } catch {}
    }, timeoutMs);

    let url = null;
    try {
      const base = scopeId
        ? `/api/nodes/${encodeURIComponent(scopeId)}/peers`
        : "/api/peers";

      url = new URL(base, window.location.origin);

      if (scopeId) {
        if (typeof SELECTED_IFACE_NAME === "string" && SELECTED_IFACE_NAME) {
          url.searchParams.set("iface", SELECTED_IFACE_NAME);
        }
      } else {
        if (ifaceId) url.searchParams.set("iface_id", String(ifaceId));
      }

      const sync = window.WGInventorySync?.prepare(url.toString(), 'peers', {fresh: !quiet, signal});
      const res = await fetch(url.toString(), {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "application/json", ...sync?.headers },
        signal,
      });
      if (!res.ok) { sync?.invalidate(); throw new Error("HTTP " + res.status); }

      const data = sync ? await sync.read(res) : await res.json();
      if(signal.aborted || peersFetchCtrl !== ctrl || getScopeId() !== scopeId || String(SELECTED_IFACE_ID??'') !== String(ifaceId??'') || SELECTED_IFACE_NAME !== ifaceName)return;
      if(data?.error || !Array.isArray(data?.peers))throw new Error("Invalid peer response");
      if(quiet && (document.hidden || document.querySelector('.peerx-form-modal.open, #iface-create-modal.open, dialog[open], .peer-confirm-overlay.open, .peer-action-busy, .iface-picker.is-open, .peer-scope-picker [aria-expanded="true"]') || document.activeElement?.matches('.peers-container input, .peers-container select, .peers-container textarea, #peer-pagination select')))return;
      const peers = data.peers;
      if (
        peers[0]?.display_timezone &&
        typeof window.wgPanelApplyTimezone === "function"
      ) {
        window.wgPanelApplyTimezone(peers[0].display_timezone, false);
      }
      window._peers = peers;
      peerInventorySnapshot = {peers, scope: scopeId, iface: ifaceId, name: ifaceName};
      const repairParams=new URLSearchParams(location.search);
      if(repairParams.has('diagnosis_peer')&&!window.__diagnosisEditorOpened && String(scopeId||'')===String(repairParams.get('node')||'') && (!repairParams.get('interface') || SELECTED_IFACE_NAME===repairParams.get('interface'))){
        window.__diagnosisEditorOpened=true;
        const cleanURL=new URL(location.href);['diagnosis_peer','interface','node','field','key'].forEach(k=>cleanURL.searchParams.delete(k));history.replaceState(history.state,'',cleanURL);
        const key=repairParams.get('key');
        const target=peers.find(p=>scopeId ? !!key && p.public_key===key : String(p.id)===repairParams.get('diagnosis_peer'));
        if(target){
          openPeerDiagnosisEditor(target,repairParams.get('field'));
        }else window.toast?.('The requested peer is not in this interface. Select its node and interface, then run diagnosis again.','warning',{duration:8000});
      }
      renderPeerSummary(peers);
      if (typeof novaSampleTraffic === "function") novaSampleTraffic(peers, scopeId, ifaceId);

      if (!container) return;

      clearPeers(container);

      const existing = new Map(
        $$(".peer-card", container).map((c) => [String(c.dataset.id || ""), c]),
      );

      if (peers.length === 0) {
        for (const card of existing.values()) card.remove();
        container.querySelector(".peer-filter-empty")?.remove();
        if(!container.querySelector(".empty-peers"))container.innerHTML = `
        <div class="empty-peers empty-peers-pro">
          <span class="empty-peers-icon"><i class="fas fa-user-plus" aria-hidden="true"></i><svg class="nsr-empty-peer-art" width="72" height="54" viewBox="0 0 72 54" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true" focusable="false"><rect x="4" y="5" width="54" height="36" rx="5"/><path d="M11 15h39M11 22h21m-21 7h25M25 41v6m-9 0h24" opacity=".55"/><circle cx="54" cy="35" r="14" fill="var(--nsr-surface)"/><circle cx="51" cy="31" r="3.5"/><path d="M44 40q0-5 7-5m9-4v9m-4-4h8"/><path class="nsr-pulse" d="M6 51h59" opacity=".35"/></svg></span>
          <div class="empty-peers-copy">
            <strong>No peers in this interface</strong>
            <small>Select another interface to view existing peers, or create one if your permissions allow.</small>
          </div>
        </div>`;
      } else if (!novaOn()) {
        container.querySelector(".empty-peers")?.remove();

        peers.forEach((p, i) => {
          const idStr = peerDomKey(p);
          let card = existing.get(idStr);

          if (!card) {
            const wrap = document.createElement("div");
            wrap.innerHTML = cardHTML(p, i);
            card = wrap.firstElementChild;
            container.appendChild(card);
          } else if (!quiet) {
            const expected = container.children[i];
            if (expected !== card) container.insertBefore(card, expected || null);
          }

          if (!quiet || card.dataset.order == null || card.dataset.order === '') {
            card.dataset.order = String(i);
          }
          updateCard(card, p, i);
          existing.delete(idStr);
        });

        for (const [, leftover] of existing) leftover.remove();
      }

      if (quiet) {
        applyPagi();
        restorePeerScrollAnchor(container, scrollAnchor);
        requestAnimationFrame(() => requestAnimationFrame(() => {
          container.style.removeProperty('--peer-list-min-height');
          restorePeerScrollAnchor(container, scrollAnchor);
        }));
      } else {
        applyPagi?.();
      }
      if(!document.hidden)window.WGWorkspace?.live(document.querySelector(".peer-hero-live"),"ready","Updated "+new Date().toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit",timeZone:window.WG_PANEL_TIMEZONE||"UTC"}));
      refreshDelay = document.documentElement.hasAttribute("data-reseller-workspace") ? 20000 : 5000;
    } catch (err) {
      if(peersFetchCtrl !== ctrl)return;
      const msg = String(err?.message || err || "");
      const abortMsg = msg.toLowerCase();
      const isRefreshTimeout =
        abortMsg.includes("refresh-timeout") ||
        signal?.reason === "refresh-timeout";

      const benignAbort =
        err?.name === "AbortError" ||
        abortMsg.includes("superseded-by-newer-request") ||
        abortMsg.includes("superseded-by-newer-poll");

      if (benignAbort && !isRefreshTimeout) return;
      window.WGWorkspace?.live(document.querySelector(".peer-hero-live"),"stale","Retrying automatically");
      if (typeof novaTrafficStale === "function") novaTrafficStale();

      if (isRefreshTimeout) {
        const now = Date.now();

        if (now - lastErrorAt > 60000) {
          console.warn(`Peers refresh timed out after ${timeoutMs}ms`, {
            ifaceId,
            scopeId,
            url: url?.toString() || "",
          });

          toastSafe?.(
            "Peer status refresh took too long. The panel will retry automatically.",
            "warning",
          );

          lastErrorAt = now;
        }

        refreshDelay = Math.min(
          MAX_BACKOFF_MS,
          Math.max(10000, Math.round(refreshDelay * 1.7)),
        );

        return;
      }

      const now = Date.now();
      if (now - lastErrorAt > 60000) {
        console.warn("Peers refresh failed:", msg);
        toastSafe?.(
          "Temporary connection hiccup while refreshing peers. Retrying…",
          "warning",
        );
        lastErrorAt = now;
      }

      refreshDelay = Math.min(
        MAX_BACKOFF_MS,
        Math.max(7500, Math.round(refreshDelay * 1.7)),
      );
    } finally {
      clearTimeout(killer);

      if (showTimer) clearTimeout(showTimer);
      if(peersFetchCtrl !== ctrl)return;
      peersLoading(false);
      if (container) {
        clearPeers(container);
        if (quiet) setTimeout(() => { if (!peersFetchCtrl || peersFetchCtrl === ctrl) container.style.removeProperty('--peer-list-min-height'); }, 120);
      }

      firstLoad = true;
      isRefreshing = false;

      const jitter = Math.floor(Math.random() * 800);
      nextSchedule(refreshDelay + jitter);

      if (peersFetchCtrl && peersFetchCtrl.signal === signal) {
        peersFetchCtrl = null;
      }
    }
  }

  function openPeerDiagnosisEditor(target,stage){
          openEdit(peerKey(target));
          const field={allowed_ips:'allowed_ips',endpoint:'endpoint',access:'data_limit_value'}[stage]||'name';
          const input=document.querySelector('#edit-peer-form [name="'+field+'"]');
          document.querySelectorAll('#edit-peer-form .diagnosis-highlight').forEach(e=>e.classList.remove('diagnosis-highlight'));
          document.querySelector('#edit-peer-form .diagnosis-help')?.remove();
          const card=input?.closest('.peerx-form-card');card?.classList.add('diagnosis-highlight');
          const note=document.createElement('p');note.className='diagnosis-help';note.textContent='Opened from diagnosis. Review the highlighted settings, save changes, then run diagnosis again.';document.querySelector('#edit-peer-form')?.prepend(note);
          requestAnimationFrame(()=>{input?.scrollIntoView({block:'center'});input?.focus({preventScroll:true});});
  }
  window.wgOpenPeerDiagnosisEditor=(peer,stage)=>{
    if(String(getScopeId()||'')!==String(peer.node_id||''))return false;
    const target=(window._peers||[]).find(p=>peer.remote ? !!peer.public_key && p.public_key===peer.public_key : String(p.id)===String(peer.id));
    if(!target)return false;openPeerDiagnosisEditor(target,stage);return true;
  };
  document.addEventListener('visibilitychange',()=>{
    clearTimeout(refreshTimer);
    if(!document.hidden){if(!isRefreshing)void refreshPeers({quiet:true});}
    else window.WGWorkspace?.live(document.querySelector('.peer-hero-live'),'paused','Refresh paused');
  });
  window.addEventListener('wgpanel:diagnosis-changed',()=>refreshPeers({abortPrev:true}));
  window.addEventListener('rp-operation-completed',()=>{interfaceListCache.at=0;const editing=!!document.querySelector('.peerx-form-modal[aria-hidden="false"], dialog[open]');void refreshInterfacesUI({keepSelection:true,updateCreate:!editing,updateBulk:!editing});void refreshPeers({abortPrev:true});});
  async function postEdit(path, okMsg, failMsg) {
    const pathId = (String(path).match(/\/peer\/([^/]+)/) || [])[1];

    const actionCard = pathId
      ? document.querySelector(
          `.peer-card[data-id="${CSS.escape(decodeURIComponent(pathId))}"]`,
        )
      : null;

    if (actionCard) {
      actionCard.classList.add(
        "peer-actions-open",
        "peer-actions-locked",
        "peer-action-busy",
      );
    }

    const loader = toastSafe(okMsg.replace("Peer ", "") + "…", "info", true);

    try {
      const response = await fetch(apiPath(path), {
        method: "POST",
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
        },
      });

      const contentType = String(
        response.headers.get("content-type") || "",
      ).toLowerCase();

      let payload = {};

      if (contentType.includes("application/json")) {
        payload = await response.json().catch(() => ({}));
      } else {
        const text = await response.text().catch(() => "");

        if (text) {
          payload = {
            detail: text,
          };
        }
      }

      if (!response.ok) {
        const message =
          payload.detail ||
          payload.message ||
          payload.error ||
          payload.hint ||
          `HTTP ${response.status}`;

        const error = new Error(message);
        error.status = response.status;
        error.payload = payload;

        throw error;
      }

      toastSafe(payload.message || okMsg, "success");

      if (/\/reset_data$/.test(path)) {
        const id = (path.match(/\/peer\/([^/]+)/) || [])[1];

        const peer = id ? findPeer(decodeURIComponent(id)) : null;

        if (peer) {
          peer.used_effective_bytes = 0;
          peer.used_bytes_total = 0;
          peer.used_bytes = 0;
          peer.used_bytes_db = 0;
        }
      }

      await refreshPeers({
        abortPrev: true,
      });

      return payload;
    } catch (error) {
      console.error("Peer action failed:", {
        path,
        status: error?.status,
        payload: error?.payload,
        error,
      });

      const message =
        error?.payload?.detail ||
        error?.payload?.message ||
        error?.payload?.error ||
        error?.message ||
        failMsg;

      toastSafe(`${failMsg}: ${message}`, "error");

      return null;
    } finally {
      if (loader) {
        loader.classList.add("hide");

        setTimeout(() => {
          try {
            loader.remove();
          } catch (_) {}
        }, 500);
      }

      if (actionCard) {
        actionCard.classList.remove("peer-action-busy");

        setTimeout(() => {
          actionCard.classList.remove("peer-actions-locked");

          if (
            !actionCard.matches(":hover") &&
            !actionCard.contains(document.activeElement)
          ) {
            actionCard.classList.remove("peer-actions-open");
          }
        }, 500);
      }
    }
  }

  async function getShortLink(idOrPeer) {
    const peer=typeof idOrPeer==="object"?idOrPeer:findPeer(idOrPeer);
    if(!peer || !Number.isSafeInteger(Number(peer.id)) || Number(peer.id)<1)
      throw new Error("Peer inventory changed. Refresh the list and retry.");
    const identity={};
    if(typeof peer.public_key==="string"&&peer.public_key)identity.expected_public_key=peer.public_key;
    const ifaceId=Number(peer.iface_id);
    if(Number.isSafeInteger(ifaceId)&&ifaceId>0)identity.expected_iface_id=ifaceId;
    const r=await fetch(api(`/api/peer/${encodeURIComponent(String(peer.id))}/shortlink`),{
      method:"POST",credentials:"same-origin",cache:"no-store",
      headers:{Accept:"application/json","Content-Type":"application/json"},
      body:JSON.stringify(identity),signal:AbortSignal.timeout(15000)
    });
    const data=await r.json().catch(()=>null);
    if(!r.ok){
      if(r.status===404)throw new Error(data?.detail||"User link endpoint unavailable or peer no longer exists. Refresh the list and check the installed panel files.");
      if(r.status===401||r.status===403)throw new Error("User link export permission required.");
      throw new Error(data?.detail||`User link request failed (HTTP ${r.status}).`);
    }
    if(typeof data?.url!=="string"||!data.url.trim())throw new Error("No customer link returned.");
    const url=new URL(data.url,location.href);
    if(!["http:","https:"].includes(url.protocol)||url.username||url.password||!url.pathname.startsWith("/u/"))throw new Error("Invalid customer link returned.");
    return url.href;
  }

  async function userLink(e, id) {
    try {
      const peer = typeof findPeer === "function" ? findPeer(id) : null;
      const url = await getShortLink(peer || id);
      if (e.ctrlKey || e.metaKey) {
        window.open(url, "_blank", "noopener");
        toastSafe("Opened user link", "success");
      } else {
        const ok = await copyTo(url);
        toastSafe(
          ok ? "User link copied" : "Copy failed (blocked by browser)",
          ok ? "success" : "error",
        );
      }
    } catch (err) {
      console.error(err);
      toastSafe(err.message || "Failed to get user link", "error");
    }
  }
  async function handleClick(e) {
    const btn = e.target.closest('button[data-peer-action="link"]');
    if (!btn) return;
    if (e.button !== 1) return;
    const id = btn.dataset.id || btn.closest(".peer-card")?.dataset.id;
    if (!id) return;
    e.preventDefault();
    try {
      const peer = typeof findPeer === "function" ? findPeer(id) : null;
      const url = await getShortLink(peer || id);
      window.open(url, "_blank", "noopener");
      toastSafe("Opened user link", "success");
    } catch (err) {
      console.error(err);
      toastSafe(err.message || "Failed to get user link", "error");
    }
  }

  let editModal, editForm;
  function openEdit(id) {
    const p = findPeer(id);
    if (!p) return;
    if (!editModal) editModal = $("#edit-peer-modal");
    if (!editForm) editForm = $("#edit-peer-form");
    if (!editForm) return;

    editForm.dataset.id = id;
    editForm.dataset.cpPeerId = String(p.id || "");
    editForm.dataset.cpPeerKey = String(p.public_key || "");
    editForm.name && (editForm.name.value = p.name || "");
    const sel = editForm.querySelector('select[name="address"]');
    if (sel)
      sel.innerHTML = `<option value="${p.address}">${p.address}</option>`;
    editForm.allowed_ips &&
      (editForm.allowed_ips.value = p.allowed_ips || "0.0.0.0/0, ::/0");
    if (editForm.allowed_ips)
      editForm.allowed_ips.dataset.autoInternalNetworks = "";
    const editInternalToggle = document.getElementById(
      "edit-include-internal-network",
    );
    if (editInternalToggle) editInternalToggle.checked = false;

    if (editForm.endpoint) {
      editForm.endpoint.value = p.endpoint_saved || "";
      editForm.endpoint.placeholder =
        p.endpoint || "Leave empty to use interface default";
    }
    editForm.peer_endpoint &&
      (editForm.peer_endpoint.value = p.peer_endpoint || "");
    editForm.persistent_keepalive &&
      (editForm.persistent_keepalive.value = p.persistent_keepalive || "");
    editForm.mtu && (editForm.mtu.value = p.mtu || "");
    editForm.dns && (editForm.dns.value = p.dns || "");
    window.WGContentProtection?.reset(editForm);
    void window.WGContentProtection?.current(editForm,"peer",getScopeId()?null:editForm.dataset.cpPeerId,{key:editForm.dataset.cpPeerKey,node:getScopeId()});
    for(const k of ['qos_down','qos_up'])if(editForm.elements[k])editForm.elements[k].value=p[k]||0;
    editForm.data_limit_value &&
      (editForm.data_limit_value.value = p.data_limit || "");
    editForm.data_limit_unit &&
      (editForm.data_limit_unit.value = p.limit_unit || "Mi");

    const raw = parseFloat(p.time_limit_days || 0);
    let d = 0,
      h = 0;
    if (isFinite(raw) && raw > 0) {
      d = Math.floor(raw);
      h = Math.floor((raw - d) * 24 + 1e-9);
      h = Math.max(0, Math.min(23, h));
    }
    if (editForm.time_limit_days) editForm.time_limit_days.value = d || "";
    if (editForm.time_limit_hours) editForm.time_limit_hours.value = h || "";

    if (editForm.start_on_first_use)
      editForm.start_on_first_use.checked = !!p.start_on_first_use;
    if (editForm.unlimited) editForm.unlimited.checked = !!p.unlimited;
    if (editForm.phone_number)
      editForm.phone_number.value = p.phone_number || "";
    if (editForm.telegram_id) editForm.telegram_id.value = p.telegram_id || "";

    $("#edit-close")?.addEventListener("click", () => closeModal(editModal), {
      once: true,
    });
    openModal(editModal);
    const awgHost = editForm.querySelector(".awg-fields");
    if (awgHost) window.WGAwgFields?.render(awgHost, selectedInterfaceObject(), p.awg_client_options || {}, !window.RESELLER_SECTION || (window.RESELLER_PERMISSIONS||[]).includes("network_options"));
    attachEndpoint(editModal);
  }

  async function subEdit(e) {
    e.preventDefault();

    const id = editForm.dataset.id;

    applyEditInternalNetworks();

    const form = new FormData(editForm);
    const data = Object.fromEntries(form.entries());

    if (editForm.start_on_first_use) {
      data.start_on_first_use = !!editForm.start_on_first_use.checked;
    }

    if (editForm.unlimited) {
      data.unlimited = !!editForm.unlimited.checked;
    }

    const loader = toastSafe("Updating peer…", "info", true);

    try {
      const r = await fetch(api(`/api/peer/${id}`), {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
        },
        credentials: "same-origin",
        body: JSON.stringify(data),
      });















      const result = await r.json().catch(() => ({}));

      if (!r.ok) {
        const detail =
          result?.detail ||
          result?.message ||
          result?.error ||
          `HTTP ${r.status}`;

        const err = new Error(detail);

        err.status = r.status;
        err.payload = result;

        throw err;
      }

      toastSafe(result?.message || "Peer updated", "success");
      await window.WGContentProtection?.review(editForm,"peer", getScopeId()?null:editForm.dataset.cpPeerId,{key:editForm.dataset.cpPeerKey,node:getScopeId()});

      closeModal(editModal);

      await refreshPeers({
        abortPrev: true,
      });
    } catch (err) {
      console.error("Peer edit failed:", err, err?.payload || "");

      let message = err?.message || "Unknown error";





      const code = err?.payload?.error;

      if (code === "invalid_fixed_endpoint") {
        message =
          err?.payload?.detail ||
          "Invalid fixed client endpoint. Use host:port format.";
      } else if (code === "invalid_endpoint") {
        message =
          err?.payload?.detail || "Invalid endpoint. Use host:port format.";
      } else if (code === "duplicate_address" || code === "address_in_use") {
        message =
          err?.payload?.detail || "That peer IP address is already in use.";
      } else if (code === "invalid_address") {
        message =
          err?.payload?.detail || "The selected peer IP address is invalid.";
      }

      toastSafe(`Update failed: ${message}`, "error", true);
    } finally {
      if (loader) {
        loader.classList.add("hide");

        setTimeout(() => loader.remove(), 500);
      }
    }
  }


  let qrModal;
  let qrObjectUrl = null;

  function releaseQRObjectUrl() {
    if (!qrObjectUrl) return;
    URL.revokeObjectURL(qrObjectUrl);
    qrObjectUrl = null;
  }

  function itsQR() {
    if (qrModal) return qrModal;
    qrModal = document.createElement("div");
    qrModal.className = "modal peer-qr-modal";
    qrModal.id = "qr-modal";
    qrModal.setAttribute("aria-hidden", "true");
    qrModal.innerHTML = `
      <div class="modal-content qr-modal-card" role="dialog" aria-modal="true" aria-labelledby="qr-modal-title">
        <button class="modal-close" id="qr-close" aria-label="Close" type="button">&times;</button>
        <div class="qr-modal-head">
          <span class="qr-modal-icon"><i class="fas fa-qrcode" aria-hidden="true"></i></span>
          <div>
            <h2 id="qr-modal-title">Peer QR</h2>
            <small>Scan in WireGuard or download the PNG.</small>
          </div>
        </div>
        <div id="qr-img-wrap" class="qr-img-wrap"><span class="qr-loading"><i class="fas fa-circle-notch fa-spin"></i> Generating…</span></div>
        <div class="qr-actions">
          <a id="qr-download" class="btn" download="peer.png"><i class="fas fa-download"></i> Download</a>
          <button id="qr-copy-text" class="btn secondary" type="button"><i class="fas fa-clipboard"></i> Copy config</button>
        </div>
      </div>`;
    document.body.appendChild(qrModal);
    $("#qr-close", qrModal)?.addEventListener("click", () => {
      releaseQRObjectUrl();
      closeModal(qrModal);
    });
  }
  async function openQR(id) {
    itsQR();
    openModal(qrModal);
    releaseQRObjectUrl();
    const wrap = $("#qr-img-wrap", qrModal);
    wrap.innerHTML =
      '<span class="qr-loading"><i class="fas fa-circle-notch fa-spin"></i> Generating…</span>';
    const dl = $("#qr-download", qrModal);
    dl.removeAttribute("href");
    dl.removeAttribute("download");
    try {
      let r = await fetch(apiPeerPath(id, "/config_qr"), {
        credentials: "same-origin",
      });
      if (r.status === 501)
        r = await fetch(apiPeerPath(id, "/config_qr?install=1"), {
          credentials: "same-origin",
        });
      if (r.ok) {
        const blob = await r.blob();
        const url = URL.createObjectURL(blob);
        qrObjectUrl = url;
        wrap.innerHTML = `<img src="${url}" alt="Peer WireGuard QR code">`;
        dl.href = url;
        dl.download = `peer-${id}.png`;
        $("#qr-copy-text", qrModal).onclick = async () => {
          const txt = await (
            await fetch(apiPeerPath(id, "/config"), {
              credentials: "same-origin",
            })
          ).text();
          await copyTo(txt);
          toastSafe("Config copied to clipboard", "success");
        };
        return;
      }
      const txt = await (
        await fetch(apiPeerPath(id, "/config"), { credentials: "same-origin" })
      ).text();
      const configText = document.createElement('textarea');
      configText.readOnly = true;
      configText.style.cssText = 'width:100%;height:260px;border:0;outline:none;background:var(--card,#f9fafb);color:inherit;border-radius:8px;padding:8px';
      configText.value = txt;
      wrap.replaceChildren(configText);
      dl.style.display = "none";
      $("#qr-copy-text", qrModal).onclick = async () => {
        await copyTo(txt);
        toastSafe("Config copied to clipboard", "success");
      };
      toastSafe("Server QR not available. Installed? Try again.", "error");
    } catch {
      wrap.innerHTML =
        '<span style="color:#e11d48">Failed to generate QR</span>';
    }
  }

  let logsModal;
  const eventIcon = {
    created: "fa-plus-circle",
    enabled: "fa-play",
    disabled: "fa-ban",
    expired: "fa-hourglass-end",
    limit_reached: "fa-gauge-high",
    edited: "fa-edit",
    reset_data: "fa-tachometer-alt",
    reset_timer: "fa-history",
    first_use: "fa-bolt",
  };
  function itsLogs() {
    if (logsModal) return logsModal;
    logsModal = document.createElement("div");
    logsModal.className = "modal";
    logsModal.id = "logs-modal";
    logsModal.innerHTML = `
      <div class="modal-content logs">
        <button type="button" class="modal-close" id="logs-close" aria-label="Close peer logs" title="Close" style="position:absolute;top:10px;right:10px">&times;</button>
        <div class="logs-header" style="display:flex;align-items:center;gap:.6rem;margin-bottom:.75rem;">
          <i class="fas fa-list"></i><h2 style="margin:0">Peer Logs</h2>
        </div>
        <div class="logs-chips" id="logs-chips" style="display:flex;gap:.5rem;flex-wrap:wrap;margin:.25rem 0 .5rem;"></div>
        <div class="logs-tabs" style="display:flex;gap:6px;margin:.5rem 0 .25rem;border-bottom:1px solid #e5e7eb;">
          <button class="logs-tab active" data-tab="overview" style="background:transparent;border:0;cursor:pointer;padding:8px 12px;border-radius:8px 8px 0 0;font-weight:600;">Overview</button>
          <button class="logs-tab" data-tab="events" style="background:transparent;border:0;cursor:pointer;padding:8px 12px;border-radius:8px 8px 0 0;font-weight:600;">Events</button>
        </div>
        <div class="tab-panel active" data-panel="overview" style="padding-top:.75rem;">
          <div id="logs-overview" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;"></div>
        </div>
        <div class="tab-panel" data-panel="events" style="padding-top:.75rem;display:none;">
          <div class="logs-tools" style="display:flex;gap:8px;align-items:center;margin:4px 0 8px;">
            <input id="logs-search" class="input" placeholder="Search events/details…" style="height:34px;">
            <select id="logs-type" class="input" style="height:34px;width:160px">
              <option value="">All events</option>
              <option value="created">created</option>
              <option value="edited">edited</option>
              <option value="enabled">enabled</option>
              <option value="disabled">disabled</option>
              <option value="expired">expired</option>
              <option value="limit_reached">limit_reached</option>
              <option value="reset_data">reset_data</option>
              <option value="reset_timer">reset_timer</option>
              <option value="first_use">first_use</option>
            </select>
            <button id="logs-export" class="btn secondary xs" title="Export CSV">
          <i class="fas fa-file-arrow-down"></i> CSV
          </button>
          <button id="logs-clear" class="btn danger xs" title="Clear events">
          <i class="fas fa-eraser"></i> Clear
          </button>
          </div>
          <div class="logs-table-wrap" style="max-height:360px;overflow:auto;border:1px solid #e5e7eb;border-radius:8px;">
            <table class="logs-table" style="width:100%;border-collapse:separate;border-spacing:0;font-size:.95em;">
              <thead>
                <tr>
                  <th style="position:sticky;top:0;background:#f8fafc;text-align:left;padding:.55rem .5rem;border-bottom:1px solid #e5e7eb;">Time</th>
                  <th style="position:sticky;top:0;background:#f8fafc;text-align:left;padding:.55rem .5rem;border-bottom:1px solid #e5e7eb;">Event</th>
                  <th style="position:sticky;top:0;background:#f8fafc;text-align:left;padding:.55rem .5rem;border-bottom:1px solid #e5e7eb;">Details</th>
                  <th style="position:sticky;top:0;background:#f8fafc;text-align:left;padding:.55rem .5rem;border-bottom:1px solid #e5e7eb;">When</th>
                </tr>
              </thead>
              <tbody id="logs-tbody"></tbody>
            </table>
          </div>
        </div>
      </div>`;
    document.body.appendChild(logsModal);
    $("#logs-close", logsModal)?.addEventListener("click", (event) => {
      event.preventDefault();
      event.stopPropagation();
      closeModal(logsModal);
    });
    logsModal.addEventListener("click", (e) => {
      const closeButton = e.target.closest("#logs-close, .modal-close");
      if (closeButton && logsModal.contains(closeButton)) {
        e.preventDefault();
        e.stopPropagation();
        closeModal(logsModal);
        return;
      }
      if (e.target === logsModal) closeModal(logsModal);
      const t = e.target.closest(".logs-tab");
      if (!t) return;
      $$(".logs-tab", logsModal).forEach((b) =>
        b.classList.toggle("active", b === t),
      );
      $$(".tab-panel", logsModal).forEach(
        (p) =>
          (p.style.display =
            p.dataset.panel === t.dataset.tab ? "block" : "none"),
      );
    });
  }
  function openLogs(id) {
    itsLogs();
    openModal(logsModal);

    logsModal.dataset.peerId = String(id);

    const $in = (sel, root = document) => root.querySelector(sel);

    const renderChips = () => {
      const pid = logsModal.dataset.peerId;
      const peer = findPeer(pid) || {};

      const liveMiB = Math.round((Number(peer.used_bytes) || 0) / 1048576);
      const dbMiB = Math.round((Number(peer.used_bytes_db) || 0) / 1048576);
      const totalMiB = dbMiB + Math.max(0, liveMiB);

      const limit = peer ? fmtLimit(peer) : "–";
      const remain = peer
        ? peer.unlimited
          ? "Unlimited"
          : fmtAmountMiB(remainingMiB(peer), peer.limit_unit)
        : "–";

      const chips = $in("#logs-chips", logsModal);
      if (!chips) return;
      chips.innerHTML = `
      <span class="logs-chip"><i class="fas fa-gauge"></i> Usage: ${fmtAmountMiB(liveMiB, "Mi")} used</span>
      <span class="logs-chip"><i class="fas fa-database"></i> Remaining: ${remain}</span>
      <span class="logs-chip"><i class="fas fa-layer-group"></i> Limit: ${limit}</span>
      <span class="logs-chip">
        <i class="fas fa-chart-column"></i>
        Total usage: ${fmtAmountMiB(totalMiB, "Mi")}
        <button id="logs-clear-total" class="chip-btn" title="Clear lifetime total">
          <i class="fas fa-eraser"></i>
        </button>
      </span>
    `;
    };

    renderChips();
    if (logsModal._chipsTimer) clearInterval(logsModal._chipsTimer);
    logsModal._chipsTimer = setInterval(renderChips, 2000);

    if (!logsModal._hideObs) {
      logsModal._hideObs = new MutationObserver(() => {
        const hidden = logsModal.getAttribute("aria-hidden") === "true";
        if (hidden && logsModal._chipsTimer) {
          clearInterval(logsModal._chipsTimer);
          logsModal._chipsTimer = null;
        }
      });
      logsModal._hideObs.observe(logsModal, {
        attributes: true,
        attributeFilter: ["aria-hidden"],
      });
    }

    const peer = findPeer(id) || {};
    const epStr = endpointDisplay(peer);
    $in("#logs-overview", logsModal).innerHTML = `
    <div class="logs-pill"><i class="fas fa-user"></i><strong>Name:</strong>&nbsp;${peerEsc(peer.name ?? "–")}</div>
    <div class="logs-pill"><i class="fas fa-network-wired"></i><strong>Address:</strong>&nbsp;${peerEsc(peer.address ?? "–")}</div>
    <div class="logs-pill"><i class="fas fa-globe"></i><strong>Endpoint:</strong>&nbsp;${epStr || "–"}</div>
    <div class="logs-pill"><i class="fas fa-shield-halved"></i><strong>Interface:</strong>&nbsp;${peerEsc(peer.iface ?? "–")}</div>
    <div class="logs-pill"><i class="fas fa-clock"></i><strong>Status:</strong>&nbsp;${cap(peer.status ?? "–")}</div>
  `;

    const logsFetchUrl = api(apiPeerPath(id, "/logs"));
    const logsTbodyLoading = $in("#logs-tbody", logsModal);
    if (logsTbodyLoading) {
      logsTbodyLoading.innerHTML = `<tr><td colspan="4" class="logs-empty"><i class="fas fa-circle-notch fa-spin"></i><span>Loading peer events…</span></td></tr>`;
    }

    fetch(logsFetchUrl, { credentials: "same-origin" })
      .then(async (r) => {
        if (!r.ok) {
          const txt = await r.text().catch(() => "");
          throw new Error(`HTTP ${r.status}: ${txt.slice(0, 160)}`);
        }
        return r.json();
      })
      .then((payload) => {
        const logs = payload?.logs || [];
        const logPeer = payload?.peer || peer;
        if (
          logPeer.display_timezone &&
          typeof window.wgPanelApplyTimezone === "function"
        ) {
          window.wgPanelApplyTimezone(logPeer.display_timezone, false);
        }
        const overview = $in("#logs-overview", logsModal);
        const toLocalStr = (val) => {
          if (val == null) return null;
          if (typeof val === "number") return fmtLocalTs(normEpoch(val));
          const t = tsFrom(val);
          return t ? fmtLocalTs(t) : String(val);
        };

        const createdEvt = (logs || []).find((l) => l.event === "created");
        const createdWhen =
          logPeer.created_at_display ||
          (logPeer.created_at_ts != null
            ? fmtLocalTs(normEpoch(Number(logPeer.created_at_ts)))
            : logPeer.created_at
              ? toLocalStr(logPeer.created_at)
              : createdEvt?.time_display || toLocalStr(createdEvt?.time));
        if (createdWhen)
          overview.innerHTML += `<div class="logs-pill"><i class="fas fa-calendar-plus"></i><strong>Created:</strong>&nbsp;${createdWhen}</div>`;

        const firstUsedEvt = (logs || []).find((l) => l.event === "first_use");
        const firstUsedWhen =
          logPeer.first_used_at_display ||
          (logPeer.first_used_at_ts != null
            ? fmtLocalTs(normEpoch(Number(logPeer.first_used_at_ts)))
            : logPeer.first_used_at
              ? toLocalStr(logPeer.first_used_at)
              : firstUsedEvt?.time_display || toLocalStr(firstUsedEvt?.time));
        if (firstUsedWhen)
          overview.innerHTML += `<div class="logs-pill"><i class="fas fa-bolt"></i><strong>First used:</strong>&nbsp;${firstUsedWhen}</div>`;

        const logExpiryTs = effectiveExpiryTs(logPeer);
        const expiresWhen =
          logPeer.expires_at_display ||
          (logExpiryTs ? fmtLocalTs(logExpiryTs) : null);
        if (expiresWhen)
          overview.innerHTML += `<div class="logs-pill"><i class="fas fa-hourglass-end"></i><strong>Expires:</strong>&nbsp;${expiresWhen}</div>`;

        const tbody = $in("#logs-tbody", logsModal);
        const draw = () => {
          const q = ($in("#logs-search", logsModal).value || "").toLowerCase();
          const type = $in("#logs-type", logsModal).value || "";
          const rows = (logs || [])
            .filter((l) => !type || l.event === type)
            .filter(
              (l) =>
                !q ||
                (l.event || "").toLowerCase().includes(q) ||
                (l.details || "").toLowerCase().includes(q) ||
                String(l.time || "")
                  .toLowerCase()
                  .includes(q),
            )
            .map((l) => {
              const ic = eventIcon[l.event] || "fa-info-circle";
              const t =
                typeof l.time === "number" ? normEpoch(l.time) : tsFrom(l.time);
              const when = l.time_display || (t ? fmtLocalTs(t) : l.time || "");
              const whenRel = (() => {
                const s = Math.max(0, nowSec() - (t ?? nowSec()));
                const r = (n, u) => `${n} ${u}${n > 1 ? "s" : ""} ago`;
                if (s < 60) return r(s, "sec");
                const m = Math.floor(s / 60);
                if (m < 60) return r(m, "min");
                const h = Math.floor(m / 60);
                if (h < 24) return r(h, "hour");
                const d = Math.floor(h / 24);
                if (d < 30) return r(d, "day");
                const mo = Math.floor(d / 30);
                if (mo < 12) return r(mo, "month");
                return r(Math.floor(mo / 12), "year");
              })();
              return `
              <tr>
                <td style="padding:.5rem .5rem;border-bottom:1px solid #f1f5f9;white-space:nowrap">${when}</td>
                <td style="padding:.5rem .5rem;border-bottom:1px solid #f1f5f9;">
                  <span style="display:inline-flex;align-items:center;gap:.45rem;font-weight:600;">
                    <i class="fas ${ic}"></i>${l.event.replace(/_/g, " ")}
                  </span>
                </td>
                <td style="padding:.5rem .5rem;border-bottom:1px solid #f1f5f9;">${formatEventDetails(l.details).replace(/\n/g, "<br>")}</td>
                <td style="padding:.5rem .5rem;border-bottom:1px solid #f1f5f9;white-space:nowrap;color:#64748b">${whenRel}</td>
              </tr>`;
            })
            .join("");
          tbody.innerHTML =
            rows ||
            `<tr><td colspan="4" class="logs-empty"><i class="fas fa-inbox"></i><span>No events yet</span><small>New actions for this peer will appear here.</small></td></tr>`;
        };
        draw();
        $in("#logs-search", logsModal).oninput = debounce(draw, 120);
        $in("#logs-type", logsModal).onchange = draw;

        const btnExport = $in("#logs-export", logsModal);
        if (btnExport) {
          btnExport.onclick = () => {
            const csv = ["time,event,details"]
              .concat(
                (logs || []).map((l) => {
                  const rawTs =
                    typeof l.time === "number"
                      ? normEpoch(l.time)
                      : tsFrom(l.time);
                  const csvTime =
                    l.time_display ||
                    (rawTs ? fmtLocalTs(rawTs) : l.time || "");
                  const det = formatEventDetails(l.details)
                    .replaceAll('"', '""')
                    .replaceAll("\n", "; ");
                  return `"${csvTime}","${l.event}","${det}"`;
                }),
              )
              .join("\n");
            const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `peer-${id}-logs.csv`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
          };
        }

        const btnClear = $in("#logs-clear", logsModal);
        if (btnClear) {
          btnClear.onclick = async () => {
            const ok = await confirmBoxIn(
              logsModal,
              "Clear all events for this peer?",
              {
                title: "Clear peer events",
                yesText: "Clear",
                noText: "Cancel",
              },
            );
            if (!ok) return;
            try {
              const r = await fetch(api(apiPeerPath(id, "/logs")), {
                method: "DELETE",
                credentials: "same-origin",
              });
              if (!r.ok) throw new Error("HTTP " + r.status);
              toastSafe("Events cleared", "success");
              $in("#logs-tbody", logsModal).innerHTML =
                `<tr><td colspan="4" class="logs-empty"><i class="fas fa-inbox"></i><span>No events yet</span><small>New actions for this peer will appear here.</small></td></tr>`;
            } catch {
              toastSafe("Failed to clear events", "error");
            }
          };
        }
      })
      .catch((err) => {
        console.error("Peer logs failed:", err);
        const tbody = $in("#logs-tbody", logsModal);
        if (tbody) {
          tbody.innerHTML = `<tr><td colspan="4" class="logs-empty error"><i class="fas fa-triangle-exclamation"></i><span>Could not load peer logs</span><small>${peerEsc(err.message || err)}</small></td></tr>`;
        }
        toastSafe("Failed to load logs", "error");
      });

    if (!logsModal._bindClearTotal) {
      logsModal.addEventListener("click", async (ev) => {
        const btn = ev.target.closest("#logs-clear-total");
        if (!btn) return;

        const pid = logsModal.dataset.peerId;
        const ok = await confirmBoxIn(
          logsModal,
          "Clear lifetime total usage for this peer?",
          {
            title: "Clear total usage",
            yesText: "Clear",
            noText: "Cancel",
          },
        );
        if (!ok) return;

        try {
          const r = await fetch(api(apiPeerPath(pid, "/clear_total")), {
            method: "POST",
            credentials: "same-origin",
          });
          if (!r.ok) throw new Error("HTTP " + r.status);

          const p = findPeer(pid);
          if (p) p.used_bytes_db = 0;
          renderChips();
          toastSafe("Lifetime total cleared", "success");
        } catch {
          toastSafe("Failed to clear lifetime total", "error");
        }
      });
      logsModal._bindClearTotal = true;
    }
  }

  let confirmModal, confirmText, confirmYes, confirmNo;

  function uiConfirm() {
    if (confirmModal) return;

    confirmModal = document.createElement("div");
    confirmModal.className = "peer-confirm-overlay";
    confirmModal.innerHTML = `
    <div class="peer-confirm-card" role="dialog" aria-modal="true" aria-labelledby="peer-confirm-title">
      <div class="peer-confirm-icon" id="peer-confirm-icon"><i class="fas fa-circle-question"></i></div>
      <div class="peer-confirm-copy">
        <h3 id="peer-confirm-title">Confirm action</h3>
        <p id="confirm-text"></p>
      </div>
      <div class="peer-confirm-actions">
        <button id="confirm-no" class="btn secondary" type="button">Cancel</button>
        <button id="confirm-yes" class="btn" type="button">Continue</button>
      </div>
    </div>
  `;

    document.body.appendChild(confirmModal);

    confirmText = confirmModal.querySelector("#confirm-text");
    confirmYes = confirmModal.querySelector("#confirm-yes");
    confirmNo = confirmModal.querySelector("#confirm-no");
  }

  function ensureModalBackdrop(m) {
    if (!m) return null;
    let bd = m.querySelector(":scope > .modal-backdrop");
    if (!bd) {
      bd = document.createElement("div");
      bd.className = "modal-backdrop";
      m.prepend(bd);
    }
    if (!bd.__peerBackdropBound) {
      bd.addEventListener("click", () => closeModal(m));
      bd.__peerBackdropBound = true;
    }
    return bd;
  }

  let modalOpenEpoch = 0;

  function beginModalOpenRequest() {
    modalOpenEpoch += 1;
    return modalOpenEpoch;
  }

  function modalOpenRequestIsCurrent(ticket) {
    return ticket === modalOpenEpoch;
  }

  function openModal(m) {
    if(m?.id==="peer-modal"||m?.id==="bulk-modal")window.WGContentProtection?.reset(m.querySelector("#create-peer-form,#bulk-form"));
    document
      .querySelectorAll(".modal.open")
      .forEach((el) => { el.classList.remove("open"); el.setAttribute("aria-hidden", "true"); });
    if (m) {
      m.__peerReturnFocus = document.activeElement;
      m.setAttribute("aria-hidden", "false");
      m.setAttribute("aria-modal", "true");
      ensureModalBackdrop(m);
      m.classList.add("open");
      document.body.classList.add("modal-open");
      if (m.id === "peer-modal" || m.id === "bulk-modal") {
        const host = m.querySelector(".awg-fields");
        if (host) window.WGAwgFields?.render(host, selectedInterfaceObject(), {}, !window.RESELLER_SECTION || (window.RESELLER_PERMISSIONS||[]).includes('network_options'));
      }

      if (document.documentElement.classList.contains("wg-mobile-shell")) {
        const scrollers = [
          m.querySelector("#create-peer-form"),
          m.querySelector("#edit-peer-form"),
          m.querySelector("#bulk-form"),
          m.querySelector(".peerx-dialog"),
          m.querySelector(".modal-content"),
        ].filter(Boolean);
        requestAnimationFrame(() => {
          scrollers.forEach((el) => {
            try {
              el.scrollTop = 0;
              el.scrollLeft = 0;
            } catch (_) {}
          });
        });
      }
    }
  }

  function closeModal(m) {
    modalOpenEpoch += 1;

    if (m) {
      m.classList.remove("open");
      m.setAttribute("aria-hidden", "true");
      if (m.__peerReturnFocus?.isConnected) m.__peerReturnFocus.focus({preventScroll:true});
    }
    if (!document.querySelector(".modal.open")) {
      document.body.classList.remove("modal-open");
    }
  }

  function confirmBox(msg, opts = {}) {
    if(window.wgConfirm)return window.wgConfirm({title:opts.title||'Confirm action',body:String(msg||''),okText:opts.yesText||'Continue',cancelText:opts.noText||'Cancel',variant:/delete|remove|clear|blocked|stop|disable|discard|reset/i.test(String(msg||'')+' '+String(opts.title||''))?'danger':undefined});
    uiConfirm();
    return new Promise((resolve) => {
      const danger = /delete|remove|clear|blocked|stop/i.test(
        String(msg || "") + " " + String(opts.title || ""),
      );
      const titleEl = confirmModal.querySelector("#peer-confirm-title");
      const iconBox = confirmModal.querySelector("#peer-confirm-icon");
      const icon = iconBox?.querySelector("i");

      titleEl.textContent =
        opts.title || (danger ? "Confirm dangerous action" : "Confirm action");
      confirmText.textContent = msg || "";
      confirmYes.textContent = opts.yesText || (danger ? "Continue" : "Yes");
      confirmNo.textContent = opts.noText || "Cancel";
      confirmYes.classList.toggle("danger", danger);
      iconBox?.classList.toggle("danger", danger);
      confirmModal.classList.toggle("is-danger", danger);
      if (icon)
        icon.className = `fas ${danger ? "fa-trash-can" : "fa-circle-question"}`;

      confirmModal.classList.add("open");
      document.body.classList.add("modal-open");

      const y = () => done(true),
        n = () => done(false);
      function done(ans) {
        confirmModal.classList.remove("open");
        confirmModal.classList.remove("is-danger");
        if (!document.querySelector(".modal.open"))
          document.body.classList.remove("modal-open");
        confirmYes.removeEventListener("click", y);
        confirmNo.removeEventListener("click", n);
        document.removeEventListener("keydown", keyHandler);
        resolve(ans);
      }
      function keyHandler(e) {
        if (e.key === "Escape") {
          e.preventDefault();
          done(false);
        }
        if (e.key === "Enter" && !opts.safeDefault) {
          e.preventDefault();
          done(true);
        }
      }
      confirmYes.addEventListener("click", y);
      confirmNo.addEventListener("click", n);
      document.addEventListener("keydown", keyHandler);
      confirmModal.addEventListener(
        "click",
        (e) => {
          if (e.target === confirmModal) done(false);
        },
        { once: true },
      );
      setTimeout(() => (opts.safeDefault ? confirmNo : confirmYes)?.focus?.({ preventScroll: true }), 30);
    });
  }

  function confirmBoxIn(container, msg, opts = {}) {
    if(window.wgConfirm)return window.wgConfirm({title:opts.title||'Confirm action',body:String(msg||''),okText:opts.yesText||'Continue',cancelText:opts.noText||'Cancel',variant:/delete|remove|clear|danger|disable|discard|reset/i.test(String(msg||'')+' '+String(opts.title||''))?'danger':undefined});
    const {
      title = "Confirm action",
      yesText = "Continue",
      noText = "Cancel",
    } = opts;

    return new Promise((resolve) => {
      const host =
        container?.querySelector?.(".modal-content") ||
        container ||
        document.body;
      if (host && getComputedStyle(host).position === "static")
        host.style.position = "relative";

      host.querySelectorAll(".cbi-wrap").forEach((w) => w.remove());

      const danger = /delete|remove|clear|danger/i.test(
        String(title) + " " + String(msg),
      );
      const wrap = document.createElement("div");
      wrap.className = "cbi-wrap";
      Object.assign(wrap.style, {
        position: "absolute",
        inset: "0",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        zIndex: 80,
        padding: "16px",
      });

      wrap.innerHTML = `
      <div class="cbi-card" role="dialog" aria-modal="true" aria-label="${peerEsc(title)}" tabindex="-1">
        <div class="cbi-icon ${danger ? "danger" : ""}"><i class="fas ${danger ? "fa-triangle-exclamation" : "fa-circle-question"}"></i></div>
        <div class="cbi-copy">
          <h3>${peerEsc(title)}</h3>
          <p>${peerEsc(msg || "")}</p>
        </div>
        <div class="cbi-actions">
          <button class="btn secondary" id="cbi-no" type="button">${peerEsc(noText)}</button>
          <button class="btn ${danger ? "danger" : ""}" id="cbi-yes" type="button">${peerEsc(yesText)}</button>
        </div>
      </div>
    `;

      host.appendChild(wrap);

      const inner = wrap.querySelector(".cbi-card");
      const yes = wrap.querySelector("#cbi-yes");
      const no = wrap.querySelector("#cbi-no");

      setTimeout(() => {
        inner?.focus();
        yes?.focus();
      }, 10);

      const done = (ans) => {
        try {
          wrap.remove();
        } catch {}
        resolve(ans);
      };

      yes.addEventListener("click", () => done(true), { once: true });
      no.addEventListener("click", () => done(false), { once: true });

      wrap.addEventListener("click", (e) => {
        if (e.target === wrap) done(false);
      });

      inner.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
          e.preventDefault();
          done(false);
        }
        if (e.key === "Enter" && document.activeElement !== no) {
          e.preventDefault();
          done(true);
        }
      });
    });
  }

  function modalOpen(el) {
    return !!(
      el &&
      getComputedStyle(el).display !== "none" &&
      el.classList.contains("open")
    );
  }
  function refreshDefaultIface(iface) {
    applyInternalNetworks(
      "peer",
      document.getElementById("peer-allowed-ips"),
      iface,
    );
    const ep = document.querySelector('#peer-modal input[name="endpoint"]');
    if (!ep || !iface) return;
    if (ep.dataset.lastIface !== String(SELECTED_IFACE_ID))
      ep.dataset.userEdited = "0";
    if (ep.dataset.userEdited === "1") return;

    ep.value = "";
    ep.placeholder = "Leave empty to use interface default";
    ep.dataset.lastIface = String(SELECTED_IFACE_ID);

    ep.addEventListener(
      "input",
      () => {
        ep.dataset.userEdited = "1";
      },
      { once: true },
    );
  }

  function refreshBulkIface(iface) {
    applyInternalNetworks(
      "bulk",
      document.querySelector("#bulk-allowed-ips, #bulk-allowed_ips"),
      iface,
    );
    const input = document.querySelector("#bulk-endpoint");
    if (!input || !iface) return;
    if (input.dataset.lastIface !== String(SELECTED_IFACE_ID))
      input.dataset.userEdited = "0";
    if (input.dataset.userEdited === "1") return;

    input.value = "";
    input.placeholder = "Leave empty to use interface default";
    input.dataset.lastIface = String(SELECTED_IFACE_ID);

    input.addEventListener(
      "input",
      () => {
        input.dataset.userEdited = "1";
      },
      { once: true },
    );
  }

  function renderInterfaceDropdown() {
    const trigger = document.getElementById("iface-picker-trigger");
    const menu = document.getElementById("iface-picker-menu");
    const label = document.getElementById("iface-picker-label");
    const selectedDot = document.getElementById("iface-picker-dot");

    if (!trigger || !menu || !label) {
      return;
    }

    const interfaces = Array.isArray(window.IFACES) ? window.IFACES : [];

    const selected =
      typeof findIfaceById === "function"
        ? findIfaceById(SELECTED_IFACE_ID)
        : interfaces.find(
            (iface) => String(iface.id) === String(SELECTED_IFACE_ID),
          );

    trigger.classList.toggle("is-awg", selected?.protocol === "amneziawg");
    if (selected) {
      label.textContent = [selected.name || "Interface", selected.protocol === "amneziawg" ? "AWG" : "", window.WGResellerAssignment?.label(selected)].filter(Boolean).join(" · ");

      if (selectedDot) {
        selectedDot.className = [
          "iface-dot",
          selected.is_up === true
            ? "up"
            : selected.is_up === false
              ? "down"
              : "",
        ]
          .filter(Boolean)
          .join(" ");
      }
    } else {
      label.textContent = interfaces.length
        ? "Select interface"
        : "No interfaces";

      if (selectedDot) {
        selectedDot.className = "iface-dot";
      }
    }

    const signature=JSON.stringify([SELECTED_IFACE_ID,interfaces.map(i=>[i.id,i.name,i.protocol,i.is_up,i.address,i.listen_port,i.reseller_assignments])]);
    if(menu._wgInterfaceSignature===signature)return;
    menu._wgInterfaceSignature=signature;
    menu.replaceChildren();

    if (!interfaces.length) {
      const empty = document.createElement("div");
      empty.className = "iface-picker-empty";

      const icon = document.createElement("i");
      icon.className = "fas fa-circle-info";
      icon.setAttribute("aria-hidden", "true");

      const copy = document.createElement("span");
      copy.textContent = "No interfaces available";

      empty.append(icon, copy);
      menu.appendChild(empty);

      trigger.disabled = true;
      setIfacePickerOpen(false);
      return;
    }

    trigger.disabled = false;

    const fragment = document.createDocumentFragment();

    for (const iface of interfaces) {
      const option = document.createElement("button");
      option.type = "button";
      option.className = "iface-picker-option";
      option.classList.toggle("is-awg", iface.protocol === "amneziawg");
      option.setAttribute("role", "option");

      const active = String(iface.id) === String(SELECTED_IFACE_ID);

      option.classList.toggle("is-active", active);
      option.setAttribute("aria-selected", active ? "true" : "false");

      const stateClass =
        iface.is_up === true ? "up" : iface.is_up === false ? "down" : "";

      const stateLabel =
        iface.is_up === true
          ? "Running"
          : iface.is_up === false
            ? "Stopped"
            : "Unavailable";

      const main = document.createElement("span");
      main.className = "iface-picker-option-main";

      const dot = document.createElement("span");
      dot.className = ["iface-dot", stateClass].filter(Boolean).join(" ");
      dot.setAttribute("aria-hidden", "true");

      const copy = document.createElement("span");
      copy.className = "iface-picker-option-copy";

      const top = document.createElement("span");
      top.className = "iface-picker-option-top";

      const name = document.createElement("strong");
      name.textContent = String(iface.name || iface.id || "Interface") + (iface.protocol === "amneziawg" ? " · AWG" : "");

      const state = document.createElement("span");
      state.className = ["iface-picker-state", stateClass]
        .filter(Boolean)
        .join(" ");
      state.textContent = stateLabel;

      top.append(name, state);

      const meta = document.createElement("small");

      const details = [];

      if (iface.address) {
        details.push(String(iface.address));
      }

      if (iface.listen_port) {
        details.push(`UDP ${iface.listen_port}`);
      }

      meta.textContent = details.length
        ? details.join("  •  ")
        : (iface.protocol === "amneziawg" ? "AmneziaWG interface" : "WireGuard interface");

      copy.append(top, meta);
      const assignment = window.WGResellerAssignment?.label(iface);
      if (assignment) {
        const owner = document.createElement('small');
        owner.className = 'iface-reseller-assignment';
        owner.textContent = assignment;
        copy.append(owner);
      }
      main.append(dot, copy);
      option.appendChild(main);

      if (active) {
        const check = document.createElement("span");
        check.className = "iface-picker-check";
        check.setAttribute("aria-label", "Selected");
        check.innerHTML = '<i class="fas fa-check" aria-hidden="true"></i>';

        option.appendChild(check);
      }

      option.addEventListener("click", () => {
        setIfacePickerOpen(false);

        setIfaceById(iface.id, {
          fromUser: true,
          force: true,
        });
      });

      fragment.appendChild(option);
    }

    menu.appendChild(fragment);
  }

  function setIfacePickerOpen(open) {
    const picker = document.getElementById("iface-picker");
    const trigger = document.getElementById("iface-picker-trigger");
    const menu = document.getElementById("iface-picker-menu");

    if (!trigger || !menu) return;

    const next = !!open && !trigger.disabled;
    trigger.setAttribute("aria-expanded", next ? "true" : "false");
    menu.hidden = !next;
    picker?.classList.toggle("is-open", next);

    if (next) {
      const active = menu.querySelector(".iface-picker-option.is-active");
      (active || menu.querySelector(".iface-picker-option"))?.focus({
        preventScroll: true,
      });
    }
  }

  function toggleIfacePicker() {
    const trigger = document.getElementById("iface-picker-trigger");

    if (!trigger) {
      return;
    }

    const open = trigger.getAttribute("aria-expanded") === "true";

    setIfacePickerOpen(!open);
  }

  document
    .getElementById("iface-picker-trigger")
    ?.addEventListener("click", (event) => {
      event.preventDefault();
      event.stopPropagation();
      toggleIfacePicker();
    });

  document
    .getElementById("iface-picker-trigger")
    ?.addEventListener("keydown", (event) => {
      if (
        event.key === "ArrowDown" ||
        event.key === "Enter" ||
        event.key === " "
      ) {
        event.preventDefault();
        setIfacePickerOpen(true);
      }
    });

  document
    .getElementById("iface-picker-menu")
    ?.addEventListener("keydown", (event) => {
      const options = Array.from(
        document.querySelectorAll("#iface-picker-menu .iface-picker-option"),
      );
      if (!options.length) return;

      const index = Math.max(0, options.indexOf(document.activeElement));

      if (event.key === "ArrowDown") {
        event.preventDefault();
        options[(index + 1) % options.length].focus();
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        options[(index - 1 + options.length) % options.length].focus();
      } else if (event.key === "Escape") {
        event.preventDefault();
        setIfacePickerOpen(false);
        document.getElementById("iface-picker-trigger")?.focus();
      }
    });

  document.addEventListener("click", (event) => {
    if (!event.target.closest(".iface-picker")) {
      setIfacePickerOpen(false);
    }
  });

  let interfaceListCache = {
    scope: null,
    at: 0,
    data: null,
  };

  let interfaceRefreshSequence = 0;
  async function refreshInterfacesUI({
    keepSelection = true,
    updateCreate = true,
    updateBulk = true,
    force = false,
  } = {}) {
    const sequence=++interfaceRefreshSequence;
    const prevScope = window._lastScopeId ?? "";
    const scopeId = getScopeId();

    let interfaces = [];

    try {
      const now = Date.now();
      const cacheFresh =
        !force &&
        interfaceListCache.data &&
        interfaceListCache.scope === scopeId &&
        now - interfaceListCache.at < 2500;

      let raw;

      if (cacheFresh) {
        raw = interfaceListCache.data;
      } else {
        const path = scopeId
          ? `/api/nodes/${encodeURIComponent(scopeId)}/interfaces`
          : `/api/get-interfaces`;

        const r = await fetch(path, {
          credentials: "same-origin",
          cache: "no-store",
        });

        if (!r.ok) {
          throw new Error(`HTTP ${r.status}`);
        }

        const j = await r.json();

        if(sequence!==interfaceRefreshSequence || getScopeId()!==scopeId)return;
        if(!Array.isArray(j.interfaces))throw new Error("Invalid interface response");
        raw = j.interfaces;

        interfaceListCache = {
          scope: scopeId,
          at: now,
          data: raw,
        };
      }

      interfaces = raw
        .map((it, idx) => {
          const syntheticId = scopeId
            ? `n${scopeId}:${it.name || idx}`
            : String(it.id ?? idx);

          return {
            ...it,
            id: it.id != null ? String(it.id) : syntheticId,
            name: it.name || it.id || `wg${idx}`,
          };
        })
        .sort((a, b) =>
          String(a.name || "").localeCompare(String(b.name || ""), undefined, {
            numeric: true,
            sensitivity: "base",
          }),
        );
    } catch (e) {
      console.warn("refreshInterfacesUI: failed to fetch interfaces", e);

      return;
    }

    if(sequence!==interfaceRefreshSequence || getScopeId()!==scopeId)return;
    let diagnosisSelectedNow=false;
    const diagnosisParams = new URLSearchParams(location.search);
    if(diagnosisParams.has('diagnosis_peer') && !window.__diagnosisInterfaceSelected){
      const match=interfaces.find(i=>i.name===diagnosisParams.get('interface'));
      if(match){SELECTED_IFACE_ID=match.id;window._lastScopeId=scopeId;window.__diagnosisInterfaceSelected=true;diagnosisSelectedNow=true;}
    }
    IFACES = interfaces;
    window.IFACES = interfaces;

    const scopeChanged = scopeId !== prevScope && !diagnosisSelectedNow;
    const keepId = !scopeChanged && keepSelection ? SELECTED_IFACE_ID : null;
    const stillThere =
      keepId && IFACES.some((i) => String(i.id) === String(keepId));
    const newSel = stillThere ? keepId : (IFACES[0]?.id ?? null);

    if (newSel != null) {
      if (scopeChanged || String(SELECTED_IFACE_ID??'') !== String(newSel)) {
        setIfaceById(String(newSel));
      } else {
        SELECTED_IFACE_NAME=findIfaceById(newSel)?.name||null;
        updateActiveInterface();
      }
    } else {
      SELECTED_IFACE_ID=null;SELECTED_IFACE_NAME=null;updateActiveInterface();
    }

    window._lastScopeId = scopeId;

    const getIfaceById = (id) => {
      if (typeof findIfaceById === "function") return findIfaceById(id);
      return IFACES.find((i) => String(i.id) === String(id));
    };

    if (updateCreate) {
      const createModal = document.querySelector("#peer-modal");
      if (createModal) {
        const ifaceIdForCreate = SELECTED_IFACE_ID ?? newSel;
        const iface = getIfaceById(ifaceIdForCreate);

        if (iface) {
          const addrSel =
            createModal.querySelector("#create-address-select") ||
            createModal.querySelector('select[name="address"]');
          if (addrSel) {
            const prevAddr = addrSel.value;
            const options = (iface.available_ips || [])
              .map((ip) => `<option value="${peerEsc(ip)}">${peerEsc(ip)}</option>`)
              .join("");
            addrSel.innerHTML = (window.RESELLER_SECTION === "peers" ? '<option value="">Automatic allocation</option>' : '') + options;

            if (
              prevAddr &&
              [...addrSel.options].some((o) => o.value === prevAddr)
            ) {
              addrSel.value = prevAddr;
            }

            const hiddenAddr = document.getElementById("create-address");
            if (hiddenAddr) hiddenAddr.value = addrSel.value || "";
          }

          if (typeof refreshDefaultIface === "function") {
            refreshDefaultIface(iface);
          }
        }

        const hiddenIface = document.getElementById("create-iface-id");
        if (hiddenIface)
          hiddenIface.value = scopeId ? "" : String(SELECTED_IFACE_ID ?? "");
      }
    }

    if (updateBulk) {
      const bulkModal = document.getElementById("bulk-modal");
      const bulkIfaceSel =
        document.getElementById("bulk-iface") ||
        bulkModal?.querySelector('select[name="iface"]') ||
        bulkModal?.querySelector('select[name="iface_id"]');

      if (bulkIfaceSel) {
        const prev =
          bulkIfaceSel.value ||
          (SELECTED_IFACE_ID != null ? String(SELECTED_IFACE_ID) : null);

        if(window.WGWorkspace) window.WGWorkspace.options(bulkIfaceSel,IFACES.map(i=>({value:i.id,label:(i.name??i.id)+(i.protocol==="amneziawg"?" · AWG":" · WG")})));
        else bulkIfaceSel.replaceChildren(...IFACES.map(i=>new Option((i.name??i.id)+(i.protocol==="amneziawg"?" · AWG":" · WG"),i.id)));

        const chosen =
          prev &&
          [...bulkIfaceSel.options].some((o) => o.value === String(prev))
            ? String(prev)
            : newSel != null
              ? String(newSel)
              : bulkIfaceSel.options[0]?.value || "";

        if (chosen) bulkIfaceSel.value = chosen;


        bulkIfaceSel.onchange = () => {
          const iface = getIfaceById(bulkIfaceSel.value);
          if (iface && typeof refreshBulkIface === "function") refreshBulkIface(iface);
        };

        const iface0 = getIfaceById(bulkIfaceSel.value);
        if (iface0 && typeof refreshBulkIface === "function") {
          refreshBulkIface(iface0);
        }
      }

      if (typeof bulkAvailability === "function") {
        bulkAvailability();
      }
    }






    if (typeof renderInterfaceDropdown === "function") {
      renderInterfaceDropdown();
    }
  }

  window.refreshInterfacesUI = refreshInterfacesUI;
  let IFACES = [];
  let SELECTED_IFACE_ID = null;
  let SELECTED_IFACE_NAME = null;
  let peersFetchAbort = null;

  function findIfaceById(id) {
    return IFACES.find((i) => String(i.id) === String(id));
  }
  function setIfaceById(id, opts = {}) {
    const o = opts || {};
    const fromUser = !!o.fromUser;
    const force = !!o.force;

    const key = String(id);
    const wasSame =
      SELECTED_IFACE_ID != null && String(SELECTED_IFACE_ID) === key;

    if (wasSame && fromUser && !force) {
      if (typeof updateActiveInterface === "function") {
        updateActiveInterface();
      }

      if (typeof renderInterfaceDropdown === "function") {
        renderInterfaceDropdown();
      }

      return;
    }

    SELECTED_IFACE_ID = key;

    const iface =
      typeof findIfaceById === "function"
        ? findIfaceById(key)
        : Array.isArray(IFACES)
          ? IFACES.find((i) => String(i.id) === key)
          : null;

    SELECTED_IFACE_NAME = iface ? iface.name || null : null;

    try {
      localStorage.setItem("selected_iface_id", String(SELECTED_IFACE_ID));
    } catch (_) {}

    if (typeof updateActiveInterface === "function") updateActiveInterface();

    try {
      pagination.page = 1;
      savePagination?.();
    } catch (_) {}

    const hiddenIface = document.getElementById("create-iface-id");
    if (hiddenIface)
      hiddenIface.value = getScopeId() ? "" : String(SELECTED_IFACE_ID);

    if (iface && typeof refreshDefaultIface === "function") {
      const ep = document.querySelector('#peer-modal input[name="endpoint"]');
      if (ep && ep.dataset.userEdited !== "1") refreshDefaultIface(iface);
    }

    if (iface && typeof refreshBulkIface === "function") {
      const epBulk = document.querySelector("#bulk-endpoint");
      if (epBulk && epBulk.dataset.userEdited !== "1") refreshBulkIface(iface);
    }

    const addrSel = document.querySelector(
      '#peer-modal #create-address-select, #peer-modal select[name="address"]',
    );
    if (addrSel && iface?.available_ips) {
      setCreateAddressOptions(iface.available_ips || []);
    }

    if (fromUser && typeof refreshPeers === "function") {
      const cont = document.querySelector(".peers-container");

      peersLoading(
        true,
        `Loading ${iface?.name || "interface"}…`,
        "Refreshing peers for the selected interface.",
      );

      if (cont) {
        cont.innerHTML = "";

        renderPeers(cont, 1);
      }

      refreshPeers({
        abortPrev: true,
        forceLoading: true,
      });
    } else {
      applyPagi?.();
    }





    if (typeof renderInterfaceDropdown === "function") {
      renderInterfaceDropdown();
    }
  }

  function makeIfaceBar() {







    const host = document.getElementById("iface-bar");

    if (host && host.childNodes.length) {
      host.replaceChildren();
    }
  }

  function updateActiveInterface() {
    const chip = $("#active-iface-chip");
    const iface = findIfaceById(SELECTED_IFACE_ID);

    document.querySelectorAll(".iface-btn").forEach((btn) => {
      const on = iface && String(btn.dataset.id) === String(iface.id);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      btn.classList.toggle("is-active", !!on);
    });

    if (chip && iface) {
      const isUp = typeof iface.is_up === "boolean" ? iface.is_up : null;
      const dot =
        isUp != null
          ? `<span class="iface-dot ${isUp ? "up" : "down"}" title="${isUp ? "Interface up" : "Interface down"}"></span>`
          : `<span class="iface-dot" title="Interface status unknown"></span>`;
      const state = isUp == null ? ("Unavailable") : isUp ? "Up" : "Down";
      const port = iface.listen_port ?? "–";

      chip.innerHTML = `
      ${dot}
      <span class="iface-active-copy">
        <strong>${state}</strong>
        <small>UDP :${port}</small>
      </span>
    `;
      chip.style.display = "inline-flex";

      const row = chip.parentElement;
      if (row) {
        row.classList.add("iface-active-row");
        let tgl = row.querySelector("#iface-toggle-btn");
        if (!tgl) {
          tgl = document.createElement("button");
          tgl.id = "iface-toggle-btn";
          tgl.type = "button";
          tgl.className = "iface-action-btn";
          row.appendChild(tgl);
        }

        tgl.innerHTML = iface.is_up
          ? `<i class="fas fa-power-off" aria-hidden="true"></i><span>Disable</span>`
          : `<i class="fas fa-play" aria-hidden="true"></i><span>Enable</span>`;
        tgl.dataset.intent = iface.is_up ? "down" : "up";
        tgl.disabled = false;

        let del = row.querySelector("#iface-delete-btn");
        if (!del) {
          del = document.createElement("button");
          del.id = "iface-delete-btn";
          del.className = "iface-action-btn danger";
          del.type = "button";
          row.appendChild(del);
        }

        del.innerHTML = `<i class="fas fa-trash" aria-hidden="true"></i><span>Delete</span>`;
        del.disabled = false;
        del.title = iface.protocol === "amneziawg" ? "Delete in AmneziaWG — peers are cleaned up automatically" : `Delete interface ${iface.name}`;
      }
    } else if (chip) {
      chip.style.display = "none";
      const row = chip.parentElement;
      row?.classList.remove("iface-active-row");
      row?.querySelector("#iface-toggle-btn")?.remove();
      row?.querySelector("#iface-delete-btn")?.remove();
    }

    const createBtn = $("#create-peer-btn");
    if (createBtn && iface) {
      createBtn.innerHTML = `<svg class="peer-create-plus" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true"><path d="M12 5v14M5 12h14" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"/></svg> Create peer <span class="btn-mini-on">${peerEsc(iface.name)}</span>`;
    }
  }
  async function ifaceToggle(e) {
    const btn = e.target.closest("#iface-toggle-btn");
    if (!btn) return;

    const iface = findIfaceById(SELECTED_IFACE_ID);
    if (!iface) return;

    const goingDown = btn.dataset.intent === "down";
    btn.disabled = true;

    const scopeId = getScopeId();
    let path;
    if (scopeId) {
      path = `/api/nodes/${encodeURIComponent(scopeId)}/iface/${encodeURIComponent(iface.name)}/${goingDown ? "down" : "up"}`;
    } else {
      path = `/api/iface/${encodeURIComponent(iface.id)}/${goingDown ? "disable" : "enable"}`;
    }

    const loader = toastSafe(
      (goingDown ? "Disabling" : "Enabling") + " interface…",
      "info",
      true,
    );
    try {
      const r = await fetch(path, {
        method: "POST",
        credentials: "same-origin",
      });
      if (!r.ok) throw new Error("HTTP " + r.status);

      await refreshInterfacesUI({
        keepSelection: true,
        updateCreate: true,
        updateBulk: true,
      });
      updateActiveInterface?.();
      bulkOptions?.();
      bulkAvailability?.();
      refreshPeers?.({ abortPrev: true });

      toastSafe(
        goingDown ? "Interface disabled" : "Interface enabled",
        "success",
      );
    } catch (err) {
      console.error(err);
      toastSafe("Interface toggle failed", "error");
    } finally {
      loader?.classList?.add("hide");
      setTimeout(() => loader?.remove?.(), 500);
      btn.disabled = false;
    }
  }
  async function ifaceDelete(e) {
    const btn = e.target.closest("#iface-delete-btn");
    if (!btn) return;

    const iface = findIfaceById(SELECTED_IFACE_ID);
    if (!iface) {
      toastSafe("No interface selected.", "error");
      return;
    }

    if (iface.protocol === "amneziawg" && !window.RESELLER_SECTION) {
      window.location.assign("/amneziawg?delete=" + encodeURIComponent(iface.name));
      return;
    }

    const scopeId = getScopeId();
    const isNode = !!scopeId;

    btn.disabled = true;

    const loader = toastSafe(
      "Checking interface before deletion…",
      "info",
      true,
    );

    async function sendDelete(deletePeers = false) {
      const url = isNode
        ? `/api/nodes/${encodeURIComponent(scopeId)}/iface/${encodeURIComponent(iface.name)}`
        : `/api/iface/${encodeURIComponent(iface.id)}`;

      const response = await fetch(url, {
        method: "DELETE",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          delete_peers: !!deletePeers,
          force: !!deletePeers,
        }),
      });

      const payload = await response.json().catch(() => ({}));

      return {
        response,
        payload,
      };
    }

    try {






      const check = await sendDelete(false);

      if (
        check.response.status === 409 &&
        check.payload?.error === "interface_has_peers"
      ) {
        const peerCount = Number(check.payload.peer_count || 0);

        const subscriptionLinks = Number(
          check.payload.subscription_link_count || 0,
        );

        const scopeLabel = isNode ? "node interface" : "interface";

        const message =
          `Delete ${scopeLabel} "${iface.name}"?\n\n` +
          `This interface currently has ${peerCount} peer` +
          `${peerCount === 1 ? "" : "s"}.` +
          (subscriptionLinks > 0
            ? `\n${subscriptionLinks} subscription link` +
              `${subscriptionLinks === 1 ? "" : "s"} ` +
              `will also be affected.`
            : "") +
          `\n\nDeleting the interface will permanently delete ` +
          `all peers assigned to it and remove its WireGuard configuration.` +
          `\n\nThis cannot be undone.`;

        const confirmed = await confirmBox(message);

        if (!confirmed) {
          toastSafe("Interface deletion cancelled", "info");
          return;
        }

        const deleted = await sendDelete(true);

        if (!deleted.response.ok) {
          throw new Error(
            deleted.payload?.detail ||
              deleted.payload?.message ||
              deleted.payload?.error ||
              `HTTP ${deleted.response.status}`,
          );
        }
      } else if (check.response.ok) {




      } else {
        throw new Error(
          check.payload?.detail ||
            check.payload?.message ||
            check.payload?.error ||
            `HTTP ${check.response.status}`,
        );
      }

      toastSafe(`Interface ${iface.name} deleted`, "success");

      SELECTED_IFACE_ID = null;
      SELECTED_IFACE_NAME = null;

      try {
        localStorage.removeItem(
          isNode ? `peer_iface_node_${scopeId}` : "peer_iface_local",
        );
      } catch (_) {}

      await refreshInterfacesUI({
        keepSelection: false,
        updateCreate: true,
        updateBulk: true,
      });

      updateActiveInterface?.();
      bulkOptions?.();
      bulkAvailability?.();

      refreshPeers?.({
        abortPrev: true,
      });
    } catch (error) {
      console.error("Interface deletion failed", error);

      toastSafe(
        `Interface delete failed: ${error?.message || String(error)}`,
        "error",
      );
    } finally {
      loader?.classList?.add("hide");

      setTimeout(() => loader?.remove?.(), 400);

      btn.disabled = false;
    }
  }

  let bulkModal = null,
    bulkForm = null;

  function bulkOptions() {
    if (!bulkModal) return;
    const sel = bulkModal.querySelector("#bulk-iface");
    if (!sel) return;

    let html = "";
    if (Array.isArray(window.IFACES) && IFACES.length) {
      html = IFACES.map(
        (i) => `<option value="${peerEsc(String(i.id))}">${peerEsc(i.name)} · ${i.protocol === "amneziawg" ? "AWG" : "WG"}</option>`,
      ).join("");
    } else {
      const src =
        document.querySelector("#create-iface-id") ||
        document.querySelector('#peer-modal select[name="iface"]') ||
        document.querySelector('#peer-modal select[name="iface_id"]');
      if (src) html = src.innerHTML;
    }

    const newHash = html;
    if (sel.dataset.lastHash !== newHash) {
      const prevValue = sel.value;
      sel.innerHTML = html;
      sel.dataset.lastHash = newHash;
      if (SELECTED_IFACE_ID != null) sel.value = String(SELECTED_IFACE_ID);
      else if (prevValue) sel.value = prevValue;
    } else {
      if (SELECTED_IFACE_ID != null) sel.value = String(SELECTED_IFACE_ID);
    }
  }

  function bulkAvailability() {
    if (!bulkModal) return;
    const iface =
      typeof findIfaceById === "function"
        ? findIfaceById(SELECTED_IFACE_ID)
        : Array.isArray(IFACES)
          ? IFACES.find((i) => String(i.id) === String(SELECTED_IFACE_ID))
          : null;
    if (!iface) return;

    const cntEl = bulkModal.querySelector("#bulk-available-ips");
    const free = Array.isArray(iface.available_ips)
      ? iface.available_ips.length
      : 0;
    if (cntEl) cntEl.textContent = String(free);

    const countInput = bulkModal.querySelector("#bulk-count");
    if (countInput) {
      if (free > 0) countInput.setAttribute("max", String(free));
      else countInput.removeAttribute("max");
    }

    if (typeof refreshBulkDefaults === "function") {
      refreshBulkDefaults(iface);
    }

    const bulkIfaceSel = bulkModal.querySelector("#bulk-iface");
    if (bulkIfaceSel && SELECTED_IFACE_ID != null) {
      bulkIfaceSel.value = String(SELECTED_IFACE_ID);
    }
  }

  function resolveBulkModal() {
    if (!bulkModal) bulkModal = document.querySelector("#bulk-modal");
    if (!bulkForm) bulkForm = document.querySelector("#bulk-form");

    if (bulkModal && !bulkModal.dataset.wired) {
      bulkModal
        .querySelector("#bulk-close")
        ?.addEventListener("click", () => closeModal(bulkModal));
      bulkModal
        .querySelector("#bulk-close-btn")
        ?.addEventListener("click", () => closeModal(bulkModal));
      if (!bulkForm) bulkForm = bulkModal.querySelector("#bulk-form");
      if (bulkForm) bulkForm.onsubmit = submitBulk;
      if (typeof attachEndpoint === "function") attachEndpoint(bulkModal);
      bulkModal.dataset.wired = "1";
    }

    bulkOptions();
    bulkAvailability();
  }

  function itsBulkModal() {
    if (bulkModal && bulkForm) return;
    resolveBulkModal();
  }

  async function refreshBulkDefaults(iface) {
    const countEl = $("#bulk-available-ips");
    const count = Array.isArray(iface.available_ips)
      ? iface.available_ips.length
      : 0;
    if (countEl) countEl.textContent = String(count);

    const countInp = $("#bulk-count");
    if (countInp) {
      if (count > 0) countInp.setAttribute("max", String(count));
      else countInp.removeAttribute("max");
    }

    const epBulkPreset = $("#bulk-endpoint");
    if (epBulkPreset && !epBulkPreset.value.trim()) {
      epBulkPreset.placeholder = "Leave empty to use interface default";
    }
    const mtu = $("#bulk-mtu");
    if (mtu && iface.mtu != null) mtu.value = iface.mtu;
    const dns = $("#bulk-dns");
    if (dns && iface.dns) dns.value = iface.dns;
  }

  async function openBulk() {
    itsBulkModal();

    if (typeof refreshInterfacesUI === "function") {
      await refreshInterfacesUI({
        keepSelection: true,
        updateCreate: false,
        updateBulk: true,
      });
    }

    resolveBulkModal?.();
    if (typeof bulkOptions === "function") bulkOptions();
    if (typeof bulkAvailability === "function") bulkAvailability();

    if (!bulkModal) {
      console.error("Bulk modal not found");
      toastSafe("Bulk dialog not found on page.", "error");
      return;
    }

    const bulkIfaceSel = bulkModal.querySelector(
      '#bulk-iface, select[name="iface"], select[name="iface_id"]',
    );
    if (
      bulkIfaceSel &&
      typeof SELECTED_IFACE_ID !== "undefined" &&
      SELECTED_IFACE_ID != null
    ) {
      bulkIfaceSel.value = String(SELECTED_IFACE_ID);
    }

    const iface =
      typeof findIfaceById === "function"
        ? findIfaceById(SELECTED_IFACE_ID)
        : null;
    if (iface && typeof refreshBulkDefaults === "function") {
      refreshBulkDefaults(iface);
    }

    openModal(bulkModal);
    wireContainedPickers();
    if (typeof attachEndpoint === "function") attachEndpoint(bulkModal);
  }

  function updateBulkChange() {
    if (!bulkModal || getComputedStyle(bulkModal).display === "none") return;
    const iface = findIfaceById(SELECTED_IFACE_ID);
    if (!iface) return;
    const cntEl = bulkModal.querySelector("#bulk-available-ips");
    const free = Array.isArray(iface.available_ips)
      ? iface.available_ips.length
      : 0;
    if (cntEl) cntEl.textContent = String(free);
    const bulkIfaceSel = bulkModal.querySelector("#bulk-iface");
    if (bulkIfaceSel) bulkIfaceSel.value = String(SELECTED_IFACE_ID);
  }

  async function submitBulk(ev) {
    ev.preventDefault();
    if (bulkForm.dataset.submitting === '1') return;
    bulkForm.dataset.submitting = '1';
    const bulkSubmitter = ev.submitter;
    if (bulkSubmitter) bulkSubmitter.disabled = true;
    try {

    const fd = new FormData(bulkForm);
    const scopeId = getScopeId();

    const ifaceSel = document.querySelector(
      '#bulk-iface, #bulk-modal select[name="iface"], #bulk-modal select[name="iface_id"]',
    );
    const rawIfaceId =
      (ifaceSel && ifaceSel.value) ||
      (typeof SELECTED_IFACE_ID !== "undefined" ? SELECTED_IFACE_ID : "");

    const iface =
      typeof findIfaceById === "function" ? findIfaceById(rawIfaceId) : null;

    if (!iface) {
      toastSafe("No interface selected.", "error");
      return;
    }

    if (window.WGResellerAssignment && !(await window.WGResellerAssignment.confirm([iface]))) return;
    const ifaceId = scopeId ? rawIfaceId : Number(rawIfaceId);

    if (!scopeId && !ifaceId) {
      toastSafe("No interface selected.", "error");
      return;
    }

    const avail = Array.isArray(iface.available_ips)
      ? iface.available_ips.length
      : 0;
    const asked = Number(document.querySelector("#bulk-count")?.value || 0);
    if (!asked || asked < 1) {
      toastSafe("Please enter how many peers to create.", "error");
      return;
    }
    let finalCount = asked;
    if (avail && asked > avail) {
      if (
        !(await confirmBox(
          `Only ${avail} IPs available on ${iface.name}. Create ${avail} instead?`,
        ))
      )
        return;
      finalCount = avail;
    }

    if(window.WGContentProtection?.hasSelection(bulkForm)&&finalCount>128){toastSafe("Explicit DNS protection supports up to 128 peers per batch. Choose Inherit or reduce the batch.","error");return;}
    const prefixEl = document.querySelector(
      '#bulk-prefix, #bulk-modal input[name="prefix"], #bulk-modal input[name="base_name"]',
    );
    const prefix = (prefixEl?.value || "b").trim() || "b";
    const startIdxEl = document.querySelector(
      '#bulk-start-index, #bulk-modal input[name="start_index"]',
    );
    const startIdx =
      startIdxEl && startIdxEl.value !== "" ? Number(startIdxEl.value) : 1;

    const parseListByName = (name, legacyId) => {
      const el = document.querySelector(
        `#bulk-modal [name="${name}"], ${legacyId || ""}`,
      );
      if (!el) return [];
      const raw = String(el.value || "").trim();
      if (!raw) return [];
      return raw
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
    };

    const phoneNumbers = parseListByName("phone_numbers", "#bulk-phones");
    const telegramIds = parseListByName("telegram_ids", "#bulk-telegrams");
    const val = (q) => document.querySelector(q)?.value || "";

    const num = (q) =>
      document.querySelector(q)?.value
        ? Number(document.querySelector(q).value)
        : null;

    const bool = (q) => !!document.querySelector(q)?.checked;

    const bulkAllowedInput = document.querySelector(
      "#bulk-allowed_ips, " +
        "#bulk-allowed-ips, " +
        '#bulk-modal [name="allowed_ips"]',
    );

    const internalRouteOk = applyInternalNetworks(
      "bulk",
      bulkAllowedInput,
      iface,
    );

    if (!internalRouteOk) {
      return;
    }

    const payload = {
      ...(window.WGAwgFields?.value(bulkForm.querySelector(".awg-fields")) ? {awg_client_options:window.WGAwgFields.value(bulkForm.querySelector(".awg-fields"))} : {}),
      scope: scopeId ? "node" : "local",
      node_id: scopeId || null,
      iface_id: scopeId ? null : ifaceId,
      iface_name: iface.name,
      count: finalCount,
      prefix,
      name_prefix: prefix,
      base_name: prefix,
      start_index: startIdx,
      allowed_ips: val(
        "#bulk-allowed_ips, " +
          "#bulk-allowed-ips, " +
          '#bulk-modal [name="allowed_ips"]',
      ),
      endpoint: val('#bulk-endpoint,     #bulk-modal [name="endpoint"]'),
      persistent_keepalive: num(
        '#bulk-keepalive, #bulk-modal [name="persistent_keepalive"]',
      ),
      mtu: num('#bulk-mtu,          #bulk-modal [name="mtu"]'),
      dns: val('#bulk-dns,          #bulk-modal [name="dns"]'),

      ...wgSpeedValues('bulk-form'),
      data_limit_value: num(
        '#bulk-data_limit_value, #bulk-modal [name="data_limit_value"]',
      ),
      data_limit_unit:
        val('#bulk-data_limit_unit,  #bulk-modal [name="data_limit_unit"]') ||
        null,
      time_limit_days:
        num('#bulk-time-days,        #bulk-modal [name="time_limit_days"]') ||
        0,
      time_limit_hours:
        num('#bulk-time-hours,       #bulk-modal [name="time_limit_hours"]') ||
        0,
      start_on_first_use: bool(
        '#bulk-start-first,   #bulk-modal [name="start_on_first_use"]',
      ),
      unlimited: bool('#bulk-unlimited,     #bulk-modal [name="unlimited"]'),
      name: (fd.get("name") || "").trim(),

      ...(window.RESELLER_SECTION==='peers'&&bulkForm.querySelector('[name="rp_protection_definition"]:not(:disabled)')?.value?{rp_protection_definition:bulkForm.querySelector('[name="rp_protection_definition"]').value,rp_protection_definition_revision:bulkForm.querySelector('[name="rp_protection_definition_revision"]')?.value||''}:{}),
      ...(window.RESELLER_SECTION==='peers'&&bulkForm.querySelector('[name="rp_protection_preset"]:checked:not(:disabled)')?{rp_protection_preset:bulkForm.querySelector('[name="rp_protection_preset"]:checked').value,rp_protection_categories:bulkForm.querySelector('[name="rp_protection_preset"]:checked').value==='custom'?[...bulkForm.querySelectorAll('[data-rp-protection-category]:checked')].map(x=>x.value).join(','):''}:{}),
      phone_numbers: phoneNumbers,
      phones: phoneNumbers,
      telegram_ids: telegramIds,
      telegrams: telegramIds,
    };

    let loader;
    try {
      loader = toastSafe("Creating peers…", "info", true);
      const res = await fetch(api("/api/peers/bulk"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        throw new Error(j.error || `HTTP ${res.status}`);
      }

      const json = await res.json().catch(() => null);
      toastSafe(json?.protection?.message || `Created ${json?.created ?? finalCount} peers`, json?.protection&&json.protection.state!=="confirmed"?"info":"success");

      if(window.WGContentProtection?.hasSelection(bulkForm)&&json?.created>0){
        const ids=(json.peers||[]).map(p=>Number(p.id));
        if(ids.length===json.created)await window.WGContentProtection.review(bulkForm,'bulk',ids);
        else toastSafe('Peers created; protection not assigned because the saved identities were unavailable. Review AdGuard.','error');
      }
      const bulkModal = document.getElementById("bulk-modal");
      if (bulkModal) closeModal(bulkModal);

      if (typeof refreshInterfacesUI === "function") {
        await refreshInterfacesUI({
          keepSelection: true,
          updateCreate: true,
          updateBulk: true,
        });
      }

      refreshPeers();

      if (json?.peers?.length) {
        console.table(
          json.peers.map((p) => ({
            name: p.name,
            address: p.address,
            phone: p.phone_number,
            telegram: p.telegram_id,
          })),
        );
      }
    } catch (e) {
      console.error(e);
      toastSafe(`Bulk create failed: ${e.message || e}`, "error");
    } finally {
      if (loader) {
        loader.classList.add("hide");
        setTimeout(() => loader.remove(), 500);
      }
    }
    } finally {
      delete bulkForm.dataset.submitting;
      if (bulkSubmitter) bulkSubmitter.disabled = false;
    }
  }

  if (typeof window.notify !== "function") {
    window.notify = function (msg, type = "info", ms = 2200) {
      if (typeof window.toast === "function") {
        return window.toast(String(msg ?? ""), type, { duration: ms });
      }
      return null;
    };
  }

  function bulkVisible() {
    return !!(
      bulkModal && window.getComputedStyle(bulkModal).display !== "none"
    );
  }
  function setCreateAddressOptions(list) {
    const addrSel = document.querySelector(
      '#peer-modal #create-address-select, #peer-modal select[name="address"]',
    );
    if (!addrSel) return;

    const ips = Array.isArray(list) ? list : [];

    const automatic = window.RESELLER_SECTION === "peers";
    addrSel.innerHTML = (automatic ? '<option value="">Automatic allocation</option>' : '') + ips
      .map((ip) => {
        const safe = peerEsc(ip);
        return `<option value="${safe}">${safe}</option>`;
      })
      .join("");

    addrSel.selectedIndex = automatic || ips.length ? 0 : -1;

    const hiddenAddr = document.getElementById("create-address");
    if (hiddenAddr) hiddenAddr.value = addrSel.value || "";
  }
  async function refreshAddressOptions() {
    const addrSel = document.querySelector(
      '#peer-modal #create-address-select, #peer-modal select[name="address"]',
    );
    if (!addrSel) return;

    const scopeId = getScopeId();
    const iface =
      typeof findIfaceById === "function"
        ? findIfaceById(SELECTED_IFACE_ID)
        : null;

    if (scopeId) {
      const list = Array.isArray(iface?.available_ips)
        ? iface.available_ips
        : [];
      setCreateAddressOptions(list);
      return;
    }

    const idNum = Number(SELECTED_IFACE_ID);
    if (idNum) {
      const r = await fetch(api(`/api/iface/${idNum}/available_ips`), {
        credentials: "same-origin",
        cache: "no-store",
      });
      if (r.ok) {
        const { available_ips } = await r.json();
        setCreateAddressOptions(available_ips || []);
      }
    }
  }

  async function clickList(e) {
    const control = e.target.closest("button");
    if (!control) return;
    let btn = control;

    if (btn.classList.contains("more-close")) {
      const card = btn.closest(".peer-card");
      if (!card) return;

      const id = String(card.dataset.id || "");
      const section = card.querySelector(".peer-more-section");
      if (section) section.setAttribute("hidden", "");

      const toggle = card.querySelector(".more-toggle");
      if (toggle) toggle.setAttribute("aria-expanded", "false");

      openMore.delete(id);
      card.classList.remove("peer-more-open");

      try {
        btn.blur?.();
      } catch {}
      try {
        document.activeElement?.blur?.();
      } catch {}

      card.classList.add("force-hide-actions");

      const onLeave = () => {
        card.classList.remove("force-hide-actions");
        card.removeEventListener("mouseleave", onLeave);
      };
      card.addEventListener("mouseleave", onLeave);

      setTimeout(() => card.classList.remove("force-hide-actions"), 250);

      e.stopPropagation();
      return;
    }

    if (btn.classList.contains("more-toggle")) {
      const card = btn.closest(".peer-card");
      if (!card) return;

      const id = String(card.dataset.id || "");
      const section = card.querySelector(".peer-more-section");
      if (!section) return;

      const willOpen = section.hasAttribute("hidden");

      if (willOpen) closeSections(id);

      if (willOpen) {
        section.removeAttribute("hidden");
        openMore.add(id);
        card.classList.add("peer-more-open");
      } else {
        section.setAttribute("hidden", "");
        openMore.delete(id);
        card.classList.remove("peer-more-open");
      }

      btn.setAttribute("aria-expanded", willOpen ? "true" : "false");

      void section.offsetHeight;

      e.preventDefault();
      e.stopPropagation();
      return;
    }

    const actionBtn = e.target.closest("button[data-peer-action]");
    if (!actionBtn) return;




    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();

    btn = actionBtn;
    const action = btn.dataset.peerAction || "";
    const id = btn.dataset.id || btn.closest(".peer-card")?.dataset.id;
    if (!id || !action) return;

    const scopeId = getScopeId();
    const p = findPeer(id);

    const nodeFunc = (act) => {
      if (!p || !p.public_key) {
        toastSafe("Missing peer key", "error");
        return null;
      }
      return `/peer/${encodeURIComponent(p.public_key)}/${act}`;
    };
    const localFunc = (act) => `/peer/${id}/${act}`;

    if (action === "link") return userLink(e, id);
    if (action === "edit") return openEdit(id);
    if (action === "logs") return openLogs(id);
    if (action === "diagnose") {
      window.dispatchEvent(new CustomEvent("wgpanel:peer-diagnose", { detail: { peerId: Number(id) } }));
      return;
    }

    if (action === "download") {
      const a = document.createElement("a");
      a.href = apiPeerPath(id, "/config?download=1");
      a.download = "";
      document.body.appendChild(a);
      a.click();
      a.remove();
      return;
    }

    if (action === "qr") return openQR(id);

    if (action === "enable") {
      const path = scopeId ? nodeFunc("enable") : localFunc("enable");
      if (!path) return;
      return postEdit(path, "Peer enabled", "Enable failed");
    }

    if (action === "disable") {
      const path = scopeId ? nodeFunc("disable") : localFunc("disable");
      if (!path) return;
      return postEdit(path, "Peer disabled", "Disable failed");
    }

    if (action === "reset-data") {
      const path = scopeId ? nodeFunc("reset_data") : localFunc("reset_data");

      if (!path) return;

      btn.disabled = true;

      try {
        const r = await fetch(apiPath(path), {
          method: "POST",
          credentials: "same-origin",
        });

        const payload = await r.json().catch(() => ({}));

        if (!r.ok) {
          throw new Error(
            payload.detail ||
              payload.message ||
              payload.error ||
              `HTTP ${r.status}`,
          );
        }

        toastSafe("Quota usage reset. Runtime RX/TX counters are separate.", "success");

        await refreshPeers?.({
          abortPrev: true,
        });
      } catch (err) {
        console.error("Reset data failed:", err);

        toastSafe(
          `Reset data failed: ${err.message || "Unknown error"}`,
          "error",
        );
      } finally {
        btn.disabled = false;
      }

      return;
    }

    if (action === "reset-timer") {
      const path = scopeId ? nodeFunc("reset_timer") : localFunc("reset_timer");

      if (!path) return;

      btn.disabled = true;

      try {
        const r = await fetch(apiPath(path), {
          method: "POST",
          credentials: "same-origin",
        });

        const payload = await r.json().catch(() => ({}));

        if (!r.ok) {
          throw new Error(
            payload.detail ||
              payload.message ||
              payload.error ||
              `HTTP ${r.status}`,
          );
        }

        if (payload.subscription_managed) {
          if (payload.still_blocked_reason === "data_limit") {
            toastSafe(
              payload.message ||
                "Shared subscription timer reset, but the shared data limit is exhausted.",
              "warning",
            );
          } else if (payload.partial) {
            toastSafe(
              payload.message ||
                "Shared subscription timer reset, but one or more configs need attention.",
              "warning",
            );
          } else {
            toastSafe(
              payload.message || "Shared subscription timer reset",
              "success",
            );
          }
        } else {
          toastSafe(payload.message || "Timer reset", "success");
        }

        await refreshPeers?.({
          abortPrev: true,
        });
      } catch (err) {
        console.error("Reset timer failed:", err);

        toastSafe(
          `Reset timer failed: ${err.message || "Unknown error"}`,
          "error",
        );
      } finally {
        btn.disabled = false;
      }

      return;
    }

    if (action === "delete") {
      const card = btn.closest(".peer-card");
      const peerName = String(p?.name || "").trim();

      const confirmed = await confirmBox(
        peerName
          ? `Delete “${peerName}”? Its configuration, QR code, usage records, and related access will be permanently removed.`
          : "Delete this peer? Its configuration, QR code, usage records, and related access will be permanently removed.",
        {
          title: "Delete peer?",
          yesText: "Delete peer",
          noText: "Cancel",
        },
      );

      if (!confirmed) return;

      const loader = toastSafe("Deleting peer…", "info", true);
      try {
        if (!p)
          throw new Error(
            "Peer could not be resolved from the current list. Refresh the page and try again.",
          );

        const url = apiPeerPath(p);
        btn.disabled = true;

        const r = await fetch(url, {
          method: "DELETE",
          credentials: "same-origin",
          headers: {
            Accept: "application/json",
            ...(window.csrfHeaders?.(false) || {}),
          },
        });

        const result = await r.json().catch(() => ({}));
        if (!r.ok) {
          throw new Error(
            result.detail ||
              result.message ||
              result.error ||
              `HTTP ${r.status}`,
          );
        }

        if (card?.isConnected) card.remove();
        toastSafe(result.message || "Peer deleted", "success");

        await refreshInterfacesUI?.({
          keepSelection: true,
          updateCreate: true,
          updateBulk: true,
        });
        resolveBulkModal?.();
        bulkOptions?.();
        bulkAvailability?.();
        refreshPeers?.({ abortPrev: true });
      } catch (err) {
        console.error(err);
        toastSafe(`Delete failed: ${err?.message || "Unknown error"}`, "error");
        if (btn?.isConnected) {
          const label = btn.querySelector(".peer-action-label");
          if (label) label.textContent = "Delete";
          const icon = btn.querySelector("i");
          if (icon) icon.className = "fas fa-trash";
        }
      } finally {
        if (btn?.isConnected) btn.disabled = false;
        if (loader) {
          loader.classList.add("hide");
          setTimeout(() => loader.remove(), 500);
        }
      }
      return;
    }
  }

  function attachOpen(container) {
    container.addEventListener("auxclick", (e) => handleClick(e));
  }

  document.addEventListener(
    "click",
    (event) => {
      if (
        event.target.closest(
          ".modal-close, [data-modal-close], #edit-close, #logs-close, #qr-close, #confirm-no, #confirm-yes",
        )
      ) {
        setTimeout(unlockPeerActionCards, 180);
      }
    },
    true,
  );

  document.addEventListener(
    "keydown",
    (event) => {
      if (event.key === "Escape") {
        setTimeout(unlockPeerActionCards, 180);
      }
    },
    true,
  );

  window.addEventListener("DOMContentLoaded", async () => {
    let modalClosedAt = 0;
    const closeSelectors = [
      ".modal-close",
      "#modal-close",
      "#edit-close",
      "#bulk-close",
      "#bulk-close-btn",
      "#iface-create-close",
      "#iface-create-cancel",
      "[data-modal-close]",
    ].join(",");
    const openSelectors = [
      "#create-peer-btn",
      "#bulk-btn",
      "#create-iface-btn",
      "[data-open-modal]",
    ].join(",");

    document.addEventListener(
      "pointerdown",
      (event) => {
        if (event.target.closest?.(closeSelectors)) modalClosedAt = Date.now();
        else if (event.target.closest?.(openSelectors)) modalClosedAt = 0;
      },
      true,
    );

    document.addEventListener(
      "click",
      (event) => {
        if (event.detail === 0 || Date.now() - modalClosedAt > 450) return;
        if (!event.target.closest?.(openSelectors)) return;
        event.preventDefault();
        event.stopImmediatePropagation();
      },
      true,
    );
    try {
      if (window.peerScopeReady) await window.peerScopeReady;
    } catch (_) {}
    void getPresets();
    (function wireCreateFormSubmit() {
      const form = document.querySelector("#create-peer-form");
      if (!form) return;

    form.addEventListener('submit', event => {
      window.WGResellerAssignment?.guardSubmit(event, () => [findIfaceById(SELECTED_IFACE_ID)]);
    }, true);

      const selectEl = document.querySelector("#create-address-select");
      const hiddenAddr = document.querySelector("#create-address");

      if (selectEl && hiddenAddr) {
        selectEl.addEventListener(
          "change",
          () => (hiddenAddr.value = selectEl.value),
        );
        setTimeout(() => {
          hiddenAddr.value = selectEl.value || "";
        }, 0);
      }

      form.addEventListener(
        "submit",
        async (e) => {
          const allowedInput = document.querySelector(
            "#peer-allowed-ips, " + '#peer-modal [name="allowed_ips"]',
          );

          const internalRouteOk = applyInternalNetworks("peer", allowedInput);

          if (!internalRouteOk) {
            e.preventDefault();
            e.stopPropagation();
            e.stopImmediatePropagation();
            return;
          }

          const scopeId = getScopeId();

          const reseller = window.RESELLER_SECTION === "peers";
          if (!scopeId && !reseller) {
            return;
          }

          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();

          if (form.dataset.nodeSubmitting === "1") return;
          form.dataset.nodeSubmitting = "1";

          const submitBtn = form.querySelector(
            'button[type="submit"], .btn[type="submit"]',
          );
          if (submitBtn) submitBtn.disabled = true;
          const formError = document.getElementById("rp-create-peer-error");
          if (formError) { formError.hidden = true; formError.textContent = ""; }

          const iface = findIfaceById(SELECTED_IFACE_ID);
          const loader = toastSafe(reseller ? "Creating peer…" : "Creating peer on node…", "info", true);
          try {
            if (!iface) throw new Error("No interface selected");
            const fd = new FormData(form);
            if (reseller) {
                                                                                  
                                                                              
              const data = Object.fromEntries(fd.entries());
              if(data.rp_protection_preset==='custom')data.rp_protection_categories=[...form.querySelectorAll('[data-rp-protection-category]:checked')].map(x=>x.value).join(',');
              delete data.csrf_token;
              delete data.rp_request_id;
              delete data.rp_expected_account;
              delete data.iface;
              data.iface_id = iface.id;
              data.name = String(data.name || "").trim();
              data.start_on_first_use = fd.has("start_on_first_use");
              data.include_internal_network = !!document.getElementById("peer-include-internal-network")?.checked && (window.RESELLER_PERMISSIONS || []).includes("network_options");
              const mayChoose = (window.RESELLER_PERMISSIONS || []).includes("choose_address");
              const selection = document.getElementById("create-address-select");
              if (mayChoose && selection?.value) data.address = selection.value;
              else delete data.address;
              const r = await fetch(api("/api/peers"), {
                method: "POST", credentials: "same-origin",
                headers: { "Content-Type": "application/json", "Accept": "application/json",
                  "X-CSRFToken": fd.get("csrf_token") || document.querySelector('meta[name="csrf-token"]')?.content || "" },
                body: JSON.stringify(data),
              });
              const result = await r.json().catch(() => ({}));
              if (!r.ok || result.ok !== true) {
                const message = result.error || "Peer creation could not be confirmed. Check the peer list before retrying.";
                                                                                                    
                if (r.status === 409 && message.startsWith("The selected IP address is already in use.")) {
                  if (selection) { selection.value = ""; selection.dispatchEvent(new Event("change", { bubbles: true })); }
                  interfaceListCache.at = 0;
                  void refreshAddressOptions().catch(() => {});
                }
                throw new Error(message);
              }
              toastSafe(result.protection?.message || "Peer created", result.protection&&result.protection.state!=="confirmed"?"info":"success");
              closeModal?.(document.getElementById("peer-modal"));
              interfaceListCache.at = 0;
              try {
                await refreshInterfacesUI({ keepSelection: true, updateCreate: true, updateBulk: true });
                await refreshPeers({ abortPrev: true });
              } catch (refreshError) { toastSafe("Peer created. Refresh the list to see it.", "info"); }
              return;
            }
            const addrSel = document.querySelector(
              '#create-address-select, #peer-modal select[name="address"]',
            );

            const r = await fetch(api("/api/peers"), {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              credentials: "same-origin",
              body: JSON.stringify({
                scope: "node",
                node_id: scopeId,
                name: (fd.get("name") || "").trim(),
                iface_name: SELECTED_IFACE_NAME,
                address: addrSel ? addrSel.value : "",
                endpoint: (fd.get("endpoint") || "").trim(),
                peer_endpoint: (fd.get("peer_endpoint") || "").trim(),
                persistent_keepalive: fd.get("persistent_keepalive") || 0,
                mtu: fd.get("mtu") || null,
                dns: (fd.get("dns") || "").trim(),
                allowed_ips: (
                  fd.get("allowed_ips") || "0.0.0.0/0, ::/0"
                ).trim(),
                ...wgSpeedValues('create-peer-form'),
                data_limit_value: Number(fd.get("data_limit") || 0),
                data_limit_unit: fd.get("limit_unit") || "Mi",
                time_limit_days: Number(fd.get("time_limit_days") || 0),
                time_limit_hours: Number(fd.get("time_limit_hours") || 0),
                start_on_first_use: !!fd.get("start_on_first_use"),
                unlimited: !!fd.get("unlimited"),
                phone_number: (fd.get("phone_number") || "").trim(),
                telegram_id: (fd.get("telegram_id") || "").trim(),
              }),
            });
            if (!r.ok) {
              const j = await r.json().catch(() => ({}));
              throw new Error(j.error || "HTTP " + r.status);
            }

            toastSafe("Peer created", "success");
            const created = await r.json().catch(()=>({}));
            await window.WGContentProtection?.review(form,"peer",null,{key:created.public_key,node:scopeId});
            if (window.afterPeerCreated) {
              await window.afterPeerCreated();
            }
            closeModal?.(document.getElementById("peer-modal"));

            await refreshInterfacesUI({
              keepSelection: true,
              updateCreate: true,
              updateBulk: true,
            });
            refreshPeers?.({ abortPrev: true });
          } catch (err) {
            console.error(err);
            toastSafe("Create failed: " + (err.message || err), "error");
            if (formError) { formError.textContent = err.message || String(err); formError.hidden = false; }
          } finally {
            form.dataset.nodeSubmitting = "0";
            const submitBtn = form.querySelector(
              'button[type="submit"], .btn[type="submit"]',
            );
            if (submitBtn) submitBtn.disabled = false;

            loader?.classList.add("hide");
            setTimeout(() => loader?.remove(), 400);
          }
        },
        true,
      );
    })();

    const scopeEl = document.getElementById("peer-scope");
    if (scopeEl) {
      scopeEl.addEventListener("change", async () => {
        modalOpenEpoch += 1;
        SELECTED_IFACE_ID = null;
        SELECTED_IFACE_NAME = null;
        try {
          localStorage.removeItem("selected_iface_id");
        } catch {}
        const epBulk = document.querySelector("#bulk-endpoint");
        if (epBulk) {
          epBulk.value = "";
          epBulk.dataset.userEdited = "0";
        }

        const cont = document.querySelector(".peers-container");
        peersLoading(
          true,
          getScopeId() ? "Switching to node…" : "Switching to local server…",
          "Loading interfaces and peers for this scope.",
        );
        if (cont) {
          cont.innerHTML = "";
          renderPeers(cont, 2);
        }

        try {
          await refreshInterfacesUI({
            keepSelection: false,
            updateCreate: true,
            updateBulk: true,
          });
          await refreshPeers({ abortPrev: true, forceLoading: true });
        } finally {
          peersLoading(false);
        }
      });
    }
    const createModal = $("#peer-modal");
    $("#modal-close")?.addEventListener("click", () => closeModal(createModal));
    $("#create-cancel")?.addEventListener("click", () =>
      closeModal(createModal),
    );
    attachEndpoint(createModal);

    editModal = $("#edit-peer-modal");
    editForm = $("#edit-peer-form");
    if (editForm) {
      $("#edit-close")?.addEventListener("click", () => closeModal(editModal));
      $("#edit-cancel")?.addEventListener("click", () => closeModal(editModal));
      editForm.onsubmit = subEdit;
      attachEndpoint(editModal);

      const editInternalToggle = document.getElementById(
        "edit-include-internal-network",
      );
      if (editInternalToggle && editInternalToggle.dataset.wired !== "1") {
        editInternalToggle.addEventListener(
          "change",
          applyEditInternalNetworks,
        );
        editInternalToggle.dataset.wired = "1";
      }
    }

    itsBulkModal();
    let bulkBtn = $("#bulk-btn");
    const createBtn = $("#create-peer-btn");

    if (!bulkBtn && createBtn) {
      bulkBtn = document.createElement("button");
      bulkBtn.id = "bulk-btn";
      bulkBtn.className = "btn secondary";
      bulkBtn.style.marginLeft = "6px";
      bulkBtn.innerHTML = '<i class="fas fa-layer-group"></i> Bulk create';
      createBtn.after(bulkBtn);
    }

    if (bulkForm) {
      $("#bulk-close")?.addEventListener("click", () => closeModal(bulkModal));
      $("#bulk-close-btn")?.addEventListener("click", () =>
        closeModal(bulkModal),
      );
      bulkForm.onsubmit = submitBulk;
      if (typeof attachEndpoint === "function") attachEndpoint(bulkModal);
    }

    await refreshInterfacesUI({
      keepSelection: true,
      updateCreate: true,
      updateBulk: true,
    });
    document.addEventListener("click", ifaceToggle);


    if (typeof SELECTED_IFACE_ID === "undefined" || SELECTED_IFACE_ID == null) {
      if (IFACES.length) {
        const saved = localStorage.getItem("selected_iface_id");
        const defId =
          saved && IFACES.some((i) => String(i.id) === String(saved))
            ? saved
            : IFACES[0].id;
        setIfaceById?.(defId);
      }
    }

    resolveBulkModal?.();

    const openBulkFresh = async (e) => {
      e?.preventDefault?.();
      e?.stopPropagation?.();

      const openTicket = beginModalOpenRequest();

      if (!IFACES.length || window._lastScopeId !== getScopeId()) {
        openModal(bulkModal);
        await refreshInterfacesUI({keepSelection:true,updateCreate:false,updateBulk:true});
      }

      if (!modalOpenRequestIsCurrent(openTicket)) return;

      resolveBulkModal?.();
      if (typeof bulkOptions === "function") bulkOptions();
      if (typeof bulkAvailability === "function") bulkAvailability();

      if (!modalOpenRequestIsCurrent(openTicket)) return;
      openModal(bulkModal);
    };

    if (bulkBtn) bulkBtn.onclick = openBulkFresh;

    if (createBtn && createModal) {
      createBtn.onclick = async (e) => {
        e?.preventDefault?.();
        e?.stopPropagation?.();

        const openTicket = beginModalOpenRequest();

        openModal(createModal);
        if (!IFACES.length || window._lastScopeId !== getScopeId()) {
          await refreshInterfacesUI({keepSelection:true,updateCreate:true,updateBulk:false});
        }

        if (!modalOpenRequestIsCurrent(openTicket)) return;

        const sel = $("#create-iface-id");
        if (sel && SELECTED_IFACE_ID != null)
          sel.value = String(SELECTED_IFACE_ID);

        const iface = findIfaceById?.(SELECTED_IFACE_ID);
        if (iface && typeof refreshDefaultIface === "function") {
          refreshDefaultIface(iface);
        }

        if (!modalOpenRequestIsCurrent(openTicket)) return;
        openModal(createModal);
        wireContainedPickers();
        window.createPeerModal?.()?.catch(error => toastSafe(error.message || "Profiles could not load. Try reopening the editor.", "warn"));
        attachEndpoint(createModal);
      };
    }

    function closeIfaceCreateModal() {
      const m = document.getElementById("iface-create-modal");
      if (!m) return;
      m.classList.remove("open");
      m.setAttribute("aria-hidden", "true");
      document.body.classList.remove("modal-open");
    }

    function openIfaceCreateModal() {
      const m = document.getElementById("iface-create-modal");
      if (!m) return;
      if (window.interfaceCreateProtocol?.busy()) return;
      document.getElementById("iface-create-form")?.reset();

      const usedNames = (window.IFACES || []).map((x) => String(x.name || ""));
      let nextIdx = 0;
      while (usedNames.includes(`wg${nextIdx}`)) nextIdx++;

      const ports = (window.IFACES || [])
        .map((x) => Number(x.listen_port || 0))
        .filter(Boolean);
      let nextPort = ports.length ? Math.max(...ports) + 1 : 51820;
      if (nextPort > 65535) nextPort = 51820;

      const nameEl = document.getElementById("iface-new-name");
      const portEl = document.getElementById("iface-new-port");
      const addrEl = document.getElementById("iface-new-address");
      const dnsEl = document.getElementById("iface-new-dns");
      const mtuEl = document.getElementById("iface-new-mtu");

      if (nameEl && !nameEl.value) nameEl.value = `wg${nextIdx}`;
      if (portEl && !portEl.value) portEl.value = String(nextPort);
      if (addrEl && !addrEl.value)
        addrEl.value = `10.${77 + Math.min(nextIdx, 100)}.0.1/24`;
      if (dnsEl && !dnsEl.value) dnsEl.value = "1.1.1.1, 1.0.0.1";
      if (mtuEl && !mtuEl.value) mtuEl.value = "";

      window.interfaceCreateProtocol?.open(getScopeId());
      m.classList.add("open");
      m.setAttribute("aria-hidden", "false");
      document.body.classList.add("modal-open");
      setTimeout(() => nameEl?.focus?.({ preventScroll: true }), 0);
    }

    async function submitIfaceCreate(e) {
      e.preventDefault();
      e.stopPropagation();

      const form = e.currentTarget;
      if (window.interfaceCreateProtocol?.isAwg()) {
        await window.interfaceCreateProtocol.submit(getScopeId(), async (name) => {
          closeIfaceCreateModal();
          await refreshInterfacesUI({keepSelection:false,updateCreate:true,updateBulk:true});
          const created = (window.IFACES || []).find(x => String(x.name) === name);
          if (created) setIfaceById(created.id,{fromUser:true,force:true});
          await refreshPeers?.({abortPrev:true});
        });
        return;
      }
      if (window.interfaceCreateProtocol && !window.interfaceCreateProtocol.matches(getScopeId())) {
        toastSafe('Server changed. Reopen the interface form.','warn');
        return;
      }


      if (!form) {
        toastSafe("Interface form could not be found", "error");
        return;
      }




      if (form.dataset.ifaceSubmitting === "1") {
        return;
      }

      const scopeId = getScopeId();
      const fd = new FormData(form);

      const payload = {
        name: String(fd.get("name") || "").trim(),

        address: String(fd.get("address") || "").trim(),

        listen_port: Number(fd.get("listen_port") || 0),

        dns: String(fd.get("dns") || "").trim(),

        mtu: String(fd.get("mtu") || "").trim() ? Number(fd.get("mtu")) : null,

        auto_up: !!fd.get("auto_up"),





        auto_firewall: form.querySelector('[name="auto_firewall"]')
          ? !!fd.get("auto_firewall")
          : true,
      };




      if (!payload.name || !payload.address || !payload.listen_port) {
        toastSafe(
          "Name, server address, and listen port are required",
          "error",
        );
        return;
      }

      if (!/^[A-Za-z0-9_.-]{1,32}$/.test(payload.name)) {
        toastSafe(
          "Interface name may contain only letters, numbers, underscore, dot, or dash.",
          "error",
        );
        return;
      }

      if (
        !Number.isInteger(payload.listen_port) ||
        payload.listen_port < 1 ||
        payload.listen_port > 65535
      ) {
        toastSafe("Listen port must be between 1 and 65535.", "error");
        return;
      }

      if (
        payload.mtu !== null &&
        (!Number.isInteger(payload.mtu) ||
          payload.mtu < 576 ||
          payload.mtu > 9000)
      ) {
        toastSafe("MTU must be between 576 and 9000.", "error");
        return;
      }

      const url = scopeId
        ? `/api/nodes/${encodeURIComponent(String(scopeId))}/interfaces`
        : "/api/interfaces";




      let requestBody;

      try {
        requestBody = JSON.stringify(payload);
      } catch (err) {
        console.error("Could not serialize interface payload:", err);

        toastSafe("Could not prepare interface request", "error");
        return;
      }

      console.debug("Creating WireGuard interface:", {
        scope: scopeId || "local",

        url,
        payload,
        requestBody,
      });

      form.dataset.ifaceSubmitting = "1";

      const submitButton = form.querySelector('button[type="submit"]');

      if (submitButton) {
        submitButton.disabled = true;

        submitButton.setAttribute("aria-busy", "true");
      }

      const loader = toastSafe(
        scopeId ? "Creating interface on node…" : "Creating local interface…",
        "info",
        true,
      );







      function postJson(targetUrl, jsonBody) {
        return new Promise((resolve, reject) => {
          const xhr = new XMLHttpRequest();

          xhr.open("POST", targetUrl, true);

          xhr.withCredentials = true;
          xhr.timeout = 30000;

          xhr.setRequestHeader(
            "Content-Type",
            "application/json; charset=UTF-8",
          );

          xhr.setRequestHeader("Accept", "application/json");




          try {
            const csrfToken =
              typeof getCookie === "function" ? getCookie("csrf_token") : "";

            if (csrfToken) {
              xhr.setRequestHeader("X-CSRFToken", csrfToken);
            }
          } catch (_) {}

          xhr.onload = () => {
            const text = String(xhr.responseText || "");

            let result = {};

            if (text) {
              try {
                result = JSON.parse(text);
              } catch (_) {
                result = {
                  detail: text,
                };
              }
            }

            resolve({
              ok: xhr.status >= 200 && xhr.status < 300,

              status: xhr.status,

              statusText: xhr.statusText,

              result,
            });
          };

          xhr.onerror = () => {
            reject(new Error("Network error while creating interface"));
          };

          xhr.ontimeout = () => {
            reject(new Error("Interface creation request timed out"));
          };

          xhr.onabort = () => {
            reject(new Error("Interface creation request was aborted"));
          };

          xhr.send(jsonBody);
        });
      }

      try {
        const response = await postJson(url, requestBody);

        const j = response.result || {};

        if (!response.ok) {
          console.error("Interface API rejected request:", {
            status: response.status,

            statusText: response.statusText,

            response: j,

            payload,

            requestBody,

            url,
          });

          const err = new Error(
            j.detail || j.message || j.error || `HTTP ${response.status}`,
          );

          err.status = response.status;

          err.payload = j;

          throw err;
        }

        if (j.up_error) {
          toastSafe(
            `Interface created, but could not start: ${j.up_error}`,
            "warn",
            true,
          );
        } else {
          toastSafe("Interface created", "success");
        }

        closeIfaceCreateModal();




        await refreshInterfacesUI({
          keepSelection: false,
          updateCreate: true,
          updateBulk: true,
        });




        const createdName = j.interface?.name || j.name || payload.name;

        if (createdName && Array.isArray(window.IFACES)) {
          const created = window.IFACES.find(
            (x) => String(x?.name || "") === String(createdName),
          );

          if (created && typeof setIfaceById === "function") {
            setIfaceById(created.id, {
              fromUser: true,
              force: true,
            });
          }
        }





        try {
          await refreshPeers?.({
            abortPrev: true,
          });
        } catch (refreshError) {
          console.warn(
            "Interface created, but peer refresh failed:",
            refreshError,
          );
        }
      } catch (err) {
        console.error("Interface creation failed:", {
          url,
          payload,
          requestBody,

          status: err?.status,

          server: err?.payload,

          message: err?.message,

          error: err,
        });

        const message =
          err?.payload?.detail ||
          err?.payload?.message ||
          err?.payload?.error ||
          err?.message ||
          String(err);

        toastSafe("Interface create failed: " + message, "error", true);
      } finally {
        delete form.dataset.ifaceSubmitting;

        if (submitButton) {
          submitButton.disabled = false;

          submitButton.removeAttribute("aria-busy");
        }

        loader?.classList?.add?.("hide");

        setTimeout(() => {
          try {
            loader?.remove?.();
          } catch (_) {}
        }, 400);
      }
    }

    const ifaceCreateBtn = document.getElementById("create-iface-btn");

    const ifaceCreateModal = document.getElementById("iface-create-modal");

    const ifaceCreateForm = document.getElementById("iface-create-form");

    if (ifaceCreateBtn) {
      ifaceCreateBtn.onclick = openIfaceCreateModal;
    }




    if (!document.documentElement.dataset.ifaceDeleteWired) {
      document.addEventListener("click", ifaceDelete);

      document.documentElement.dataset.ifaceDeleteWired = "1";
    }




    if (ifaceCreateForm && ifaceCreateForm.dataset.ifaceCreateWired !== "1") {
      ifaceCreateForm.addEventListener("submit", submitIfaceCreate);

      ifaceCreateForm.dataset.ifaceCreateWired = "1";
    }

    const ifaceCreateClose = document.getElementById("iface-create-close");

    if (ifaceCreateClose && ifaceCreateClose.dataset.ifaceCloseWired !== "1") {
      ifaceCreateClose.addEventListener("click", closeIfaceCreateModal);

      ifaceCreateClose.dataset.ifaceCloseWired = "1";
    }

    const ifaceCreateCancel = document.getElementById("iface-create-cancel");

    if (
      ifaceCreateCancel &&
      ifaceCreateCancel.dataset.ifaceCancelWired !== "1"
    ) {
      ifaceCreateCancel.addEventListener("click", closeIfaceCreateModal);

      ifaceCreateCancel.dataset.ifaceCancelWired = "1";
    }

    if (
      ifaceCreateModal &&
      ifaceCreateModal.dataset.ifaceBackdropWired !== "1"
    ) {
      ifaceCreateModal.addEventListener("click", (e) => {
        if (e.target.classList?.contains("modal-backdrop")) {
          closeIfaceCreateModal();
        }
      });

      ifaceCreateModal.dataset.ifaceBackdropWired = "1";
    }

    loadFilters();
    loadPagination();
    buildFilters();

    const peersCont = $(".peers-container");

    if (peersCont) {



      if (peersCont.dataset.peerActionClickWired !== "1") {
        peersCont.addEventListener("click", clickList, true);

        peersCont.dataset.peerActionClickWired = "1";
      }

      attachOpen(peersCont);
    }

    refreshPeers();
  });
})();

(() => {
  const routeList = (value) =>
    String(value || "")
      .split(",")
      .map((v) => v.trim())
      .filter(Boolean);

  const uniqueRoutes = (value) => [...new Set(routeList(value))];

  function ipv4Network(cidr) {
    const raw = String(cidr || "").trim();
    const m = raw.match(
      /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d|[12]\d|3[0-2])$/,
    );
    if (!m) return "";
    const octets = m.slice(1, 5).map(Number);
    if (octets.some((n) => n < 0 || n > 255)) return "";
    const prefix = Number(m[5]);
    const value =
      (((octets[0] << 24) >>> 0) |
        (octets[1] << 16) |
        (octets[2] << 8) |
        octets[3]) >>>
      0;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const net = (value & mask) >>> 0;
    return `${(net >>> 24) & 255}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${prefix}`;
  }

  function currentScopeNetworks() {
    const out = [];
    const add = (value) => {
      const network = ipv4Network(value);
      if (network && !out.includes(network)) out.push(network);
    };

    const rows = Array.isArray(window.IFACES) ? window.IFACES : [];
    for (const iface of rows) {
      const scoped = iface && iface.scope_networks;
      if (Array.isArray(scoped)) scoped.forEach(add);
      else if (scoped) String(scoped).split(",").forEach(add);
      add(
        iface &&
          (iface.address ||
            iface.server_cidr ||
            iface.interface_address ||
            iface.cidr),
      );
    }
    return out;
  }

  function setValueAndNotify(input, routes) {
    input.value = [...new Set(routes)].join(", ");
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function apply(prefix, allowedInput) {
    const toggle = document.getElementById(
      `${prefix}-include-internal-network`,
    );
    if (!toggle || !allowedInput) return;

    const hidden = document.getElementById(`${prefix}-internal-network`);
    let routes = uniqueRoutes(allowedInput.value);

    if (prefix === "peer" && routes.length === 0) {
      routes = ["0.0.0.0/0", "::/0"];
    }

    const previousAdded = uniqueRoutes(
      allowedInput.dataset.autoInternalAdded || "",
    );
    const previousSet = new Set(previousAdded);

    let next = routes.filter((route) => !previousSet.has(route));
    const detected = currentScopeNetworks();
    if (hidden) hidden.value = detected.join(", ");

    if (toggle.checked) {
      const inserted = [];
      for (const network of detected) {
        if (!next.includes(network)) {
          next.push(network);
          inserted.push(network);
        }
      }
      allowedInput.dataset.autoInternalAdded = inserted.join(", ");
    } else {
      allowedInput.dataset.autoInternalAdded = "";
    }

    setValueAndNotify(allowedInput, next);
  }

  function wire(prefix, selectors) {
    const toggle = document.getElementById(
      `${prefix}-include-internal-network`,
    );
    const allowed = selectors
      .map((sel) => document.querySelector(sel))
      .find(Boolean);
    if (!toggle || !allowed || toggle.dataset.autoNetworkWired === "1") return;

    toggle.dataset.autoNetworkWired = "1";
    toggle.addEventListener("change", () => apply(prefix, allowed));

    document.addEventListener("peer-interfaces-updated", () => {
      if (toggle.checked) apply(prefix, allowed);
    });
  }

  function run() {
    wire("peer", ["#peer-allowed-ips", '#peer-modal [name="allowed_ips"]']);
    wire("bulk", [
      "#bulk-allowed_ips",
      "#bulk-allowed-ips",
      '#bulk-modal [name="allowed_ips"]',
    ]);
    wire("edit", [
      "#edit-allowed-ips",
      '#edit-peer-modal [name="allowed_ips"]',
    ]);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", run, { once: true });
  } else {
    run();
  }

  document.addEventListener("change", (event) => {
    if (
      event.target?.matches?.(
        "#peer-scope, #create-address-select, #bulk-iface",
      )
    ) {
      setTimeout(() => window.updateEndpointInheritanceUI?.(), 0);
    }
  });
  document.addEventListener("peer-scope-ready", () =>
    setTimeout(() => window.updateEndpointInheritanceUI?.(), 0),
  );
})();


(() => {
  const modal = document.getElementById("peer-modal");
  const form = document.getElementById("create-peer-form");
  if (!modal || !form) return;

  function resetCreatePeerState() {
    form.reset();
    const formError = document.getElementById("rp-create-peer-error");
    if (formError) { formError.hidden = true; formError.textContent = ""; }
    form.dataset.nodeSubmitting = "0";
    const allowed = document.getElementById("peer-allowed-ips");
    if (allowed) {
      allowed.value = "0.0.0.0/0, ::/0";
      delete allowed.dataset.autoInternalNetworks;
      allowed.dispatchEvent(new Event("input", { bubbles: true }));
    }
    const include = document.getElementById("peer-include-internal-network");
    if (include) include.checked = false;
    const hiddenNetworks = document.getElementById("peer-internal-network");
    if (hiddenNetworks) hiddenNetworks.value = "";
    const fixed = document.getElementById("peer-fixed-endpoint");
    if (fixed) fixed.value = "";
    const server = document.getElementById("peer-endpoint");
    if (server) {
      server.value = "";
      server.dataset.userEdited = "0";
    }
    const profile = document.getElementById("use-profile-toggle");
    if (profile) profile.checked = false;
    const info = document.getElementById("peer-wg-advanced");
    if (info) info.classList.remove("is-open");
    window.__profileSnapshot = null;
    setTimeout(() => {
      if (typeof window.updateEndpointInheritanceUI === "function")
        window.updateEndpointInheritanceUI();
    }, 0);
  }

  document
    .getElementById("create-peer-btn")
    ?.addEventListener("click", resetCreatePeerState, true);
  ["modal-close", "create-cancel"].forEach((id) =>
    document
      .getElementById(id)
      ?.addEventListener("click", resetCreatePeerState),
  );
  modal
    .querySelector(".modal-backdrop")
    ?.addEventListener("click", resetCreatePeerState);

  document.addEventListener("click", (event) => {
    const trigger = event.target.closest(".endpoint-info-trigger");
    if (!trigger) return;
    const card = trigger.closest(".peerx-endpoint-info");
    if (!card) return;
    const open = !card.classList.contains("is-open");
    card.classList.toggle("is-open", open);
    trigger.setAttribute("aria-expanded", String(open));
  });
})();


(() => {
  "use strict";

  let active = null;

  const escapeHtml = (value) =>
    String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");

  function closeActive({ focus = false } = {}) {
    if (!active) return;
    active.menu.classList.remove("open");
    active.menu.hidden = true;
    active.trigger.setAttribute("aria-expanded", "false");
    if (focus) active.trigger.focus();
    active = null;
  }

  function enhance(select) {
    if (!select || select.dataset.customIpReady === "1") return;
    select.dataset.customIpReady = "1";

    let shell = select.closest(".peer-ip-select-shell");
    if (!shell) {
      shell = document.createElement("span");
      shell.className = "peer-ip-select-shell";
      select.parentNode.insertBefore(shell, select);
      shell.appendChild(select);
    }
    shell.classList.add("peer-ip-custom-ready");

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "peer-ip-combobox";
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");
    trigger.innerHTML = `
      <span class="peer-ip-combobox-icon"><i class="fas fa-network-wired" aria-hidden="true"></i></span>
      <span class="peer-ip-combobox-copy"><strong>Choose an address</strong><small>Available on selected interface</small></span>
      <span class="peer-ip-combobox-chevron"><i class="fas fa-chevron-down" aria-hidden="true"></i></span>`;
    shell.insertBefore(trigger, select);

    const menu = document.createElement("div");
    menu.className = "peer-ip-menu";
    menu.hidden = true;
    menu.innerHTML = `
      <div class="peer-ip-menu-head">
        <span><b>Available IP addresses</b><small>Choose a free address for this peer.</small></span>
        <span class="peer-ip-menu-count">0</span>
      </div>
      <label class="peer-ip-menu-search-wrap">
        <i class="fas fa-magnifying-glass" aria-hidden="true"></i>
        <input class="peer-ip-menu-search" type="search" autocomplete="off" placeholder="Search addresses…" aria-label="Search available IP addresses">
      </label>
      <div class="peer-ip-menu-list" role="listbox"></div>`;
    document.body.appendChild(menu);

    const currentText = trigger.querySelector("strong");
    const currentSub = trigger.querySelector("small");
    const search = menu.querySelector(".peer-ip-menu-search");
    const list = menu.querySelector(".peer-ip-menu-list");
    const count = menu.querySelector(".peer-ip-menu-count");

    function options() {
      return Array.from(select.options).filter((option) => option.value || window.RESELLER_SECTION === "peers");
    }

    function syncTrigger() {
      const selected = select.options[select.selectedIndex];
      currentText.textContent =
        selected?.textContent?.trim() || selected?.value || "Choose an address";
      const free = options().filter(option => option.value).length;
      currentSub.textContent = window.RESELLER_SECTION === "peers" && !select.value
        ? "Choose a free IP at creation time"
        : free ? `${free} free address${free === 1 ? "" : "es"}` : "No free addresses available";
    }

    function render(query = "") {
      const term = String(query || "")
        .trim()
        .toLowerCase();
      const all = options();
      const filtered = all.filter((option) => {
        const label =
          `${option.textContent || ""} ${option.value || ""}`.toLowerCase();
        return !term || label.includes(term);
      });
      count.textContent = String(all.length);
      if (!filtered.length) {
        list.innerHTML = `<div class="peer-ip-menu-empty">${all.length ? "No addresses match your search." : "No free addresses are currently available."}</div>`;
        return;
      }
      list.innerHTML = filtered
        .map((option) => {
          const selected = option.value === select.value;
          const value = escapeHtml(option.value);
          const label = escapeHtml(option.textContent?.trim() || option.value);
          return `<button type="button" class="peer-ip-option${selected ? " selected" : ""}" data-value="${value}" role="option" aria-selected="${selected ? "true" : "false"}">
          <span class="peer-ip-option-icon"><i class="fas fa-network-wired" aria-hidden="true"></i></span>
          <span class="peer-ip-option-copy"><b>${label}</b><small>${option.value ? "Available address" : "Assigned by the server"}</small></span>
          <span class="peer-ip-option-check"><i class="fas fa-check" aria-hidden="true"></i></span>
        </button>`;
        })
        .join("");
      list.querySelectorAll(".peer-ip-option").forEach((button) => {
        button.addEventListener("click", () => {
          select.value = button.dataset.value || "";
          select.dispatchEvent(new Event("input", { bubbles: true }));
          select.dispatchEvent(new Event("change", { bubbles: true }));
          syncTrigger();
          closeActive({ focus: true });
        });
      });
    }

    function position() {
      const rect = trigger.getBoundingClientRect();
      const margin = 10;
      const viewportWidth = document.documentElement.clientWidth;
      const viewportHeight = document.documentElement.clientHeight;
      const width = Math.min(
        Math.max(rect.width, 310),
        viewportWidth - margin * 2,
      );
      const left = Math.min(
        Math.max(margin, rect.left),
        viewportWidth - width - margin,
      );
      const estimatedHeight = Math.min(
        360,
        Math.max(190, 104 + options().length * 47),
      );
      const below = viewportHeight - rect.bottom - margin;
      const above = rect.top - margin;
      const placeAbove =
        below < Math.min(estimatedHeight, 270) && above > below;
      menu.classList.toggle("is-above", placeAbove);
      menu.style.width = `${width}px`;
      menu.style.left = `${left}px`;
      if (placeAbove) {
        menu.style.top = "auto";
        menu.style.bottom = `${Math.max(margin, viewportHeight - rect.top + 8)}px`;
      } else {
        menu.style.bottom = "auto";
        menu.style.top = `${Math.min(viewportHeight - margin - 120, rect.bottom + 8)}px`;
      }
    }

    function open() {
      if (active && active.menu !== menu) closeActive();
      render("");
      search.value = "";
      menu.hidden = false;
      position();
      requestAnimationFrame(() => menu.classList.add("open"));
      trigger.setAttribute("aria-expanded", "true");
      active = { menu, trigger, select };
      setTimeout(() => search.focus(), 30);
    }

    trigger.addEventListener("click", () => {
      if (active?.menu === menu) closeActive({ focus: true });
      else open();
    });
    trigger.addEventListener("keydown", (event) => {
      if (
        event.key === "ArrowDown" ||
        event.key === "Enter" ||
        event.key === " "
      ) {
        event.preventDefault();
        open();
      }
    });
    search.addEventListener("input", () => render(search.value));
    menu.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closeActive({ focus: true });
        return;
      }
      const items = Array.from(list.querySelectorAll(".peer-ip-option"));
      if (!items.length || !["ArrowDown", "ArrowUp"].includes(event.key))
        return;
      event.preventDefault();
      const index = Math.max(-1, items.indexOf(document.activeElement));
      const next =
        event.key === "ArrowDown"
          ? items[(index + 1) % items.length]
          : items[(index <= 0 ? items.length : index) - 1];
      next?.focus();
    });

    select.addEventListener("change", () => {
      syncTrigger();
      if (active?.menu === menu) render(search.value);
    });
    new MutationObserver(() => {
      syncTrigger();
      if (active?.menu === menu) {
        render(search.value);
        position();
      }
    }).observe(select, { childList: true, subtree: true, attributes: true });

    syncTrigger();
  }

  function init() {
    enhance(document.querySelector("#peer-modal #create-address-select"));
  }

  document.addEventListener(
    "click",
    (event) => {
      if (!active) return;
      if (
        active.menu.contains(event.target) ||
        active.trigger.contains(event.target)
      )
        return;
      closeActive();
    },
    true,
  );
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && active) closeActive({ focus: true });
  });
  window.addEventListener("resize", () => closeActive());
  window.addEventListener("scroll", () => closeActive(), true);

  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", init);
  else init();

  const rootObserver = new MutationObserver(() => init());
  rootObserver.observe(document.documentElement, {
    childList: true,
    subtree: true,
  });
})();


(() => {
  "use strict";
  const esc = (s) =>
    String(s ?? "").replace(
      /[&<>'"]/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          "'": "&#39;",
          '"': "&quot;",
        })[c],
    );
  const split = (v) =>
    String(v || "")
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
  const unique = (a) => [
    ...new Set(a.map((x) => String(x || "").trim()).filter(Boolean)),
  ];
  function valid(v) {
    v = String(v || "").trim();
    if (!v || !v.includes("/")) return false;
    const [h, p] = v.split("/"),
      n = Number(p);
    if (!Number.isInteger(n)) return false;
    if (h.includes(":")) return n >= 0 && n <= 128;
    const q = h.split(".");
    return (
      q.length === 4 &&
      q.every((x) => /^\d{1,3}$/.test(x) && Number(x) <= 255) &&
      n >= 0 &&
      n <= 32
    );
  }
  function build(input, opt = {}) {
    if (!input || input.dataset.routeEditorReady === "1") return;
    input.dataset.routeEditorReady = "1";
    input.classList.add("peer-route-source");
    const host = document.createElement("div");
    host.className = "peer-route-editor";
    host.innerHTML = `
      <div class="peer-route-editor-head"><span><b>Allowed IPs</b><small>Each route is written to the client configuration.</small></span><button type="button" class="peer-route-default"><i class="fas fa-rotate-left"></i><span>Default</span></button></div>
      <div class="peer-route-box"><div class="peer-route-chips" aria-live="polite"></div><div class="peer-route-add-row"><i class="fas fa-plus"></i><input type="text" class="peer-route-add-input" placeholder="Add route, e.g. 192.168.1.0/24" autocomplete="off" spellcheck="false"><button type="button" class="peer-route-add-btn">Add</button></div></div><div class="peer-route-error" role="alert" hidden></div>`;
    input.insertAdjacentElement("afterend", host);
    const chips = host.querySelector(".peer-route-chips"),
      addInput = host.querySelector(".peer-route-add-input"),
      err = host.querySelector(".peer-route-error");
    const detected = () =>
      unique(
        split(
          opt.internalHidden
            ? document.querySelector(opt.internalHidden)?.value
            : "",
        ),
      );
    const routes = () => unique(split(input.value));
    function render() {
      const d = new Set(detected()),
        r = routes();
      chips.innerHTML = r.length
        ? r
            .map(
              (x) =>
                `<span class="peer-route-chip${d.has(x) ? " detected" : ""}" data-route="${esc(x)}"><span>${esc(x)}</span>${d.has(x) ? "<small>Private</small>" : ""}<button type="button" aria-label="Remove ${esc(x)}"><i class="fas fa-xmark"></i></button></span>`,
            )
            .join("")
        : '<span class="peer-route-empty">No routes added</span>';
      chips
        .querySelectorAll("[data-route] button")
        .forEach(
          (b) =>
            (b.onclick = () =>
              set(
                routes().filter(
                  (x) => x !== b.closest("[data-route]").dataset.route,
                ),
              )),
        );
    }
    function set(a) {
      input.value = unique(a).join(", ");
      render();
      input.dispatchEvent(new Event("input", { bubbles: true }));
    }
    function add() {
      const r = addInput.value.trim();
      err.hidden = true;
      if (!valid(r)) {
        err.textContent = "Enter a valid IPv4 or IPv6 CIDR route.";
        err.hidden = false;
        addInput.focus();
        return;
      }
      set([...routes(), r]);
      addInput.value = "";
      addInput.focus();
    }
    host.querySelector(".peer-route-add-btn").onclick = add;
    addInput.onkeydown = (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        add();
      }
    };
    host.querySelector(".peer-route-default").onclick = () =>
      set(["0.0.0.0/0", "::/0"]);
    input.addEventListener("input", render);
    input.addEventListener("change", render);
    if (opt.toggle) {
      const t = document.querySelector(opt.toggle),
        label = t?.closest("label");
      if (label) {
        label.classList.add("peer-route-private-toggle");
        host.querySelector(".peer-route-editor-head").appendChild(label);
      }
      t?.addEventListener("change", () => setTimeout(render, 0));
    }
    render();
  }
  function init() {
    build(document.querySelector("#peer-allowed-ips"), {
      toggle: "#peer-include-internal-network",
      internalHidden: "#peer-internal-network",
    });
    build(document.querySelector("#bulk-allowed-ips"), {
      toggle: "#bulk-include-internal-network",
      internalHidden: "#bulk-internal-network",
    });
    build(document.querySelector("#edit-allowed-ips"), {
      toggle: "#edit-include-internal-network",
    });
  }
  document.readyState === "loading"
    ? document.addEventListener("DOMContentLoaded", init)
    : init();
})();

function wgSpeedValues(id){
 const form=document.getElementById(id);
 return Object.fromEntries(['qos_down','qos_up'].filter(k=>form?.elements[k]).map(k=>[k,form.elements[k].value]));
}
