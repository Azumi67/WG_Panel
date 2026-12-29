(() => {
  const $  = (s, p=document)=>p.querySelector(s);
  const $$ = (s, p=document)=>Array.from(p.querySelectorAll(s));
  const pageToast = (msg, type='info', sticky=false) =>
    (window.toastSafe ? window.toastSafe(msg, type, sticky)
                      : (window.toast ? window.toast(msg, type) : null));

  const SOURCES = {
  app:      { label:'Application',         endpoint:'/api/app_logs',                   supportsDelete:true  },
  tg_app:   { label:'Admin bot runtime',  endpoint:'/api/telegram/logs?format=json', supportsDelete:true  },
  panel_admin: { label:'Panel actions', endpoint:'/api/admin_logs?channel=web', supportsDelete:false },
  tg_admin: { label:'Admins (Telegram)',   endpoint:'/api/telegram/admin_logs',       supportsDelete:true  },
  tg_reseller: { label:'Reseller bots', endpoint:'/api/telegram/worker-logs/reseller', supportsDelete:false },
  tg_shop: { label:'Plan Shop bot', endpoint:'/api/telegram/worker-logs/shop', supportsDelete:false },
  iface:    { label:'Interface',           endpoint:'/api/iface/{id}/logs',           supportsDelete:true }
};

  const SERVICE_NAMES = {panel:'Web panel',workspace:'Reseller worker',shop:'Plan Shop worker',provision:'Provisioning',monitor:'Usage monitor',combined:'Legacy combined worker'};
  const state = {
    pane:'view', source:'app', ifaceId:'',
    auto:false, timer:null, settings:null,
    friendly:true, localTime:true,
    ifaceScope: 'local',
    nodeId: '' 
  };
function humanIso(iso) {
  if (!iso) return 'Never';
  const d = parseLogDate(iso);
  if (!d || Number.isNaN(d.getTime())) return iso;

  const diff = Date.now() - d.getTime();
  if (diff < 0) return 'Just now';

  const sec = Math.floor(diff / 1000);
  const min = Math.floor(sec / 60);
  const hr  = Math.floor(min / 60);
  const day = Math.floor(hr / 24);

  if (day > 0) return `${day} day${day > 1 ? 's' : ''} ago`;
  if (hr  > 0) return `${hr} hour${hr > 1 ? 's' : ''} ago`;
  if (min > 0) return `${min} minute${min > 1 ? 's' : ''} ago`;
  return 'Just now';
}

    try {
    const saved = JSON.parse(sessionStorage.getItem('logs-ui') || '{}');
    const validSources = Object.keys(SOURCES);

    if (saved.pane) state.pane = saved.pane;
    if (saved.source && validSources.includes(saved.source)) {
      state.source = saved.source;
    }
    if (saved.ifaceId) state.ifaceId = saved.ifaceId;
    if (typeof saved.friendly === 'boolean') state.friendly = saved.friendly;
    state.localTime = true;
    if (saved.ifaceScope) state.ifaceScope = saved.ifaceScope;
    if (saved.nodeId)     state.nodeId     = saved.nodeId;
    if (typeof saved.auto === 'boolean')   state.auto = saved.auto;
  } catch {}

  const deepLink = (() => {
    try {
      const q = new URLSearchParams(window.location.search);
      return {
        source: (q.get('source') || '').trim(),
        level: (q.get('level') || '').trim().toLowerCase(),
        query: (q.get('q') || '').trim(),
      };
    } catch (_) { return { source:'', level:'', query:'' }; }
  })();
  if (deepLink.source && Object.prototype.hasOwnProperty.call(SOURCES, deepLink.source)) {
    state.source = deepLink.source;
  }


  function persistState(){
  try { sessionStorage.setItem('logs-ui', JSON.stringify({
    pane: state.pane,
    source: state.source,
    ifaceId: state.ifaceId,
    friendly: state.friendly,
    localTime: state.localTime,
    ifaceScope: state.ifaceScope,
    nodeId: state.nodeId,
    auto: state.auto
  })); } catch (_) {}
}

const escapeHtml = s => String(s).replace(/[&<>"']/g,c=>({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
function redactSecrets(s){
  s = String(s || '');

  s = s.replace(
    /(https?:\/\/api\.telegram\.org\/bot)(\d+):([A-Za-z0-9_-]+)(\/[^\s"]*)/g,
    (_m, p1, botId, _tok, rest) => `${p1}${botId}:<redacted>${rest}`
  );

  s = s.replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer <redacted>');

  return s;
}

function stripLevels(s){
  s = String(s || '').trim();
  for (let i = 0; i < 3; i++){
    const m = s.match(/^(INFO|WARNING|ERROR|DEBUG|CRITICAL)\s*:\s*(.*)$/i);
    if (!m) break;
    s = (m[2] || '').trim();
  }
  return s;
}

function xHttpRequest(raw){
  const s = String(raw || '');
  const m = s.match(/HTTP Request:\s*([A-Z]+)\s+(\S+)\s+"HTTP\/[0-9.]+\s+(\d+)\s+([^"]+)"/i);
  if (!m) return null;

  const method = (m[1] || '').toUpperCase();
  const urlStr = (m[2] || '');
  const status = (m[3] || '');
  const reason = (m[4] || '').trim();

  let host = '';
  let path = '';
  try {
    const u = new URL(urlStr);
    host = u.host;
    path = u.pathname || '';
  } catch {

  }

  let tgMethod = '';
  if (host.includes('api.telegram.org')){
    const parts = path.split('/').filter(Boolean);
    if (parts.length >= 2 && parts[0].startsWith('bot')) tgMethod = parts[1];
  }

  const isTg = host.includes('api.telegram.org') && tgMethod;
  const main = isTg
    ? (tgMethod === 'getUpdates' ? 'Telegram polling' : 'Telegram API request')
    : 'HTTP request';

  const sub = isTg
    ? `${method} ${tgMethod} • ${status} ${reason}`.trim()
    : `${method} ${host || ''}${path ? ` ${path}` : ''} • ${status} ${reason}`.trim();

  return { main, sub };
}

function backupScheduler(raw){
  const s = String(raw || '');
  if (!/backup scheduler/i.test(s)) return null;
  if (/loop error/i.test(s)) return { main:'Backup scheduler error', sub:'Scheduler loop error (see raw details)' };
  return { main:'Backup scheduler', sub: stripLevels(s) };
}

function parseLevel(raw){
  const m = String(raw || '').match(/^\s*(INFO|WARNING|ERROR|DEBUG|CRITICAL)\s*:/i);
  return m ? m[1].toLowerCase() : '';
}

function formatMessage(x, src, rawMsg, niceMsg){
  const rawRed = redactSecrets(rawMsg).replace(/\s+/g, ' ').trim();
  const aid = String(x.admin_id || x.adminId || '').trim();
  const aun = String(x.admin_username || x.adminUsername || '').trim().replace(/^@/, '');
  const adminMeta = aid ? `Admin ${aid}${aun ? ` (@${aun})` : ''}` : '';

  const parsed =
    xHttpRequest(rawMsg) ||
    backupScheduler(rawMsg);

  const main = stripLevels(parsed?.main || niceMsg || rawMsg) || '—';
  const subParts = [];
  if (parsed?.sub) subParts.push(parsed.sub);
  if (adminMeta && src === 'tg_admin') subParts.push(adminMeta);
  const sub = subParts.join(' · ');

  const mainEsc = escapeHtml(main);
  const subEsc  = escapeHtml(sub);
  const ttlEsc  = escapeHtml(rawRed);

  return `<div class="log-msg" title="${ttlEsc}">
    <div class="log-msg__main">${mainEsc}</div>
    ${sub ? `<div class="log-msg__sub">${subEsc}</div>` : ''}
  </div>`;
}

  function panelTimezone(){return String((typeof window.wgPanelTimezone==='function'&&window.wgPanelTimezone())||window.WG_PANEL_TIMEZONE||'UTC')}
  function parseLogDate(ts){
    if (!ts) return '';
    if(typeof window.wgPanelDate==='function')return window.wgPanelDate(ts);
    let raw=String(ts).trim();
    if(/^\d{10,13}$/.test(raw))return new Date(Number(raw.padEnd(13,'0').slice(0,13)));
    if(/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/.test(raw))raw=raw.replace(' ','T')+'Z';
    const d=new Date(raw);return Number.isNaN(d.getTime())?null:d;
  }
  function isoLocalToZ(s){
    if(!s)return '';
    const m=String(s).match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/);
    if(!m)return '';
    const target=Date.UTC(+m[1],+m[2]-1,+m[3],+m[4],+m[5],+(m[6]||0));
    let instant=target;
    const formatter=new Intl.DateTimeFormat('en-CA',{timeZone:panelTimezone(),year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
    for(let i=0;i<3;i++){
      const p=Object.fromEntries(formatter.formatToParts(new Date(instant)).map(x=>[x.type,x.value]));
      const represented=Date.UTC(+p.year,+p.month-1,+p.day,+p.hour,+p.minute,+p.second);
      instant+=target-represented;
    }
    return new Date(instant).toISOString().replace(/\.\d{3}Z$/,'Z');
  }

  function fmtTsDisplay(ts){
    if (!ts) return '';
    if(typeof window.wgPanelFormatDateTime==='function')return window.wgPanelFormatDateTime(ts,{seconds:true,fallback:String(ts)});
    const d=parseLogDate(ts);if(!d)return String(ts);
    const p=Object.fromEntries(new Intl.DateTimeFormat('en-CA',{timeZone:panelTimezone(),year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'}).formatToParts(d).map(x=>[x.type,x.value]));
    return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}`;
  }
  function panelTimeText(value){
    return typeof window.wgPanelFormatDateTimesInText==='function'
      ? window.wgPanelFormatDateTimesInText(value)
      : String(value??'');
  }

  const levelBadge = lvl => {
    const map = { error:'red', warning:'orange', warn:'orange', info:'blue', debug:'gray', heartbeat:'gray', action:'gray' };
    const key = (lvl||'info').toString().toLowerCase();
    const name = (lvl||'info').toString().toUpperCase();
    const cls = map[key] || 'gray';
    return `<span class="badge ${cls}">${name}</span>`;
  };

  const joinKV = (obj, keys) =>
    keys.filter(k => obj[k] != null && obj[k] !== '').map(k => `${k}: ${obj[k]}`).join(', ');

  function humanTgAdmin(x){
    const who = x.admin || x.user || x.by || '';
    const action = x.action || x.event || x.kind || '';
    const target = x.peer || x.name || x.peer_name || '';
    const details = x.details || x.msg || x.message || '';
    const extras = joinKV(x, ['peer_id','iface','ip','reason']);
    let base = '';
    if (action && target) base = `${action} “${target}”`;
    else if (action)      base = action;
    else                  base = details || '';
    if (who) base += ` by ${who}`;
    if (extras) base += ` (${extras})`;
    return base || details || '';
  }

  function humanTgApp(x){
    if (x.heartbeat || x.kind === 'heartbeat') {
      const n = x.n || x.seq || x.count || '';
      return `Bot heartbeat${n ? ` #${n}` : ''}`;
    }
    if (x.action && (x.admin || x.user)) return `${x.action} by ${x.admin || x.user}`;
    const route = x.route || x.path || '';
    const m = x.method || x.http_method || '';
    if (route || m) return `${m} ${route}`.trim();
    return x.msg || x.message || x.text || x.details || '';
  }

  function humanApp(x){
    const raw = (x.msg || x.message || x.text || x.details || x.raw || '').trim();
    if (!raw) return '';

    {
      const m = raw.match(/^HTTP\s+([A-Z]+)\s+(\S+)\s+(\d{3})(?:\s+([\d.:a-fA-F]+))?/);
      if (m) {
        const [, method, path, code, ip] = m;
        return `${method} ${path} → ${code}${ip ? ` (from ${ip})` : ''}`;
      }
    }

    if (/^BEGIN\b/i.test(raw))     return 'DB transaction — begin';
    if (/^COMMIT\b/i.test(raw))    return 'DB transaction — commit';
    if (/^ROLLBACK\b/i.test(raw))  return 'DB transaction — rollback';

    {
      const m = raw.match(/^\[cached since ([\d.]+)s ago\].*/i);
      if (m) return `Cache hit — fresh ${m[1]}s`;
    }

    {
      const mFrom  = raw.match(/\bFROM\s+([a-zA-Z0-9_."`]+)/i);
      const mInto  = raw.match(/\bINTO\s+([a-zA-Z0-9_."`]+)/i);
      const mTable = mFrom?.[1] || mInto?.[1];

      if (/^\s*SELECT\b/i.test(raw)) return `DB query — SELECT${mTable ? ` on ${mTable}` : ''}`;
      if (/^\s*UPDATE\b/i.test(raw)) return `DB update — ${mTable || 'table'}`;
      if (/^\s*INSERT\b/i.test(raw)) return `DB insert — ${mTable || 'table'}`;
      if (/^\s*DELETE\b/i.test(raw)) return `DB delete — ${mTable || 'table'}`;
      if (/^\s*FROM\b/i.test(raw))   return `DB query — source ${mTable || 'table'}`;

      if (/^\s*LIMIT\b/i.test(raw))  return 'DB pagination — LIMIT (placeholder)';
      if (/^\s*OFFSET\b/i.test(raw)) return 'DB pagination — OFFSET (placeholder)';
      if (/LIMIT\s*\?\s*OFFSET\s*\?/i.test(raw)) return 'DB pagination — limit/offset placeholders';
    }

    return raw;
  }

  function humanIface(x) {
  const peer = String(
    x.peer ||
    x.name ||
    x.peer_name ||
    ''
  ).trim();

  const raw = String(
    x.msg ||
    x.message ||
    x.text ||
    x.raw ||
    ''
  ).trim();

  if (x.event && peer) {
    return `${x.event} — ${peer}`;
  }

  if (x.action && peer) {
    return `${x.action} — ${peer}`;
  }

  let match;

  match = raw.match(
    /^\$?\s*wg-quick\s+up\s+([A-Za-z0-9_.:-]+)$/i
  );

  if (match) {
    return `Starting WireGuard interface ${match[1]}`;
  }

  match = raw.match(
    /^\$?\s*wg-quick\s+down\s+([A-Za-z0-9_.:-]+)$/i
  );

  if (match) {
    return `Stopping WireGuard interface ${match[1]}`;
  }

  match = raw.match(
    /^ip\s+link\s+add\s+([A-Za-z0-9_.:-]+)\s+type\s+wireguard$/i
  );

  if (match) {
    return `Creating WireGuard interface ${match[1]}`;
  }

  match = raw.match(
    /^wg\s+setconf\s+([A-Za-z0-9_.:-]+)\s+/i
  );

  if (match) {
    return `Applying configuration to ${match[1]}`;
  }

  match = raw.match(
    /^ip\s+(?:-4\s+|-6\s+)?address\s+add\s+(\S+)\s+dev\s+(\S+)/i
  );

  if (match) {
    return `Assigning address ${match[1]} to ${match[2]}`;
  }

  match = raw.match(
    /^ip\s+link\s+set\s+mtu\s+(\d+)\s+up\s+dev\s+(\S+)/i
  );

  if (match) {
    return `Starting ${match[2]} with MTU ${match[1]}`;
  }

  match = raw.match(
    /^ip\s+link\s+set\s+up\s+dev\s+(\S+)/i
  );

  if (match) {
    return `Bringing interface ${match[1]} online`;
  }

  match = raw.match(
    /^ip\s+link\s+set\s+down\s+dev\s+(\S+)/i
  );

  if (match) {
    return `Taking interface ${match[1]} offline`;
  }

  match = raw.match(
    /^ip\s+link\s+delete\s+(?:dev\s+)?(\S+)/i
  );

  if (match) {
    return `Removing interface ${match[1]}`;
  }

  match = raw.match(
    /^ip(?:\s+-[46])?\s+route\s+add\s+(.+)$/i
  );

  if (match) {
    return `Adding network route — ${match[1]}`;
  }

  match = raw.match(
    /^ip(?:\s+-[46])?\s+route\s+(?:del|delete)\s+(.+)$/i
  );

  if (match) {
    return `Removing network route — ${match[1]}`;
  }

  if (/iptables.*MASQUERADE/i.test(raw)) {
    return 'Configuring WireGuard internet sharing';
  }

  if (/net\.ipv4\.ip_forward\s*=\s*1/i.test(raw)) {
    return 'Enabling IPv4 forwarding';
  }

  if (/RTNETLINK answers:\s*File exists/i.test(raw)) {
    return 'A matching network route already exists';
  }

  if (/permission denied/i.test(raw)) {
    return 'Interface command failed — permission denied';
  }

  if (/command not found/i.test(raw)) {
    return 'Interface command failed — required command not found';
  }

  return stripLevels(raw) || 'Interface activity';
}

  function humanRow(x, src){
    switch (src){
      case 'tg_admin': return humanTgAdmin(x);
      case 'tg_app':   return humanTgApp(x);
      case 'tg_reseller':
      case 'tg_shop': return humanApp(x);
      case 'iface':    return humanIface(x);
      case 'app':
      default:         return humanApp(x);
    }
  }

function setPane(p){
  state.pane = p;
  $$('#top-tabs .top-tab').forEach(b => b.classList.toggle('active', b.dataset.pane === p));
  ['view','settings','retention'].forEach(name => {
    const el = document.getElementById(`pane-${name}`);
    if (!el) return;
    const active = (name === p);
    el.classList.toggle('active', active);
    el.toggleAttribute('hidden', !active);
    el.style.display = active ? 'block' : 'none';   
  });
  persistState();
}


function buildURL() {
  const cfg = SOURCES[state.source] || SOURCES.app;
  let url = cfg.endpoint;

  if (state.source === 'iface') {
    if (state.ifaceScope === 'node') {
      const name = document.getElementById('iface-select')?.value || '';
      const nid  = state.nodeId || document.getElementById('node-select')?.value || '';
      if (!nid || !name) return '';
      url = `/api/nodes/${encodeURIComponent(nid)}/iface/${encodeURIComponent(name)}/logs`;
    } else {
      const id = state.ifaceId || document.getElementById('iface-select')?.value || '';
      if (!id) return '';
      url = `/api/iface/${encodeURIComponent(id)}/logs`;
    }
  }

  const qs = new URLSearchParams();

  if (state.source === 'app' && $('#app-service')?.value) qs.set('service', $('#app-service').value);
  const q = $('#q')?.value.trim();
  if (q) qs.set('q', q);

  const lvl = $('#level')?.value;
  if (lvl) qs.set('level', lvl);

  const from = isoLocalToZ($('#from')?.value || '');
  if (from) qs.set('from', from);

  const to   = isoLocalToZ($('#to')?.value || '');
  if (to) qs.set('to', to);

  const limit = $('#limit')?.value || '500';
  if (limit) qs.set('limit', limit);

  qs.set('order', 'newest');
  qs.set('_ts', Date.now().toString());

  const qsStr = qs.toString();
  return qsStr
    ? url + (url.includes('?') ? '&' : '?') + qsStr
    : url;
}

function relativeTime(ts){
  if (!ts) return '';
  const d = parseLogDate(ts);
  if (!d || Number.isNaN(d.getTime())) return '';
  const diff = Date.now() - d.getTime();
  const future = diff < 0;
  const sec = Math.abs(Math.floor(diff / 1000));
  const fmt = (n, unit) => future ? `in ${n} ${unit}${n === 1 ? '' : 's'}` : `${n} ${unit}${n === 1 ? '' : 's'} ago`;
  if (sec < 10) return 'just now';
  if (sec < 60) return fmt(sec, 'second');
  const min = Math.floor(sec / 60);
  if (min < 60) return fmt(min, 'minute');
  const hr = Math.floor(min / 60);
  if (hr < 24) return fmt(hr, 'hour');
  const day = Math.floor(hr / 24);
  if (day < 7) return fmt(day, 'day');
  return fmt(Math.floor(day / 7), 'week');
}

function humanSummary(x, src, rawMsg){
  const raw = stripLevels(redactSecrets(rawMsg)).replace(/\s+/g,' ').trim();
  const lower = raw.toLowerCase();

  if (src === 'tg_app') {
    if (x.heartbeat || x.kind === 'heartbeat' || /heartbeat/.test(lower)) return {main:'Bot heartbeat', sub:'Telegram bot is alive'};
    if (/service=wg-panel-telegram/.test(lower) && !raw.replace(/service=wg-panel-telegram/ig,'').trim()) return {main:'Telegram bot service started', sub:'Service metadata'};
    if (/service=wg-panel-telegram/.test(lower)) {
      const cleaned = raw.replace(/\b(pid|v|service)=[^\s]+/g,'').replace(/\s+/g,' ').trim();
      if (!cleaned) return {main:'Telegram bot heartbeat', sub:'Service is running'};
    }
  }

  if (src === 'panel_admin') {
    const action = String(x.action || 'Panel event');
    const title = action.startsWith('awg_') ? 'AWG · ' + action.slice(4).replaceAll('_',' ') : action.replaceAll('_',' ');
    const details = redactSecrets(String(x.details || ''));
    const actor = String(x.admin_username || x.admin_id || 'Administrator');
    return {main:title, sub: [actor, details].filter(Boolean).join(' · ')};
  }
  if (src === 'tg_admin') {
    const action = String(x.action || x.event || x.kind || '').trim();
    const details = String(x.details || x.msg || x.message || '').trim();
    const actor = String(x.admin_username || x.admin || x.user || x.by || '').replace(/^@/,'').trim();
    if (action.toLowerCase() === 'log') {
      const clean = stripLevels(details || raw);
      if (/watchdog health check recovered/i.test(clean)) return {main:'Panel watchdog recovered', sub: actor ? `Admin bot · @${actor}` : 'Admin bot'};
      if (/background task .* exited unexpectedly/i.test(clean)) {
        const m = clean.match(/background task\s+([^\s]+)\s+exited unexpectedly/i);
        return {main:'Background task stopped unexpectedly', sub:m?.[1] ? `Task: ${m[1]}` : 'Admin bot'};
      }
      if (/watchdog stopped/i.test(clean)) return {main:'Panel watchdog stopped', sub:'Admin bot'};
      if (/Unhandled bot error/i.test(clean)) return {main:'Telegram bot error', sub:clean.replace(/^.*Unhandled bot error:\s*/i,'').slice(0,140)};
      return {main: clean || 'Admin log event', sub: actor ? `Admin bot · @${actor}` : 'Admin bot'};
    }
  }

  if (src === 'app') {
    const h = humanApp(x);
    return {main:h || raw || 'Application event', sub:''};
  }

  if (src === 'iface') {
    const h = humanIface(x);
    return {main:h || raw || 'Interface event', sub:''};
  }

  return {main: humanRow(x, src) || raw || 'Event', sub:''};
}

function levelIcon(level){
  const key = String(level || 'info').toLowerCase();
  if (['error','fatal','critical'].includes(key)) return 'fa-circle-xmark';
  if (['warning','warn'].includes(key)) return 'fa-triangle-exclamation';
  if (key === 'heartbeat') return 'fa-heart-pulse';
  if (key === 'debug') return 'fa-code';
  if (key === 'action') return 'fa-bolt';
  return 'fa-circle-info';
}

function renderizeRows(rows){
  const body = $('#logs-body'); if (!body) return;
  const order = $('#log-order')?.value === 'oldest' ? 1 : -1;
  const stamp = row => {const d=parseLogDate(row.ts || row.time || row.timestamp || row.when);return d instanceof Date && Number.isFinite(d.getTime()) ? d.getTime() : null;};
  const arr = Array.isArray(rows) ? rows.map((row,index)=>({row,index,ts:stamp(row)})).sort((a,b)=>a.ts===null ? (b.ts===null ? a.index-b.index : 1) : b.ts===null ? -1 : order*(a.ts-b.ts)||a.index-b.index).map(x=>x.row) : [];
  const srcCfg = SOURCES[state.source] || SOURCES.app;

  const html = arr.map(x => {
    const tsRaw = x.ts || x.time || x.timestamp || x.when || '';
    const tsShow = x.time_display || fmtTsDisplay(tsRaw);
    const tsHuman = relativeTime(tsRaw);

    const rawMsg = String(
      x.msg || x.message || x.text ||
      (x.action ? (x.details ? `${x.action} • ${x.details}` : x.action) : '') ||
      x.details || x.raw || ''
    ).trim();

    const lvl = x.kind || x.level || parseLevel(rawMsg) || (x.action ? 'action' : 'info');
    const levelKey = String(lvl || 'info').toLowerCase();
    const summary = state.friendly ? humanSummary(x, state.source, rawMsg) : {main: redactSecrets(rawMsg) || '—', sub:''};
    const main = redactSecrets(panelTimeText(summary.main || '—'));
    const sub = redactSecrets(panelTimeText(summary.sub || ''));
    const rawTitle = escapeHtml(redactSecrets(rawMsg).replace(/\s+/g,' ').trim());

    return `<article class="log-event" data-level="${escapeHtml(levelKey)}" title="${rawTitle}">
      <div class="log-event__severity"><span><i class="fas ${levelIcon(levelKey)}"></i></span></div>
      <div class="log-event__content">
        <div class="log-event__title">${escapeHtml(main)}</div>
        ${sub ? `<div class="log-event__sub">${escapeHtml(sub)}</div>` : ''}
      </div>
      <div class="log-event__source"><span>${escapeHtml(state.source==='app' ? (SERVICE_NAMES[x.source] || srcCfg.label) : srcCfg.label)}</span>${levelBadge(lvl)}</div>
      <div class="log-event__time"><time>${escapeHtml(tsShow)}</time>${tsHuman ? `<small>${escapeHtml(tsHuman)}</small>` : ''}</div>
      <details class="nova-log-detail nova-only-ui"><summary>Inspect event <i class="fas fa-chevron-down"></i></summary><pre>${escapeHtml(redactSecrets(rawMsg))}</pre></details>
    </article>`;
  }).join('');

  const openEvents = new Set([...body.querySelectorAll('.log-event:has(details[open])')].map(el=>el.getAttribute('title')+'|'+el.querySelector('time')?.textContent));
  body.innerHTML = html || `<div class="logs-empty-state"><span><i class="fas fa-inbox"></i></span><strong>No events match this query</strong><small>Try a different stream, level, date range, or search term.</small></div>`;
  for(const el of body.querySelectorAll('.log-event')){if(openEvents.has(el.getAttribute('title')+'|'+el.querySelector('time')?.textContent)){const detail=el.querySelector('details');if(detail)detail.open=true;}}
  const badge = $('#count-badge'); if (badge) badge.textContent = String(arr.length || 0);

  const levels = arr.reduce((acc, item) => {
    const raw = String(item.msg || item.message || item.text || item.raw || '');
    const key = String(item.kind || item.level || parseLevel(raw) || (item.action ? 'action' : 'info')).toLowerCase();
    if (key === 'error' || key === 'fatal' || key === 'critical') acc.errors += 1;
    else if (key === 'warning' || key === 'warn') acc.warnings += 1;
    else if (key === 'heartbeat' || item.heartbeat || item.kind === 'heartbeat') acc.heartbeats += 1;
    return acc;
  }, {errors:0, warnings:0, heartbeats:0});

  const setStat = (selector, value) => { const el = $(selector); if (el) el.textContent = String(value); };
  setStat('#log-stat-total', arr.length || 0);
  setStat('#log-stat-errors', levels.errors);
  setStat('#log-stat-warnings', levels.warnings);
  setStat('#log-stat-heartbeats', levels.heartbeats);
  setStat('#log-stat-source', srcCfg.label);
  const distribution = $('.nova-log-distribution');
  if (distribution) {
    const total = arr.length;
    const values = {other: Math.max(0,total-levels.errors-levels.warnings-levels.heartbeats), heartbeat:levels.heartbeats, warning:levels.warnings, error:levels.errors};
    for (const [key,value] of Object.entries(values)) {
      const band=distribution.querySelector('[data-log-band="'+key+'"]');
      if(band) band.style.flexGrow=String(value);
    }
    distribution.setAttribute('aria-label', Object.entries(values).map(([k,v])=>k+': '+v).join(', '));
  }
  const note = $('#log-stat-source-note');
  if (note) {
    note.textContent = state.source === 'app' ? 'Web panel and background services'
      : state.source === 'tg_app' ? 'Telegram bot runtime'
      : state.source === 'tg_reseller' ? 'Reseller management bot actions and failures'
      : state.source === 'tg_shop' ? 'Plan Shop polling and delivery diagnostics'
      : state.source === 'tg_admin' ? 'Administrator bot actions'
      : state.source === 'panel_admin' ? 'Administrator web actions · WG and AWG'
      : 'WireGuard and AmneziaWG interface events';
  }
}

  let logFetchSequence = 0;
  let logIndicatorTimer;
  function refreshStatus(message) {
    const node=$('#logs-refresh-state');
    if (!node) return;
    node.textContent=message;
    const slot=node.closest('.logs-live-state');
    clearTimeout(logIndicatorTimer);
    if (!slot) return;
    slot.dataset.reading='false';
    // Auto polling stays quiet; show a trace only for slower manual requests.
    if (message === 'Loading events…' && !state.auto) {
      logIndicatorTimer=setTimeout(()=>{slot.dataset.reading='true';},250);
    }
  }
  async function getLogs(){
    const seq = ++logFetchSequence;
    try{await(window.WG_PANEL_TIMEZONE_READY||Promise.resolve())}catch(_){}
    if(seq !== logFetchSequence) return;
    const url = buildURL(); if (!url) return;
    refreshStatus('Loading events…');
    try {
      const r = await fetch(url, { credentials:'same-origin' });
      if(seq !== logFetchSequence) return;
      if (!r.ok){ renderizeRows([]); refreshStatus('Refresh failed'); pageToast('Could not load logs', 'error'); return; }
      const j = await r.json();
      if(seq !== logFetchSequence) return;
      renderizeRows(j.logs || j || []);
      refreshStatus(state.auto ? 'Auto · every 4s' : 'Updated · manual');
      const cfg = SOURCES[state.source] || SOURCES.app;
      $('#clear')?.toggleAttribute('disabled', !cfg.supportsDelete);
      window.dispatchEvent(new CustomEvent('logs:refreshed'));
    } catch (_) {
      if(seq === logFetchSequence) { refreshStatus('Refresh failed'); pageToast('Could not load logs', 'error'); }
    }
  }

  window.uiConfirm = function({ title = "Are you sure?", body = "", okText = "OK", cancelText = "Cancel", tone = "danger" } = {}) {
    if(window.wgConfirm)return window.wgConfirm({title,body,okText,cancelText,variant:tone==='danger'?'danger':'normal'});
    return new Promise((resolve) => {
      const root = document.getElementById('ui-confirm');
      if (!root) return window.wgConfirm({title,body,okText,cancelText}).then(resolve); 
      const ttl = root.querySelector('.ui-confirm__title');
      const bdy = root.querySelector('.ui-confirm__body');
      const ok = root.querySelector('[data-act="ok"]');
      const cancel = root.querySelector('[data-act="cancel"]');

      ttl.textContent = title;
      bdy.textContent = body;
      ok.textContent = okText;
      cancel.textContent = cancelText;

      ok.classList.remove('danger','ghost');
      if (tone === 'danger') ok.classList.add('danger');

      root.hidden = false;

      const cleanup = (val) => {
        root.hidden = true;
        ok.onclick = cancel.onclick = null;
        resolve(val);
      };
      ok.onclick = () => cleanup(true);
      cancel.onclick = () => cleanup(false);
      root.onkeydown = (e) => { if (e.key === 'Escape') cleanup(false); };
      root.focus?.();
    });
  };

    async function clearLogs(){
    const cfg = SOURCES[state.source] || SOURCES.app;
    if (!cfg || !cfg.supportsDelete){
      pageToast('Clearing is not supported for this source.', 'warn');
      return;
    }

    const url = buildURL();
    if (!url){
      pageToast('No logs endpoint for this source.', 'error');
      return;
    }

    const ok = await (
      window.uiConfirm
        ? window.uiConfirm({
            title: 'Clear logs',
            body: state.source === 'app' ? 'Clear all entries in '+(SERVICE_NAMES[$('#app-service')?.value] || 'all application services')+'? Search and level filters do not limit deletion.' : 'This will permanently delete the logs for the current view. Continue?',
            okText: 'Clear',
            cancelText: 'Cancel',
            tone: 'danger'
          })
        : Promise.resolve(
            window.wgConfirm('Clear logs?\n\nThis will permanently delete the logs for the current view.')
          )
    );

    if (!ok) return;

    const r = await fetch(url, {
      method:'DELETE',
      credentials:'same-origin'
    });

    if (!r.ok){
      pageToast('Clear failed', 'error');
      return;
    }

    getLogs();
    window.dispatchEvent(new CustomEvent('logs:cleared'));
  }



  function dlBlob(name, data, type){
    const b = new Blob([data], {type});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(b); a.download = name; a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href), 400);
  }

  async function downloadCSV(){
    const url = buildURL(); if (!url) return;
    const r = await fetch(url, { credentials:'same-origin' });
    const j = await r.json().catch(()=>({}));
    const rows = j.logs || j || [];
    const csv = [
      'time,level,source,message',
      ...rows.map(x=>{
        const ts  = (x.ts || x.time || x.timestamp || '');
        const lvl = (x.kind || x.level || (x.action?'action':'info')).toUpperCase();
        const msg = panelTimeText(redactSecrets(
          (x.msg || x.message || x.text ||
            (x.action ? (x.details?`${x.action} • ${x.details}`:x.action) : (x.details||x.raw||'')))
          )).replace(/\n/g,' ').replace(/"/g,'""');

        const srcCfg = SOURCES[state.source] || SOURCES.app;
        return `"${x.time_display || fmtTsDisplay(ts)}","${lvl}","${state.source==='app' ? (SERVICE_NAMES[x.source] || srcCfg.label) : srcCfg.label}","${msg}"`;
      })
    ].join('\n');
    dlBlob(`${state.source}_logs.csv`, csv, 'text/csv;charset=utf-8;');
    window.dispatchEvent(new CustomEvent('logs:exported', { detail:{ fmt:'CSV' } }));
  }

  async function downloadNDJSON(){
    const url = buildURL(); if (!url) return;
    const r = await fetch(url, { credentials:'same-origin' });
    const j = await r.json().catch(()=>({}));
    const rows = j.logs || j || [];
    dlBlob(`${state.source}_logs.ndjson`, (Array.isArray(rows)?rows:[]).map(o=>JSON.stringify(o)).join('\n'), 'application/x-ndjson');
    window.dispatchEvent(new CustomEvent('logs:exported', { detail:{ fmt:'NDJSON' } }));
  }

    async function loadIfaces(){
    const sel = document.getElementById('iface-select');
    if (!sel) return;

    sel.innerHTML = '';

    if (state.ifaceScope === 'node') {
      const nid = state.nodeId || document.getElementById('node-select')?.value || '';
      if (!nid) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = 'Select a node first';
        sel.appendChild(opt);
        state.ifaceId = '';
        return;
      }
    }

    let url = '/api/get-interfaces';
    if (state.ifaceScope === 'node') {
      const nid = state.nodeId || document.getElementById('node-select')?.value || '';
      if (!nid) return;
      url = `/api/nodes/${encodeURIComponent(nid)}/interfaces`;
    }

    const r = await fetch(url, { credentials:'same-origin', cache:'no-store' });
    const j = await r.json().catch(()=>({ interfaces: [] }));
    const arr = Array.isArray(j.interfaces) ? j.interfaces : [];

    sel.innerHTML = '';

    arr.forEach(it => {
      const o = document.createElement('option');
      o.value = (state.ifaceScope === 'node') ? (it.name || '') : (it.id ?? '');
      o.textContent = it.name || it.id || '';
      sel.appendChild(o);
    });

    if (state.ifaceId && arr.some(it =>
      (state.ifaceScope === 'node' ? it.name : String(it.id)) == state.ifaceId
    )) {
      sel.value = state.ifaceId;
    } else if (arr[0]) {
      sel.value = (state.ifaceScope === 'node')
        ? (arr[0].name || '')
        : (arr[0].id ?? '');
    }

    state.ifaceId = sel.value || '';
    persistState();
  }


  async function loadNodes(){
  const sel = document.getElementById('node-select');
  if (!sel) return;
  sel.innerHTML = '';
  try {

    let r = await fetch('/api/nodes', { credentials:'same-origin', cache:'no-store' });
    let j = await r.json();
    let rows = Array.isArray(j.nodes) ? j.nodes : [];

    await Promise.all(rows.map(async n => {
      try { await fetch(`/api/nodes/${encodeURIComponent(n.id)}/health`, { credentials:'same-origin', cache:'no-store' }); }
      catch {}
    }));

    r = await fetch('/api/nodes', { credentials:'same-origin', cache:'no-store' });
    j = await r.json();
    rows = Array.isArray(j.nodes) ? j.nodes : [];

    sel.innerHTML = '';
    rows.forEach(n => {
      const o = document.createElement('option');
      o.value = n.id;
      o.dataset.online = n.online ? '1' : '0';
      o.textContent = `${n.name}${n.online ? ' • online' : ' • offline'}`;
      sel.appendChild(o);
    });

    if (!state.nodeId && rows[0]) state.nodeId = String(rows[0].id);
    if (state.nodeId) sel.value = state.nodeId;
  } catch {}
}


    function sourceTab(src){
    state.source = src;
    const cfg = SOURCES[src] || SOURCES.app;

    $$('#log-tabs .tab').forEach(b =>
      b.classList.toggle('active', b.dataset.source === src)
    );

    const servicePicker = $('#app-service-picker');
    if (servicePicker) servicePicker.style.display = src === 'app' ? '' : 'none';
    const picker = $('#iface-picker');
    if (picker) picker.style.display = (src === 'iface') ? 'flex' : 'none';

    const chip = $('#source-chip');
    if (chip) chip.textContent = cfg.label;
    const sourceStat = $('#log-stat-source');
    if (sourceStat) sourceStat.textContent = cfg.label;

    getLogs();
    persistState();
  }


  async function loadSettings(){
    const r = await fetch('/api/logs/settings', { credentials:'same-origin' });
    const j = await r.json().catch(()=>({}));

    state.settings = j || {};
    const setChecked = (sel, val) => { const el=$(sel); if (el) el.checked = !!val; };
    const setValue   = (sel, val) => { const el=$(sel); if (el) el.value = val; };

    setChecked('#s-enabled',   j.enabled);
    setChecked('#s-persist',   j.persist);
    setChecked('#s-mute-save', j.mute_save);
    setValue('#s-keep-lines',  j.keep_last_lines ?? '');

    const src = j.sources || {};
    const tgApp   = (src.tg_app ?? src.telegram ?? true);
    const tgAdmin = (src.tg_admin ?? src.telegram ?? true);

    setChecked('#s-app',      src.app    ?? true);
    setChecked('#s-tg-app',   tgApp);
    setChecked('#s-tg-admin', tgAdmin);
    setChecked('#s-iface',    src.iface  ?? true);
  }

  async function saveSettings(){
    const getChecked = sel => !!($(sel) && $(sel).checked);
    const payload = {
      enabled:         getChecked('#s-enabled'),
      persist:         getChecked('#s-persist'),
      mute_save:       getChecked('#s-mute-save'),
      keep_last_lines: Number(($('#s-keep-lines')?.value || 0)) || 0,
      sources: {
        app:      getChecked('#s-app'),
        tg_app:   getChecked('#s-tg-app'),
        tg_admin: getChecked('#s-tg-admin'),
        telegram: (getChecked('#s-tg-app') || getChecked('#s-tg-admin')),
        iface:    getChecked('#s-iface')
      }
    };

    const r = await fetch('/api/logs/settings', {
      method:'POST',
      headers:{ 'Content-Type':'application/json' },
      credentials:'same-origin',
      body: JSON.stringify(payload)
    });

    if (!r.ok) { pageToast('Failed to save settings', 'error', true); return; }

    state.settings = payload;
    pageToast('Settings saved', 'success');
    getLogs();
    window.dispatchEvent(new CustomEvent('logs:saved'));
  }

  function bindCard(onId, cardId, inputs){
    const on = document.getElementById(onId);
    const card = document.getElementById(cardId);
    const setState = () => {
      const enabled = !!on?.checked;
      card?.classList.toggle('is-off', !enabled);
      inputs.forEach(id => {
        const el = document.getElementById(id);
        if (el) el.disabled = !enabled;
      });
    };
    on?.addEventListener('change', setState);
    setState();
  }

  function retentionToggle(){
    bindCard('ret-app-on','ret-card-app',         ['ret-app-mb','ret-app-days','ret-app-daily']);
    bindCard('ret-tgapp-on','ret-card-tgapp',     ['ret-tgapp-mb','ret-tgapp-days','ret-tgapp-daily']);
    bindCard('ret-tgadmin-on','ret-card-tgadmin', ['ret-tgadmin-mb','ret-tgadmin-days','ret-tgadmin-daily']);
    bindCard('ret-iface-on','ret-card-iface',     ['ret-iface-mb','ret-iface-days','ret-iface-daily']);
  }


async function loadRetention() {
  const r = await fetch('/api/logs/retention', { credentials: 'same-origin' });
  const j = await r.json().catch(() => ({ retention: {} }));
  const R = j.retention || {};

  const set = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.value = (val ?? '');
  };
  const on = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.checked = !!val;
  };
  const en = (o) =>
    !!(Number(o?.max_mb || 0) > 0 ||
       Number(o?.max_age_days || 0) > 0 ||
       !!o?.daily_clear);

  set('ret-app-mb',       R.app?.max_mb);
  set('ret-app-days',     R.app?.max_age_days);
  on('ret-app-daily',     R.app?.daily_clear);
  on('ret-app-on',        en(R.app));

  set('ret-tgapp-mb',     R.tg_app?.max_mb);
  set('ret-tgapp-days',   R.tg_app?.max_age_days);
  on('ret-tgapp-daily',   R.tg_app?.daily_clear);
  on('ret-tgapp-on',      en(R.tg_app));

  set('ret-tgadmin-mb',   R.tg_admin?.max_mb);
  set('ret-tgadmin-days', R.tg_admin?.max_age_days);
  on('ret-tgadmin-daily', R.tg_admin?.daily_clear);
  on('ret-tgadmin-on',    en(R.tg_admin));

  set('ret-iface-mb',     R.iface?.max_mb);
  set('ret-iface-days',   R.iface?.max_age_days);
  on('ret-iface-daily',   R.iface?.daily_clear);
  on('ret-iface-on',      en(R.iface));

  const setLast = (id, key) => {
    const el = document.getElementById(id);
    if (!el) return;
    const src = R[key] || {};
    const ts  = src.last_cleared_utc || '';
    el.textContent = humanIso(ts);   
    el.title = ts || 'Never cleared';   
  };

  setLast('ret-app-last',     'app');
  setLast('ret-tgapp-last',   'tg_app');
  setLast('ret-tgadmin-last', 'tg_admin');
  setLast('ret-iface-last',   'iface');
}


  async function saveRetention(){
    const v  = id => document.getElementById(id)?.value || '';
    const on = id => !!document.getElementById(id)?.checked;

    const pack = (base) => {
      const enabled = on(base+'-on');
      return enabled ? {
        max_mb: +v(base+'-mb')||0,
        max_age_days: +v(base+'-days')||0,
        daily_clear: on(base+'-daily')
      } : { max_mb:0, max_age_days:0, daily_clear:false };
    };

    const payload = {
      retention: {
        app:      pack('ret-app'),
        tg_app:   pack('ret-tgapp'),
        tg_admin: pack('ret-tgadmin'),
        iface:    pack('ret-iface')
      }
    };

    const r = await fetch('/api/logs/retention', {
      method:'POST', headers:{'Content-Type':'application/json'}, credentials:'same-origin',
      body: JSON.stringify(payload)
    });
    if (!r.ok) return pageToast('Failed to save retention', 'error', true);
    pageToast('Retention saved', 'success');
  }

  async function runBackup(source){
    const url = new URL('/api/logs/backup', location.origin);
    url.searchParams.set('source', source);
    const a = document.createElement('a');
    a.href = url.toString(); a.download = ''; a.click();
  }

  async function startAuto(){
  stopAuto();
  state.auto = true;
  await getLogs();                       
  state.timer = setInterval(getLogs, 4000);
}
function stopAuto(){
  state.auto = false;
  refreshStatus('Manual refresh');
  if (state.timer){
    clearInterval(state.timer);
    state.timer = null;
  }
  persistState();
}


  window.addEventListener('logs:applied',   () => pageToast('Filters applied',   'success'));
  window.addEventListener('logs:cleared',   () => pageToast('Logs cleared', 'success'));
  window.addEventListener('logs:exported',  (e) => pageToast(`Exported ${e.detail?.fmt || ''}`, 'success'));

  $('#top-tabs')?.addEventListener('click', e=>{
    const b = e.target instanceof HTMLButtonElement ? e.target : e.target.closest('button.top-tab');
    if (!b || !b.dataset.pane) return;
    setPane(b.dataset.pane);
  });

  $('#log-tabs')?.addEventListener('click', e=>{
    const btn = e.target instanceof HTMLButtonElement ? e.target : e.target.closest('button.tab');
    if (!btn || !btn.classList.contains('tab')) return;
    sourceTab(btn.dataset.source);
  });

    $('#iface-select')?.addEventListener('change', ()=>{
    state.ifaceId = $('#iface-select').value; getLogs(); persistState();
  });

  $('#refresh')?.addEventListener('click', getLogs);
  $('#clear')?.addEventListener('click', clearLogs);

  const exportBtn  = document.getElementById('logs-export-btn');
  const exportMenu = document.getElementById('logs-export-menu');

  if (exportBtn && exportMenu) {
    exportBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      const hidden = exportMenu.hasAttribute('hidden');
      if (hidden) {
        exportMenu.removeAttribute('hidden');
        exportBtn.setAttribute('aria-expanded', 'true');
      } else {
        exportMenu.setAttribute('hidden', '');
        exportBtn.setAttribute('aria-expanded', 'false');
      }
    });

    exportMenu.addEventListener('click', (e) => {
      const item = e.target.closest('button[data-format]');
      if (!item) return;
      const fmt = item.dataset.format;
      exportMenu.setAttribute('hidden', '');
      exportBtn.setAttribute('aria-expanded', 'false');

      if (fmt === 'csv') {
        downloadCSV();
      } else if (fmt === 'ndjson') {
        downloadNDJSON();
      }
    });

    document.addEventListener('click', (e) => {
      if (!exportMenu.contains(e.target) && e.target !== exportBtn) {
        exportMenu.setAttribute('hidden', '');
        exportBtn.setAttribute('aria-expanded', 'false');
      }
    });
  }

  $('#auto-refresh')?.addEventListener('change', e=>{ if (e.target.checked) startAuto(); else stopAuto(); });
  $('#settings-save')?.addEventListener('click', saveSettings);

  document.getElementById('ret-save')?.addEventListener('click', saveRetention);
  document.getElementById('bk-app')?.addEventListener('click',   ()=>runBackup('app'));
  document.getElementById('bk-tg')?.addEventListener('click',    ()=>runBackup('telegram'));
  document.getElementById('bk-admin')?.addEventListener('click', ()=>runBackup('admin'));
  document.getElementById('bk-iface')?.addEventListener('click', ()=>runBackup('iface'));

  document.addEventListener('DOMContentLoaded', () => {
  const scopeSel = document.getElementById('iface-scope');
  const nodeSel  = document.getElementById('node-select');
  const nodeLbl  = document.getElementById('node-select-label');
  if (scopeSel) scopeSel.value = state.ifaceScope || 'local';
  if (nodeSel  && state.nodeId) nodeSel.value = state.nodeId || '';

function scopeUI(){
  const nodeMode = (state.ifaceScope === 'node');
  nodeSel?.toggleAttribute('hidden', !nodeMode);
  nodeLbl?.toggleAttribute('hidden', !nodeMode);
}
scopeUI();

scopeSel?.addEventListener('change', async () => {
  state.ifaceScope = scopeSel.value;
  persistState();
  scopeUI();
  if (state.ifaceScope === 'node') await loadNodes();
  await loadIfaces();
  getLogs();
});

nodeSel?.addEventListener('change', async () => {
  state.nodeId = nodeSel.value || '';
  persistState();
  await loadIfaces();
  getLogs();
});

    const fm = $('#friendly-mode'); if (fm) { fm.checked = !!state.friendly; }
    const lt = $('#local-time');    if (lt) { lt.checked = true; lt.disabled = true; }
    const auto = $('#auto-refresh');
    if (auto) {
      auto.checked = !!state.auto;
      if (state.auto) startAuto();        
    }

    const applyTimeHdr = () => {
      const timezone=panelTimezone();
      const label=$('#logs-panel-timezone');if(label)label.textContent=timezone;
      const streamLabel=$('#logs-timezone-label');if(streamLabel)streamLabel.textContent=timezone;
    };
    applyTimeHdr();

    fm?.addEventListener('change', async () => {
  state.friendly = Boolean(
    fm.checked
  );

  persistState();

  try {
    localStorage.setItem(
      'logs_friendly',
      JSON.stringify(
        state.friendly
      )
    );
  } catch {}

  await getLogs();
});

window.addEventListener('wgpanel:timezone-change',async()=>{state.localTime=true;applyTimeHdr();await getLogs()});

    const toggle = $('#filters-toggle');
    const adv = document.querySelector('.filters-advanced');
    toggle?.addEventListener('click', () => {
      const open = !adv?.hasAttribute('hidden');
      if (open) {
        adv?.setAttribute('hidden', '');
        toggle.setAttribute('aria-expanded', 'false');
        toggle.querySelector('.caret')?.classList.remove('fa-chevron-up');
        toggle.querySelector('.caret')?.classList.add('fa-chevron-down');
      } else {
        adv?.removeAttribute('hidden');
        toggle.setAttribute('aria-expanded', 'true');
        toggle.querySelector('.caret')?.classList.remove('fa-chevron-down');
        toggle.querySelector('.caret')?.classList.add('fa-chevron-up');
      }
    });
  });

  function debounce(fn, ms=250){ let t; return (...a)=>{ clearTimeout(t); t=setTimeout(()=>fn(...a), ms); }; }
  const instantApply = debounce(() => getLogs(), 250);
  function bindFilters(){
    $('#q')?.addEventListener('input', instantApply);
    $('#level')?.addEventListener('change', getLogs);
    $('#limit')?.addEventListener('change', getLogs);
    $('#log-order')?.addEventListener('change', getLogs);
    $('#from')?.addEventListener('change', getLogs);
    $('#to')?.addEventListener('change', getLogs);
    $('#iface-select')?.addEventListener('change', (e)=>{ state.ifaceId = e.target.value || ''; getLogs(); });
  }

  (async function init(){
  try {

    await Promise.all([
      loadSettings(),
      loadIfaces(),
      loadRetention()
    ]);
    retentionToggle();

    if (state.ifaceScope === 'node') {
      await loadNodes();
      await loadIfaces();
    }

    bindFilters();

    if (deepLink.level && $('#level')) $('#level').value = deepLink.level;
    if (deepLink.query && $('#q')) $('#q').value = deepLink.query;

    setPane('view');
    $('#app-service')?.addEventListener('change',getLogs);
    sourceTab(state.source || 'app');

  } catch (err) {
    console.error('Failed to init logs page', err);
  }
})();

})();

// Nova-only filter menus. The real select remains the single source of truth for
// existing filters; selecting an option dispatches exactly one native change.
(() => {
  const root=document.querySelector('.logs-page.nova-activity');
  if(!root) return;
  const html=document.documentElement;
  const ids=['app-service','level','limit','log-order'];
  const labels={'app-service':'Application service',level:'Severity level',limit:'Result limit','log-order':'Event order'};
  const widgets=[]; let active=null;
  const menu=document.createElement('div');menu.id='nova-log-select-menu';menu.className='nova-log-select-menu';menu.hidden=true;menu.setAttribute('role','listbox');document.body.append(menu);
  function sync(w){w.text.textContent=w.select.selectedOptions[0]?.textContent?.trim()||'Choose an option';w.button.disabled=w.select.disabled;}
  function close(focus=false){if(!active)return;const w=active;active=null;menu.hidden=true;menu.replaceChildren();w.button.setAttribute('aria-expanded','false');w.button.removeAttribute('aria-activedescendant');if(focus)w.button.focus();}
  function place(){if(!active)return;const r=active.button.getBoundingClientRect();if(r.bottom<0||r.top>innerHeight){close();return;}const width=Math.min(Math.max(180,r.width),innerWidth-16);menu.style.width=width+'px';menu.style.left=Math.max(8,Math.min(r.left,innerWidth-width-8))+'px';menu.style.maxHeight=Math.min(300,Math.max(100,Math.max(innerHeight-r.bottom-14,r.top-14)))+'px';const h=menu.getBoundingClientRect().height;menu.style.top=(innerHeight-r.bottom-8>=h||r.top<h+8?Math.min(r.bottom+5,Math.max(8,innerHeight-h-8)):Math.max(8,r.top-h-5))+'px';}
  function highlight(index){if(!active)return;const opts=[...menu.children];if(!opts.length)return;active.index=(index+opts.length)%opts.length;for(const [i,opt] of opts.entries())opt.classList.toggle('is-active',i===active.index);const option=opts[active.index];active.button.setAttribute('aria-activedescendant',option.id);if(option.offsetTop<menu.scrollTop)menu.scrollTop=option.offsetTop;else if(option.offsetTop+option.offsetHeight>menu.scrollTop+menu.clientHeight)menu.scrollTop=option.offsetTop+option.offsetHeight-menu.clientHeight;}
  function choose(index){if(!active)return;const w=active, option=w.options[index];if(option){const changed=w.select.value!==option.value;w.select.value=option.value;sync(w);close(true);if(changed)w.select.dispatchEvent(new Event('change',{bubbles:true}));}}
  function open(w){if(html.dataset.layout!=='nova'||w.select.disabled)return;if(active===w){close();return;}close();sync(w);w.options=[...w.select.options].filter(o=>!o.disabled&&!o.hidden&&!o.parentElement?.disabled);if(!w.options.length)return;active=w;menu.setAttribute('aria-label',labels[w.select.id]);for(const [index,opt] of w.options.entries()){const row=document.createElement('div');row.id='nova-log-option-'+index;row.setAttribute('role','option');row.setAttribute('aria-selected',String(opt.value===w.select.value));const label=document.createElement('span');label.textContent=opt.textContent.trim();const tick=document.createElement('i');tick.className='fas fa-check';tick.setAttribute('aria-hidden','true');row.append(label,tick);row.addEventListener('pointermove',()=>highlight(index));row.addEventListener('mousedown',e=>e.preventDefault());row.addEventListener('click',()=>choose(index));menu.append(row);}menu.hidden=false;w.button.setAttribute('aria-expanded','true');place();highlight(Math.max(0,w.options.findIndex(o=>o.value===w.select.value)));}
  for(const id of ids){const select=document.getElementById(id);if(!select)continue;const button=document.createElement('button');button.type='button';button.className='nova-log-select-trigger';button.setAttribute('role','combobox');button.setAttribute('aria-label',labels[id]);button.setAttribute('aria-haspopup','listbox');button.setAttribute('aria-controls',menu.id);button.setAttribute('aria-expanded','false');const text=document.createElement('span');const caret=document.createElement('i');caret.className='fas fa-chevron-down';caret.setAttribute('aria-hidden','true');button.append(text,caret);select.after(button);select.classList.add('nova-log-native-select');const w={select,button,text};widgets.push(w);sync(w);select.addEventListener('change',()=>sync(w));button.addEventListener('focus',()=>sync(w));button.addEventListener('click',()=>open(w));button.addEventListener('keydown',e=>{if(e.key==='Escape'){if(active===w){e.preventDefault();e.stopPropagation();close(true);}return;}if(e.key==='Tab'){close();return;}if(e.key==='ArrowDown'||e.key==='ArrowUp'||e.key==='Home'||e.key==='End'){e.preventDefault();if(active!==w){open(w);return;}highlight(e.key==='Home'?0:e.key==='End'?w.options.length-1:w.index+(e.key==='ArrowDown'?1:-1));return;}if((e.key==='Enter'||e.key===' ')&&active===w){e.preventDefault();choose(w.index);return;}if(active===w&&e.key.length===1&&!e.ctrlKey&&!e.metaKey&&!e.altKey){const i=w.options.findIndex(o=>o.textContent.trim().toLowerCase().startsWith(e.key.toLowerCase()));if(i>=0){e.preventDefault();highlight(i);}}});new MutationObserver(()=>{sync(w);if(active===w)close();}).observe(select,{childList:true,subtree:true,attributes:true,attributeFilter:['disabled','selected','hidden']});}
  function updateLayout(){for(const w of widgets){const nova=html.dataset.layout==='nova';if(nova){w.select.setAttribute('aria-hidden','true');w.select.tabIndex=-1;}else{w.select.removeAttribute('aria-hidden');w.select.removeAttribute('tabindex');}sync(w);}if(html.dataset.layout!=='nova')close();}
  new MutationObserver(updateLayout).observe(html,{attributes:true,attributeFilter:['data-layout']});updateLayout();
  document.addEventListener('pointerdown',e=>{if(active&&!active.button.contains(e.target)&&!menu.contains(e.target))close();});document.addEventListener('focusin',e=>{if(active&&!active.button.contains(e.target)&&!menu.contains(e.target))close();});window.addEventListener('resize',()=>{if(active)place();});document.addEventListener('scroll',e=>{if(active&&e.target!==menu)place();},{capture:true,passive:true});
  // Initial source, level and limit can be set asynchronously by the log controller.
  window.addEventListener('load',()=>widgets.forEach(sync));
  const count=root.querySelector('#log-stat-total');if(count)new MutationObserver(()=>widgets.forEach(sync)).observe(count,{childList:true,characterData:true,subtree:true});
})();
