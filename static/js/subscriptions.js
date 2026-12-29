const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function subToast(msg, type='success', duration=3000){
  if((document.documentElement.dataset.layout==='nova' || document.documentElement.dataset.design==='modern') && window.toast) return window.toast(msg,type,{duration});
  let box=document.getElementById('subx-toast-box');
  if(!box){
    box=document.createElement('div');
    box.id='subx-toast-box';
    box.setAttribute('aria-live','polite');
    box.setAttribute('aria-atomic','false');
    document.body.appendChild(box);
  }

  const normalized = type==='warn' ? 'warning' : (type || 'info');
  const meta = {
    success:{icon:'fa-circle-check', title:'Saved'},
    error:{icon:'fa-circle-xmark', title:'Something went wrong'},
    warning:{icon:'fa-triangle-exclamation', title:'Attention'},
    info:{icon:'fa-circle-info', title:'Information'},
  }[normalized] || {icon:'fa-circle-info', title:'Information'};

  const t=document.createElement('div');
  t.className=`subx-toast ${normalized}`;
  t.setAttribute('role', normalized==='error' ? 'alert' : 'status');
  t.innerHTML=`
    <span class="subx-toast-icon" aria-hidden="true"><i class="fas ${meta.icon}"></i></span>
    <span class="subx-toast-copy">
      <b class="subx-toast-title">${meta.title}</b>
      <span class="subx-toast-message"></span>
    </span>
    <button class="subx-toast-close" type="button" aria-label="Dismiss notification"><i class="fas fa-xmark"></i></button>
    <span class="subx-toast-progress" aria-hidden="true"></span>`;
  t.querySelector('.subx-toast-message').textContent=String(msg ?? '');
  box.appendChild(t);

  let removed=false;
  let raf=0;
  const started=performance.now();
  const ms=Math.max(1400, Number(duration)||3000);
  const progress=t.querySelector('.subx-toast-progress');

  const remove=()=>{
    if(removed) return;
    removed=true;
    cancelAnimationFrame(raf);
    t.classList.add('hiding');
    t.classList.remove('show');
    setTimeout(()=>t.remove(),220);
  };
  t.querySelector('.subx-toast-close')?.addEventListener('click',remove);

  const tick=now=>{
    const pct=Math.max(0,1-(now-started)/ms);
    if(progress) progress.style.transform=`scaleX(${pct})`;
    if(pct>0&&!removed) raf=requestAnimationFrame(tick);
    else remove();
  };

  requestAnimationFrame(()=>{
    t.classList.add('show');
    raf=requestAnimationFrame(tick);
  });
}
const toastOk = m => subToast(m,'success');
const toastBad = m => subToast(m,'error');


function ensureSubActionLoaderStyle(){
  if(document.getElementById('subx-action-loader-style')) return;
  const style=document.createElement('style');
  style.id='subx-action-loader-style';
  style.textContent=`
    .subx-action-loader{
      position:fixed;inset:auto 16px 16px auto;z-index:1200;pointer-events:none;max-width:calc(100vw - 32px);
      display:grid;place-items:center;padding:0;
      background:transparent;
      opacity:0;visibility:hidden;transition:opacity .16s ease,visibility .16s ease;
    }
    .subx-action-loader.show{opacity:1;visibility:visible}
    .subx-action-loader-card{
      width:min(440px,calc(100vw - 32px));
      display:grid;grid-template-columns:48px minmax(0,1fr);gap:16px;align-items:center;
      padding:20px 22px;border-radius:18px;
      border:1px solid rgba(130,151,168,.26);
      background:#101820;color:#d9e1e8;
      box-shadow:0 28px 80px rgba(0,0,0,.52);
    }
    .subx-action-loader-spinner{
      width:42px;height:42px;border-radius:50%;
      border:3px solid rgba(148,163,184,.20);
      border-top-color:#3aa783;
      animation:subxActionSpin .78s linear infinite;
    }
    .subx-action-loader-copy{min-width:0}
    .subx-action-loader-title{font-size:15px;font-weight:800;letter-spacing:.01em;color:#e3e9ee}
    .subx-action-loader-text{margin-top:5px;font-size:12.5px;line-height:1.5;color:#8f9daa}
    html[data-layout=nova] .subx-action-loader-card{background:var(--nv-card);color:var(--nv-text);border-color:var(--nv-line);padding:12px 14px;grid-template-columns:32px minmax(0,1fr);gap:10px} html[data-layout=nova] .subx-action-loader-title{color:var(--nv-text)} html[data-layout=nova] .subx-action-loader-text{color:var(--nv-muted)} html[data-layout=nova] .subx-action-loader-spinner{width:26px;height:26px;border-top-color:var(--nv-accent)} @media(max-width:600px){.subx-action-loader{inset:auto 10px 10px 10px;max-width:none}.subx-action-loader-card{width:100%;box-sizing:border-box}}
    @keyframes subxActionSpin{to{transform:rotate(360deg)}}
    @media (prefers-reduced-motion:reduce){.subx-action-loader-spinner{animation:none}}
  `;
  document.head.appendChild(style);
}

function showSubActionLoader(title, text){
  ensureSubActionLoaderStyle();
  document.getElementById('subx-action-loader')?.remove();
  const overlay=document.createElement('div');
  overlay.id='subx-action-loader';
  overlay.className='subx-action-loader';
  overlay.setAttribute('role','status');
  overlay.setAttribute('aria-live','polite');
  overlay.setAttribute('aria-busy','true');
  overlay.innerHTML=`
    <div class="subx-action-loader-card">
      <span class="subx-action-loader-spinner" aria-hidden="true"></span>
      <div class="subx-action-loader-copy">
        <div class="subx-action-loader-title">${esc(title)}</div>
        <div class="subx-action-loader-text">${esc(text)}</div>
      </div>
    </div>`;
  document.body.appendChild(overlay);
  // The triggering subscription button remains disabled while the request runs.
  setTimeout(()=>{if(overlay.isConnected)overlay.classList.add('show');},350);
  return overlay;
}

function hideSubActionLoader(){
  const overlay=document.getElementById('subx-action-loader');
  document.body.classList.remove('subx-action-running');
  if(!overlay) return;
  overlay.classList.remove('show');
  setTimeout(()=>overlay.remove(),170);
}

function matchBlob(x){
  return [
    x.name, x.label, x.address, x.endpoint, x.allowed_ips, x.dns,
    x.phone_number, x.telegram_id, x.status, x.iface, x.node_name, x.location_label
  ].map(v => String(v || '').toLowerCase()).join(' ');
}
function configMatchBlob(x){
  return [x.name, x.label, x.address, x.endpoint, x.allowed_ips, x.dns, x.phone_number, x.telegram_id, x.status]
    .map(v => String(v || '').toLowerCase()).join(' ');
}
function hiMatch(value, needle){
  const raw = String(value ?? '');
  const q = String(needle || '').trim();
  if(!q) return esc(raw);
  const i = raw.toLowerCase().indexOf(q.toLowerCase());
  if(i < 0) return esc(raw);
  return esc(raw.slice(0,i)) + '<mark>' + esc(raw.slice(i,i+q.length)) + '</mark>' + esc(raw.slice(i+q.length));
}

function subConfirm(opts = {}) {
  if(window.wgConfirm)return window.wgConfirm({title:opts.title||'Confirm action',body:opts.body||'',okText:opts.yesText||'Continue',cancelText:opts.noText||'Cancel',variant:opts.danger?'danger':undefined});
  const {
    title = 'Confirm action',
    body = '',
    yesText = 'Continue',
    noText = 'Cancel',
    danger = false
  } = opts;

  return new Promise(resolve => {
    document.querySelectorAll('.subx-confirm-overlay').forEach(x => x.remove());

    const overlay = document.createElement('div');
    overlay.className = 'subx-confirm-overlay';
    overlay.innerHTML = `
      <div class="subx-confirm-card" role="dialog" aria-modal="true">
        <div class="subx-confirm-icon ${danger ? 'danger' : ''}">
          <i class="fas ${danger ? 'fa-triangle-exclamation' : 'fa-circle-question'}"></i>
        </div>
        <div class="subx-confirm-copy">
          <h3>${esc(title)}</h3>
          <p>${esc(body)}</p>
        </div>
        <div class="subx-confirm-actions">
          <button type="button" class="btn secondary" data-confirm-no>${esc(noText)}</button>
          <button type="button" class="btn ${danger ? 'danger' : ''}" data-confirm-yes>${esc(yesText)}</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    const done = ans => {
      overlay.classList.remove('show');
      setTimeout(() => overlay.remove(), 140);
      resolve(ans);
    };

    overlay.querySelector('[data-confirm-yes]')?.addEventListener('click', () => done(true), {once:true});
    overlay.querySelector('[data-confirm-no]')?.addEventListener('click', () => done(false), {once:true});
    overlay.addEventListener('click', e => {
      if (e.target === overlay) done(false);
    });

    overlay.addEventListener('keydown', e => {
      if (e.key === 'Escape') {
        e.preventDefault();
        done(false);
      }
      if (e.key === 'Enter') {
        e.preventDefault();
        done(true);
      }
    });

    requestAnimationFrame(() => {
      overlay.classList.add('show');
      overlay.querySelector('[data-confirm-yes]')?.focus();
    });
  });
}
const fmtBytes = b => { b=Number(b||0); const u=['B','KiB','MiB','GiB','TiB']; let i=0; while(b>=1024&&i<u.length-1){b/=1024;i++} return `${b.toFixed(i?2:0)} ${u[i]}`; };
function subscriptionDateObject(value) {
  if (typeof window.wgPanelDate === 'function') return window.wgPanelDate(value);
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') {
    const d = new Date(Math.abs(value) < 1e12 ? value * 1000 : value);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  let raw = String(value).trim();
  if (/^\d{10,13}(?:\.\d+)?$/.test(raw)) {
    const n = Number(raw);
    const d = new Date(raw.split('.')[0].length <= 10 ? n * 1000 : n);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?$/.test(raw)) raw = raw.replace(' ', 'T') + 'Z';
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? null : d;
}
function subDate(value, serverDisplay='') {
  if (serverDisplay) return String(serverDisplay);
  if (!value) return 'Not used yet';
  if (typeof window.wgPanelFormatDateTime === 'function') {
    return window.wgPanelFormatDateTime(value, {monthStyle:'short', fallback:String(value)});
  }
  const d = subscriptionDateObject(value);
  if (!d || Number.isNaN(d.getTime())) return String(value);
  return new Intl.DateTimeFormat(undefined, {
    timeZone:String(window.WG_PANEL_TIMEZONE || 'UTC'), year:'numeric', month:'short', day:'2-digit',
    hour:'2-digit', minute:'2-digit', hourCycle:'h23'
  }).format(d);
}
function subscriptionTimeLabel(s) {if (s.unlimited) {return s.first_used_at? `Active since ${subDate(s.first_used_at,s.first_used_at_display)}`: 'Unlimited · not used yet';}return ttlText(s.ttl_seconds);}

function subscriptionTimePresentation(s){
  const unlimited = !!s.unlimited || (!window.RESELLER_PERMISSIONS && !Number(s.limit_bytes || 0));
  const locs = Array.isArray(s.locations) ? s.locations : [];
  const startedAt = s.first_used_at || locs.map(x=>x.first_used_at).filter(Boolean).sort()[0] || null;
  const startedAtDisplay = s.first_used_at_display || locs.map(x=>x.first_used_at_display).filter(Boolean)[0] || '';

  if(unlimited){
    return {
      title: 'Active since',
      value: startedAtDisplay || (startedAt
        ? subDate(startedAt)
        : (s.enabled === false ? 'Not started' : 'Waiting for first use')),
      hint: s.enabled === false ? 'Subscription disabled' : 'No expiry limit',
      top: startedAtDisplay ? `Active since ${startedAtDisplay}` : (startedAt ? `Active since ${subDate(startedAt)}` : (s.enabled === false ? 'Not started' : 'Waiting for first use')),
      percent: 100
    };
  }

  return {
    title: 'Time remaining',
    value: subxTtlText(s.ttl_seconds),
    hint: subxTimeHint(s),
    top: subxTtlText(s.ttl_seconds),
    percent: subxTimePct(s)
  };
}
if(!window.CSS) window.CSS = {}; if(!CSS.escape) CSS.escape = s => String(s).replace(/[^a-zA-Z0-9_-]/g, '\\$&');
const ttlText = sec => {
  if (sec == null) return 'No timer';
  sec = Math.max(0, Number(sec) || 0);
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const parts = [];
  if (d) parts.push(`${d}d`);
  if (h || d) parts.push(`${h}h`);
  parts.push(`${m}m`);
  return `${parts.join(' ')} left`;
};

let NOVA_HAVE_DATA=false, NOVA_SELECTED=null, NOVA_CLIENT=null, NOVA_TAB='overview', NOVA_SORT='default', NOVA_WORKSPACE_KEY='', NOVA_INSPECTOR_KEY='';
let NOVA_VIEW=matchMedia('(max-width:740px)').matches?'cards':'table', NOVA_FILTERS_OPEN=document.body.classList.contains('rp-tenant-page')&&!matchMedia('(max-width:740px)').matches, NOVA_STUDIO_BASELINE='', NOVA_STUDIO_CLOSING=false, NOVA_INITIAL_ERROR=false;
try { const savedView=localStorage.getItem('nova-sub-directory-view'); if(['cards','table'].includes(savedView)) NOVA_VIEW=savedView; } catch(_){}
let MODE='new', SCOPE='all', STATUS_SCOPE='all', SEARCH='', NEW_ITEMS=[], CURRENT_ITEMS=[], SUBS=[], EDIT_ID=null, SUB_SETTINGS=null;
let SUB_STUDIO_TARGET_ID=null, SUB_STUDIO_TARGET_NAME='', SUB_STUDIO_HAS_OVERRIDE=false;
let SUBS_LIVE_TIMER=null, SUBS_LOADING=false, SUBS_LAST_JSON='';
let SUBX_MOBILE_MANAGE_ID = null;
let CURRENT_SELECTED = new Set();
const newInterfaceSelection = new Set();
const newAwgDrafts = new Map();
let pickerRevision = 0;
let activeEditorConfig = '';
let activeClientConfig = '';

function interfaceKey(item) {
  return JSON.stringify([item.scope || 'local', String(item.node_id ?? ''), item.iface || String(item.iface_id ?? '')]);
}
function configKey(item) {
  if (item.pick_kind === 'current') return 'peer:' + item.peer_id;
  if (item.pick_kind !== 'new' && item.link_id != null) return 'link:' + item.link_id;
  return interfaceKey(item);
}
function configProtocol(item) {
  const value = item.network?.protocol || item.protocol;
  if (['amneziawg', 'awg'].includes(value)) return 'AmneziaWG';
  if (['wireguard', 'wg'].includes(value)) return 'WireGuard';
  return 'Configuration';
}
function resetInterfacePicker() {
  pickerRevision++;
  newInterfaceSelection.clear();
  newAwgDrafts.clear();
  CURRENT_SELECTED.clear();
  NEW_ITEMS = [];
  CURRENT_ITEMS = [];
  activeEditorConfig = '';
  $('#nova-interface-panels')?.replaceChildren();
  $('#awg-subscription-fields')?.replaceChildren();
}

let OPEN_SUBSCRIPTION_LOGS_SID = null;
const SUBS_REFRESH_MS = document.documentElement.hasAttribute("data-reseller-workspace") ? 30000 : 15000;
let SUBS_FAILURES = 0;
let SUBS_LAST_SUCCESS = null;
const EXISTING_GROUP_PAGE = 36;
let EXISTING_GROUP_LIMITS = {};
function existingLimitFor(groupKey){ return EXISTING_GROUP_LIMITS[groupKey] || EXISTING_GROUP_PAGE; }
function setLiveState(text, cls=''){
  const bar = $('.subx-livebar');
  const st = $('#subx-live-state');
  if(st) st.textContent = text;
  if(bar) bar.className = 'subx-livebar' + (cls ? ' '+cls : '');
}
function nowClock(value = new Date()){
  try { return new Intl.DateTimeFormat(undefined, {timeZone:String(window.WG_PANEL_TIMEZONE || 'UTC'), hour:'2-digit', minute:'2-digit', second:'2-digit', hourCycle:'h23'}).format(value); }
  catch(_) { return value.toLocaleTimeString(); }
}
function detailsIsOpen(){ return $('#details-modal')?.classList.contains('open'); }
function modalIsOpen(){ return !!document.querySelector('.subscription-menu[open]') || $('#sub-modal')?.classList.contains('open') || $('#sub-settings-modal')?.classList.contains('open'); }

function subxUpdateModalBodyState(){
  const anyOpen = !!document.querySelector(
    '#sub-modal.open, #details-modal.open, #sub-settings-modal.open, #label-edit-modal.open'
  );

  document.body.classList.toggle('subx-modal-open', anyOpen);

  if (anyOpen && window.matchMedia('(max-width: 760px)').matches) {
    document.body.classList.remove('wg-mobile-menu-open');

    const menuButton = document.getElementById('wg-mobile-menu-btn');
    if (menuButton) {
      menuButton.setAttribute('aria-expanded', 'false');
      menuButton.setAttribute('aria-label', 'Open menu');
    }
  }
}
(function setupSubscriptionMobileSidebarGuard(){
  const selectors = [
    '#sub-modal',
    '#details-modal',
    '#sub-settings-modal',
    '#label-edit-modal'
  ];

  function sync(){
    if (!window.matchMedia('(max-width: 760px)').matches) {
      return;
    }

    const open = selectors.some(selector => {
      const el = document.querySelector(selector);
      return el && (
        el.classList.contains('open') ||
        el.getAttribute('aria-hidden') === 'false'
      );
    });

    if (!open) return;

    document.body.classList.remove('wg-mobile-menu-open');

    const menuButton = document.getElementById('wg-mobile-menu-btn');

    if (menuButton) {
      menuButton.setAttribute('aria-expanded', 'false');
      menuButton.setAttribute('aria-label', 'Open menu');
    }
  }

  function init(){
    const targets = selectors
      .map(selector => document.querySelector(selector))
      .filter(Boolean);

    if (!targets.length) return;

    targets.forEach(target => {
      new MutationObserver(sync).observe(target, {
        attributes: true,
        attributeFilter: ['class', 'aria-hidden', 'hidden']
      });
    });

    sync();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init, {once:true});
  } else {
    init();
  }
})();

function openModal(){
  document.body.classList.remove('wg-mobile-menu-open');

  $('#sub-modal').classList.add('open');
  $('#sub-modal').setAttribute('aria-hidden','false');
  
  subxUpdateModalBodyState();
}

function closeModal(){
  $('#sub-modal').classList.remove('open');
  $('#sub-modal').setAttribute('aria-hidden','true');
  $('#sub-modal').classList.remove('manage-inbounds-mode');
  EDIT_ID=null;
  pickerRevision++;
  subxUpdateModalBodyState();
}

function openDetails(){
  document.body.classList.remove('wg-mobile-menu-open');

  $('#details-modal').classList.add('open');
  $('#details-modal').setAttribute('aria-hidden','false');
  subxUpdateModalBodyState();
}

function closeDetails(){
  $('#details-modal').classList.remove('open');
  $('#details-modal').setAttribute('aria-hidden','true');
  subxUpdateModalBodyState();
}

function openSettings(){
  const modal = $('#sub-settings-modal');
  if (!modal) return;

  if ((novaSubActive() || window.matchMedia('(max-width: 820px)').matches) && modal.parentElement !== document.body) {
    document.body.appendChild(modal);
  }

  document.body.classList.remove('wg-mobile-menu-open');
  document.body.classList.add('mobile-sub-studio-open');

  document.getElementById('wg-mobile-menu-btn')?.setAttribute('aria-expanded','false');

  modal.classList.add('open');
  modal.setAttribute('aria-hidden','false');
  NOVA_STUDIO_BASELINE=novaStudioSnapshot();
  subxUpdateModalBodyState();
}

function closeSettings(){
  const modal = $('#sub-settings-modal');
  if (!modal) return;
  modal.classList.remove('open');
  modal.setAttribute('aria-hidden','true');
  document.body.classList.remove('mobile-sub-studio-open');
  subxUpdateModalBodyState();
}

async function loadSubscriptionSettings(sid=null){
  SUB_STUDIO_TARGET_ID = sid == null ? null : Number(sid);
  const endpoint = SUB_STUDIO_TARGET_ID
    ? `/api/subscriptions/${SUB_STUDIO_TARGET_ID}/portal-settings`
    : '/api/subscriptions/settings';
  const r = await fetch(endpoint, {credentials:'same-origin', cache:'no-store', signal:AbortSignal.timeout(15000)});
  const j = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(j.detail || j.message || j.error || 'Could not load template settings.');
  if(SUB_STUDIO_TARGET_ID){
    SUB_STUDIO_TARGET_NAME = j.subscription_name || (SUBS.find(x=>Number(x.id)===SUB_STUDIO_TARGET_ID)?.name || `Client #${SUB_STUDIO_TARGET_ID}`);
    SUB_STUDIO_HAS_OVERRIDE = !!j.has_override;
    SUB_SETTINGS = j.settings || j.global_settings || {};
  }else{
    SUB_STUDIO_TARGET_NAME = '';
    SUB_STUDIO_HAS_OVERRIDE = false;
    SUB_SETTINGS = j || {};
  }
  applySettingsToForm();
  updateStudioTargetUI();
  return SUB_SETTINGS;
}

function updateStudioTargetUI(){
  const actions=document.querySelector('#sub-settings-modal .studio8-head-actions');
  if(!actions) return;
  let box=document.getElementById('studio-template-target');
  if(!box){
    box=document.createElement('div');
    box.id='studio-template-target';
    box.className='studio-template-target';
    actions.prepend(box);
  }
  if(SUB_STUDIO_TARGET_ID){
    box.innerHTML=`<span class="studio-template-target-badge"><i class="fas fa-user"></i><span><small>Editing template for</small><b>${esc(SUB_STUDIO_TARGET_NAME)}</b></span></span><button type="button" id="studio-use-global" class="studio-template-inherit" ${SUB_STUDIO_HAS_OVERRIDE?'':'disabled'} title="Remove this client override and inherit the global template"><i class="fas fa-rotate-left"></i><span>${SUB_STUDIO_HAS_OVERRIDE?'Use global':'Using global'}</span></button>`;
    document.getElementById('studio-use-global')?.addEventListener('click',async()=>{
      if(!SUB_STUDIO_TARGET_ID || !SUB_STUDIO_HAS_OVERRIDE) return;
      try{
        const r=await fetch(`/api/subscriptions/${SUB_STUDIO_TARGET_ID}/portal-settings`,{method:'DELETE',headers:csrfHeaders(true),credentials:'same-origin',cache:'no-store'});
        const j=await r.json().catch(()=>({}));
        if(!r.ok) throw new Error(j.detail||j.message||j.error||'Could not remove client template override.');
        SUB_STUDIO_HAS_OVERRIDE=false;
        SUB_SETTINGS=j.settings||{};
        window.SubscriptionStudio?.apply?.(SUB_SETTINGS);
        applySettingsToForm();
        updateStudioTargetUI();
        toastOk('This client now inherits the global subscription template.');
      }catch(err){toastBad(err.message||String(err));}
    });
  }else{
    box.innerHTML='<span class="studio-template-target-badge global"><i class="fas fa-earth-europe"></i><span><small>Editing</small><b>Global default template</b></span></span>';
  }
}

async function openClientTemplateStudio(sid){
  try{
    await loadSubscriptionSettings(sid);
    openSettings();
  }catch(err){toastBad(err.message||String(err));}
}
function applySettingsToForm(){
  const s = SUB_SETTINGS || {layout:'aurora', support:{}};
  const layout = s.layout || 'aurora';
  const radio = document.querySelector(`input[name="sub-layout"][value="${layout}"]`);
  if(radio) radio.checked = true;
  const sup = s.support || {};
  ['telegram','whatsapp','phone','email','website','instagram'].forEach(k=>{
    const el = document.getElementById('sup-'+k);
    if(el) el.value = sup[k] || '';
  });
  updateLayoutPreview(layout);
}
function collectSettingsForm(){
  const layout = document.querySelector('input[name="sub-layout"]:checked')?.value || 'aurora';
  return {
    layout,
    support: {
      telegram: $('#sup-telegram')?.value || '',
      whatsapp: $('#sup-whatsapp')?.value || '',
      phone: $('#sup-phone')?.value || '',
      email: $('#sup-email')?.value || '',
      website: $('#sup-website')?.value || '',
      instagram: $('#sup-instagram')?.value || ''
    }
  };
}
function updateLayoutPreview(layout){
  const p = $('#layout-preview');
  if(!p) return;
  p.className = 'preview-card layout-' + (layout || 'aurora');
}
async function saveSubscriptionSettings(){
  const body = window.SubscriptionStudio?.collect?.()
    || collectSettingsForm();

  const endpoint = SUB_STUDIO_TARGET_ID
    ? `/api/subscriptions/${SUB_STUDIO_TARGET_ID}/portal-settings`
    : '/api/subscriptions/settings';

  const r = await fetch(endpoint, {
    method:'POST', headers:csrfHeaders(true), credentials:'same-origin', cache:'no-store', signal:AbortSignal.timeout(15000), body:JSON.stringify(body)
  });
  const j = await r.json().catch(()=>({}));
  if(!r.ok){ toastBad(j.detail || j.message || j.error || 'Settings save failed.'); return; }

  let saved = SUB_STUDIO_TARGET_ID ? (j.settings || null) : (j.settings || null);
  try{
    const verify=await fetch(endpoint,{credentials:'same-origin',cache:'no-store'});
    if(verify.ok){
      const v=await verify.json();
      saved=SUB_STUDIO_TARGET_ID ? (v.settings||saved) : v;
      if(SUB_STUDIO_TARGET_ID){SUB_STUDIO_HAS_OVERRIDE=!!v.has_override;SUB_STUDIO_TARGET_NAME=v.subscription_name||SUB_STUDIO_TARGET_NAME;}
    }
  }catch(_){}

  SUB_SETTINGS=saved||body;


  window.SubscriptionStudio?.apply?.(SUB_SETTINGS);
  updateStudioTargetUI();

  const expected=String(body.layout||'aurora');
  const persisted=String((SUB_SETTINGS||{}).layout||expected);
  if(persisted!==expected){toastBad(`The server returned “${persisted}” after saving “${expected}”. app.py is still using old layout validation.`);return;}

  const layoutNames={ps5:'PS5',mac:'macOS',app:'Desktop app',compact:'Compact',minimal:'Minimal',showcase:'Showcase',aurora:'PS5',cards:'macOS',console:'Desktop app',split:'Showcase',profile:'Showcase',executive:'macOS',flow:'Minimal'};
  toastOk(SUB_STUDIO_TARGET_ID
    ? `${SUB_STUDIO_TARGET_NAME} template saved · ${layoutNames[persisted]||persisted}`
    : `Global template saved · ${layoutNames[persisted]||persisted}`);
  closeSettings();
}


async function loadPickers({includePeers = true} = {}){
  const revision = ++pickerRevision;
  const [lr, cr] = await Promise.all([
    fetch('/api/subscriptions/locations',{credentials:'same-origin'}),
    includePeers ? fetch('/api/subscriptions/inbounds_catalog',{credentials:'same-origin'}) : null
  ]);
  if (revision !== pickerRevision) return;
  if (!lr.ok || (cr && !cr.ok)) throw Error('Could not load configuration sources.');
  const [lj, cj] = await Promise.all([lr.json(), cr ? cr.json() : {}]);
  if (revision !== pickerRevision) return;
  NEW_ITEMS = [];
  for(const l of (lj.local||[])) NEW_ITEMS.push({...l, pick_kind:'new'});
  for(const n of (lj.nodes||[])) for(const it of (n.interfaces||[])) NEW_ITEMS.push({...it, pick_kind:'new', node_online:n.online});
  const catalog = new Map(NEW_ITEMS.map(x => [interfaceKey(x), x]));
  CURRENT_ITEMS = (cj.inbounds || []).map((x, idx) => ({
    ...catalog.get(interfaceKey(x)), ...x, pick_kind:'current', __idx:idx
  }));
  renderPicker();
  refreshSubscriptionInternalNetworks();
}

function sourceItems(){
  const q = SEARCH.trim().toLowerCase();
  return (MODE==='new'?NEW_ITEMS:CURRENT_ITEMS).filter(x=>{
    if(!(SCOPE==='all'||x.scope===SCOPE)) return false;
    if(!q) return true;
    const blob = [
      x.name, x.label, x.location_label, x.node_name, x.iface, x.address,
      x.endpoint, x.allowed_ips, x.dns, x.status, x.listen_port, x.scope,
      x.phone_number, x.telegram_id, x.protocol, x.protocol==='amneziawg'?'AWG':'WG'
    ].map(v => String(v||'').toLowerCase()).join(' ');
    return blob.includes(q);
  });
}
function selectedItems(){
  if (MODE === 'current') return CURRENT_ITEMS.filter(x => CURRENT_SELECTED.has(String(x.peer_id)));
  return NEW_ITEMS.filter(x => newInterfaceSelection.has(interfaceKey(x)));
}

function groupKey(x){
  const node = x.scope === 'node' ? (x.node_name || x.location || x.label || `Node ${x.node_id || ''}`) : 'Local server';
  const iface = x.iface || 'Interface';
  return `${x.scope}|${node}|${iface}|${x.node_id ?? ''}`;
}
function groupTitle(parts){
  const [scope, node, iface] = parts;
  const source = scope === 'node' ? (node || 'Node server') : 'Local server';
  return `${esc(source)} · ${esc(iface || 'Interface')}`;
}
function groupIcon(parts){
  return parts[0] === 'node' ? 'fa-server' : 'fa-house-signal';
}
function groupSourceLabel(parts){
  return parts[0] === 'node' ? 'Node' : 'Local';
}
function itemTitle(x){
  if(MODE === 'new') return `Create on ${esc(x.iface || x.label || 'interface')}`;
  return `${esc(x.name || 'Unnamed config')}`;
}
function itemSub(x){
  if (MODE === 'new') {
    const source =
      x.scope === 'node'
        ? 'Node interface'
        : 'Local interface';

    const network =
      x.server_cidr ||
      x.interface_address ||
      'network unavailable';

    return `${source} · ${esc(network)}${
      x.listen_port
        ? ' · port ' + esc(x.listen_port)
        : ''
    }`;
  }

  return `${esc(x.address || 'no address')}${
    x.endpoint
      ? ' · ' + esc(x.endpoint)
      : ''
  }`;
}
function itemTags(x){
  const tags = [`<span class="pick-tag">${x.scope==='node'?'Node':'Local'}</span>`];
  if(MODE==='current'){
    tags.push(`<span class="pick-tag">${esc(x.status||'offline')}</span>`);
    if(x.used_bytes) tags.push(`<span class="pick-tag">${fmtBytes(x.used_bytes)}</span>`);
    if(x.phone_number) tags.push(`<span class="pick-tag">☎ ${esc(x.phone_number)}</span>`);
    if(x.telegram_id) tags.push(`<span class="pick-tag">TG ${esc(x.telegram_id)}</span>`);
    if(x.already_linked) tags.push(`<span class="pick-tag">sub #${x.subscription_id}</span>`);
    if(x.allowed_ips) tags.push(`<span class="pick-tag">${esc(x.allowed_ips)}</span>`);
  } else {
    tags.push(`<span class="pick-tag">new peer/config</span>`);
    if(x.scope==='node') tags.push(`<span class="pick-tag">${x.node_online?'online':'offline'}</span>`);
    if(x.listen_port) tags.push(`<span class="pick-tag">port ${esc(x.listen_port)}</span>`);
  }
  return tags.join('');
}
function renderCurrentRow(x, i, key, disabled){
  const contact = [x.phone_number ? `☎ ${x.phone_number}` : '', x.telegram_id ? `TG ${x.telegram_id}` : ''].filter(Boolean).join(' · ') || 'No contact';
  const linkedHere = EDIT_ID && x.subscription_id === EDIT_ID;
  const linkedOther = x.already_linked && !linkedHere;
  const info = linkedHere ? 'Already in this client' : (linkedOther ? `Already in client #${x.subscription_id}` : (x.endpoint || x.allowed_ips || x.dns || 'Ready to use'));
  const state = (x.status || 'offline').toLowerCase();
  const disabledText = linkedOther ? 'This config belongs to another client' : '';
  return `<label class="subx-existing-row ${disabled?'disabled':''}" title="${esc([x.name,x.address,contact,info].filter(Boolean).join(' · '))}">
    <input id="pick-${i}" type="checkbox" value="${i}" ${disabled?'disabled':''} data-group="${esc(key)}">
    <span class="existing-main">
      <span class="existing-name">
        <i class="fas ${x.scope==='node'?'fa-server':'fa-house-signal'}"></i>
        <b>${esc(x.name || 'Unnamed config')}</b>
        ${linkedHere ? '<em class="existing-chip current">Already here</em>' : ''}
        ${linkedOther ? '<em class="existing-chip locked">Used elsewhere</em>' : ''}
      </span>
      <span class="existing-meta">
        <span><i class="fas fa-network-wired"></i> ${esc(x.iface || 'interface')}</span>
        <span><i class="fas fa-location-crosshairs"></i> ${esc(x.address || 'no IP')}</span>
        <span><i class="fas fa-address-book"></i> ${esc(contact)}</span>
      </span>
    </span>
    <span class="existing-side">
      <span class="cfg-status ${state}">${esc(x.status || 'offline')}</span>
      <span class="existing-usage">${fmtBytes(x.used_bytes || 0)}</span>
      <small>${esc(disabledText || info)}</small>
    </span>
  </label>`;
}


function renderNewInterfaceCard(x, i, key, disabled){
  const isNode = x.scope === 'node';
  const serverName = isNode ? (x.node_name || x.location || x.label || `Node ${x.node_id || ''}`) : 'Local server';
  const online = isNode ? !!x.node_online : true;
  const statusText = isNode ? (online ? 'Node online' : 'Node offline') : 'This panel';
  return `<label class="subx-interface-card ${isNode ? 'node' : 'local'} ${disabled ? 'disabled' : ''} ${x.protocol==='amneziawg'?'is-awg':''}">
    <input id="pick-${i}" type="checkbox" value="${i}" ${newInterfaceSelection.has(interfaceKey(x))?'checked':''} ${disabled?'disabled':''} data-group="${esc(key)}">
    <span class="ifc-check"><i class="fas fa-check"></i></span>
    <span class="ifc-top">
      <span class="ifc-icon"><i class="fas ${isNode ? 'fa-server' : 'fa-house-signal'}"></i></span>
      <span class="ifc-title-wrap">
        <b>${esc(serverName)}</b>
        <small>${esc(isNode ? 'Remote node' : 'Local')}</small>
      </span>
      <em class="ifc-state ${online ? 'ok' : 'warn'}">${esc(statusText)}</em>
    </span>
    <span class="ifc-main">
      <span class="ifc-name"><i class="fas fa-network-wired"></i> ${esc(x.iface || x.label || 'interface')}${x.protocol==='amneziawg'?'<span class="awg-protocol-chip">AWG</span>':''}</span>
      <span class="ifc-meta">
        ${window.WGResellerAssignment?.label(x) ? `<span class="iface-reseller-assignment">${esc(window.WGResellerAssignment.label(x))}</span>` : ''}
        ${x.listen_port ? `<span>Port ${esc(x.listen_port)}</span>` : ''}
        ${x.address ? `<span>${esc(x.address)}</span>` : ''}
        ${x.location_label ? `<span>${esc(x.location_label)}</span>` : ''}
      </span>
    </span>
  </label>`;
}


function currentGroupItems(group){
  return CURRENT_ITEMS
    .map((x, idx) => ({x, idx}))
    .filter(r => groupKey(r.x) === group);
}
function currentMainItems(){
  const q = SEARCH.trim().toLowerCase();
  return CURRENT_ITEMS.map((x, idx) => ({x, idx})).filter(({x}) => {
    if(!(SCOPE==='all'||x.scope===SCOPE)) return false;
    if(!q) return true;
    return matchBlob(x).includes(q);
  });
}
function renderSelectedCurrentTray(){
  const arr = selectedItems();
  if(!arr.length) return '';
  return `<div class="subx-current-selected"><div class="subx-current-selected-head"><b>${arr.length} selected</b><button type="button" class="group-btn ghost" data-current-clear-all>Clear all</button></div><div class="subx-current-chips">${arr.map(x => {
    const idx = x.__idx;
    const src = x.scope === 'node' ? (x.node_name || 'Node') : 'Local';
    return `<span class="subx-current-chip"><input type="checkbox" id="pick-current-${idx}" data-current-hidden="1" value="${idx}" checked hidden><i class="fas fa-file-shield"></i><b>${esc(x.name || 'Unnamed')}</b><small>${esc(src)} · ${esc(x.iface || '')}</small><button type="button" data-current-remove="${esc(x.peer_id)}" aria-label="Remove selected config"><i class="fas fa-times"></i></button></span>`;
  }).join('')}</div></div>`;
}
function sourceKeyFromLocation(x){
  return groupKey({
    scope: x.scope,
    node_name: x.node_name || x.location || x.label,
    node_id: x.node_id,
    iface: x.iface || x.name || x.label
  });
}
function currentSourceEntries(){
  const q = SEARCH.trim().toLowerCase();
  const rowMap = new Map();
  CURRENT_ITEMS.forEach((x, idx) => {
    const key = groupKey(x);
    if(!rowMap.has(key)) rowMap.set(key, []);
    rowMap.get(key).push({x, idx});
  });

  const entries = [];
  const seen = new Set();
  const allSources = [...NEW_ITEMS];

  for(const src of allSources){
    if(!(SCOPE === 'all' || src.scope === SCOPE)) continue;
    const key = sourceKeyFromLocation(src);
    const rows = rowMap.get(key) || [];
    const srcBlob = [src.scope, src.node_name, src.label, src.iface, src.name, src.server_cidr, src.listen_port].map(v => String(v||'').toLowerCase()).join(' ');
    const rowBlob = rows.map(({x}) => configMatchBlob(x)).join(' ');
    if(q && !(srcBlob.includes(q) || rowBlob.includes(q))) continue;
    entries.push([key, rows, src]);
    seen.add(key);
  }

  for(const [key, rows] of rowMap.entries()){
    if(seen.has(key)) continue;
    const sample = rows[0]?.x || {};
    if(!(SCOPE === 'all' || sample.scope === SCOPE)) continue;
    const blob = [sample.scope, sample.node_name, sample.iface, sample.location_label, sample.label, ...rows.map(({x}) => configMatchBlob(x))].map(v => String(v||'').toLowerCase()).join(' ');
    if(q && !blob.includes(q)) continue;
    entries.push([key, rows, sample]);
  }

  return entries.sort((a,b) => {
    const ax = a[2] || {}, bx = b[2] || {};
    return String(ax.scope || '').localeCompare(String(bx.scope || '')) || String(ax.node_name || ax.label || '').localeCompare(String(bx.node_name || bx.label || '')) || String(ax.iface || '').localeCompare(String(bx.iface || ''));
  });
}
function renderCurrentSourceCard(key, rows, source){
  const parts = key.split('|');
  const sample = source || rows[0]?.x || {};
  const selectedCount = rows.filter(r => CURRENT_SELECTED.has(String(r.x.peer_id))).length;
  const isNode = sample.scope === 'node';
  const sourceName = isNode ? (sample.node_name || parts[1] || 'Node') : 'Local server';
  const iface = sample.iface || parts[2] || 'Interface';
  const locked = rows.filter(r => r.x.already_linked && (!EDIT_ID || r.x.subscription_id !== EDIT_ID)).length;
  const hasConfigs = rows.length > 0;
  const port = sample.listen_port ? ` · port ${esc(sample.listen_port)}` : '';
  const q = SEARCH.trim().toLowerCase();
  const matchedRows = q ? rows.filter(r => configMatchBlob(r.x).includes(q)) : rows;
  const initialQ = q && matchedRows.length ? SEARCH.trim() : '';
  const state = hasConfigs ? `${rows.length} config${rows.length===1?'':'s'}${locked ? ` · ${locked} locked` : ''}${port}` : `No existing configs${port}`;
  return `<button type="button" class="subx-current-source-card ${hasConfigs ? '' : 'empty'}" data-current-group="${esc(key)}" data-current-initial-q="${esc(initialQ)}" ${hasConfigs ? '' : 'disabled'}>
    <span class="src-top"><span class="src-icon"><i class="fas ${isNode ? 'fa-server' : 'fa-house-signal'}"></i></span><span><b>${hiMatch(sourceName, SEARCH)}</b><small>${esc(isNode ? 'Remote node' : 'Local server')}</small></span>${selectedCount ? `<em>${selectedCount} selected</em>` : ''}${q && matchedRows.length ? `<span class="src-match">${matchedRows.length} match${matchedRows.length===1?'':'es'}</span>` : ''}</span>
    <span class="src-main"><strong><i class="fas fa-network-wired"></i> ${hiMatch(iface, SEARCH)}</strong><small>${state}</small></span>
    <span class="src-foot"><span>${sample.location_label ? hiMatch(sample.location_label, SEARCH) : (hasConfigs ? 'Open to choose exact config' : 'Nothing to attach here yet')}</span><span>${hasConfigs ? 'Open picker <i class="fas fa-arrow-right"></i>' : 'Empty'}</span></span>
  </button>`;
}
function openCurrentPicker(group, initialSearch = ''){
  const allRows = currentGroupItems(group);
  if(!allRows.length) return;
  document.querySelectorAll('.subx-current-picker-overlay').forEach(x => x.remove());
  const parts = group.split('|');
  const sample = allRows[0].x || {};
  const sourceName = sample.scope === 'node' ? (sample.node_name || parts[1] || 'Node') : 'Local server';
  const iface = sample.iface || parts[2] || 'Interface';
  const overlay = document.createElement('div');
  overlay.className = 'subx-current-picker-overlay';
  overlay.innerHTML = `<div class="subx-current-picker" role="dialog" aria-modal="true">
    <div class="subx-current-picker-head">
      <div><h3><i class="fas fa-file-shield"></i> Choose existing config</h3><p>${esc(sourceName)} · ${esc(iface)} · ${allRows.length} config${allRows.length===1?'':'s'}</p></div>
      <button type="button" class="subx-current-picker-close" aria-label="Close"><i class="fas fa-times"></i></button>
    </div>
    <div class="subx-current-picker-search"><i class="fas fa-search"></i><input class="input" id="current-picker-search" placeholder="Search name, IP, phone, Telegram, endpoint…"></div>
    <div class="subx-current-picker-list" id="current-picker-list"></div>
    <div class="subx-current-picker-actions"><button type="button" class="btn secondary" data-current-select-visible><i class="fas fa-check-double"></i> Select visible</button><button type="button" class="btn secondary" data-current-clear-visible>Clear visible</button><button type="button" class="btn" data-current-done>Done</button></div>
  </div>`;
  document.body.appendChild(overlay);
  const list = overlay.querySelector('#current-picker-list');
  const search = overlay.querySelector('#current-picker-search');
  let q = String(initialSearch || '');
  if(search && q) search.value = q;
  function filteredRows(){
    const needle = q.trim().toLowerCase();
    if(!needle) return allRows;
    return allRows.filter(({x}) => configMatchBlob(x).includes(needle));
  }
  function rowHtml({x, idx}){
    const disabled = x.already_linked && (!EDIT_ID || x.subscription_id !== EDIT_ID);
    const checked = CURRENT_SELECTED.has(String(x.peer_id));
    return `<label class="subx-current-mini-row ${disabled ? 'disabled' : ''}">
      <input type="checkbox" data-current-pick="${idx}" ${checked?'checked':''} ${disabled?'disabled':''}>
      <span class="mini-main"><b>${hiMatch(x.name || 'Unnamed config', q)}</b><small>${hiMatch(x.address || 'no address', q)}${x.endpoint?' · '+hiMatch(x.endpoint, q):''}</small></span>
      <span class="mini-tags">${x.status ? `<em>${esc(x.status)}</em>` : ''}${x.phone_number ? `<em>☎ ${hiMatch(x.phone_number, q)}</em>` : ''}${x.telegram_id ? `<em>TG ${hiMatch(x.telegram_id, q)}</em>` : ''}${disabled ? '<em class="locked">Linked</em>' : ''}</span>
    </label>`;
  }
  function draw(){
    const rows = filteredRows();
    list.innerHTML = rows.length ? rows.map(rowHtml).join('') : '<div class="subx-empty" style="padding:18px"><b>No configs match this search</b><span>Try another keyword.</span></div>';
    list.querySelectorAll('[data-current-pick]').forEach(ch => ch.addEventListener('change', () => {
      const idx = String(ch.dataset.currentPick);
      const peerId = String(CURRENT_ITEMS[Number(idx)].peer_id);
      if (ch.checked) { CURRENT_SELECTED.add(peerId); activeEditorConfig = 'peer:' + peerId; }
      else CURRENT_SELECTED.delete(peerId);
      updateSelected();
    }));
  }
  function close(){ overlay.classList.remove('show'); setTimeout(()=>{ overlay.remove(); renderPicker(); }, 120); }
  search.addEventListener('input', () => { q = search.value; draw(); });
  overlay.querySelector('[data-current-select-visible]').onclick = () => { filteredRows().forEach(({x,idx}) => { if(!(x.already_linked && (!EDIT_ID || x.subscription_id !== EDIT_ID))) CURRENT_SELECTED.add(String(x.peer_id)); }); draw(); updateSelected(); };
  overlay.querySelector('[data-current-clear-visible]').onclick = () => { filteredRows().forEach(({x}) => CURRENT_SELECTED.delete(String(x.peer_id))); draw(); updateSelected(); };
  overlay.querySelector('[data-current-done]').onclick = close;
  overlay.querySelector('.subx-current-picker-close').onclick = close;
  overlay.addEventListener('click', e => { if(e.target === overlay) close(); });
  overlay.addEventListener('keydown', e => { if(e.key === 'Escape') close(); });
  draw();
  requestAnimationFrame(()=>{ overlay.classList.add('show'); search.focus(); });
}

function renderPicker(){
  const syncBox = $('#sync-box');
  const defaultsBox = $('#new-defaults');
  const editNote = $('#edit-inbound-note');
  const modeHelp = $('#inbound-mode-help');

  if(syncBox) syncBox.hidden = true;
  if(defaultsBox) defaultsBox.style.display = MODE === 'new' || EDIT_ID ? '' : 'none';
  if(editNote) editNote.hidden = !EDIT_ID;
  if(modeHelp){
    modeHelp.textContent = EDIT_ID
      ? 'Existing inbounds remain attached. Use this area only if you want to add another config to this client.'
      : (MODE === 'new'
        ? 'Choose the interfaces that will provide this client’s configurations.'
        : 'Choose existing configs to include in this client.');
  }

  const items = sourceItems();
  const countEl = $('#picker-count');
  if(countEl) countEl.textContent = `${items.length} ${MODE==='new' ? 'interface' : 'config'}${items.length===1?'':'s'} available`;
  const hintEl = $('#picker-hint');
  if(hintEl) hintEl.textContent = MODE === 'new'
    ? 'Select one or more interfaces. A new peer/config will be created for each selected interface.'
    : 'Search by peer name, IP, phone, Telegram, endpoint, or status. Then open the matching Local/Node source to choose the exact config.';

  if(!items.length){
    $('#inbound-list').innerHTML = `<div class="subx-empty" style="padding:24px;display:grid"><b>No ${MODE==='new'?'interfaces':'existing configs'} found</b><span>Try another filter or clear search.</span></div>`;
    updateSelected();
    return;
  }

  if (MODE === 'new') {
    $('#inbound-list').innerHTML = `<div class="subx-interface-grid">${items.map((x, i) => {
      const key = groupKey(x);
      return renderNewInterfaceCard(x, i, key, false);
    }).join('')}</div>`;
  } else {
    const groupEntries = currentSourceEntries();
    const totalConfigs = CURRENT_ITEMS.filter(x => SCOPE === 'all' || x.scope === SCOPE).length;
    const attachableSources = groupEntries.filter(([,rows]) => rows.length).length;
    const q = SEARCH.trim();
    $('#inbound-list').innerHTML = `
      ${renderSelectedCurrentTray()}
      <div class="subx-existing-toolbar friendly compact">
        <div><b>${totalConfigs} existing config${totalConfigs===1?'':'s'}</b><span>${q ? ' Matching sources are shown below.' : ' Search or choose a Local/Node interface, then select the exact config in the mini picker.'}</span></div>
        <span>${attachableSources} source${attachableSources===1?'':'s'} with configs</span>
      </div>
      <div class="subx-current-source-grid">
        ${groupEntries.map(([key, rows, src]) => renderCurrentSourceCard(key, rows, src)).join('')}
      </div>`;
  }

  $$('#inbound-list .subx-interface-card input').forEach(box => box.addEventListener('change', () => {
    const item = items[Number(box.value)];
    const key = interfaceKey(item);
    if (box.checked) {
      newInterfaceSelection.add(key);
      activeEditorConfig = key;
    } else {
      newInterfaceSelection.delete(key);
    }
    updateSelected();
    if (box.checked && novaSubActive()) $('#nova-config-view').scrollIntoView({block:'nearest'});
  }));
  $$('[data-current-group]').forEach(btn=>btn.onclick=()=>{ if(!btn.disabled) openCurrentPicker(btn.dataset.currentGroup, btn.dataset.currentInitialQ || ''); });
  $$('[data-current-remove]').forEach(btn=>btn.onclick=()=>{ CURRENT_SELECTED.delete(String(btn.dataset.currentRemove)); renderPicker(); });
  const clearAll = $('[data-current-clear-all]');
  if(clearAll) clearAll.onclick=()=>{ CURRENT_SELECTED.clear(); renderPicker(); };
  updateSelected();
}

function setVisibleInterfaces(checked) {
  for (const item of sourceItems()) {
    const key = interfaceKey(item);
    if (checked) newInterfaceSelection.add(key);
    else newInterfaceSelection.delete(key);
  }
  renderPicker();
}
$('[data-picker-select-visible]')?.addEventListener('click', () => {
  if (MODE === 'new') setVisibleInterfaces(true);
  else {
    for (const item of sourceItems()) {
      if (!item.already_linked || String(item.subscription_id) === String(EDIT_ID)) CURRENT_SELECTED.add(String(item.peer_id));
    }
    renderPicker();
  }
});
$('[data-picker-clear]')?.addEventListener('click', () => {
  if (MODE === 'current') CURRENT_SELECTED.clear();
  else newInterfaceSelection.clear();
  renderPicker();
});

function configHeading(item) {
  return [item.iface || item.name || 'Interface',
          item.scope === 'node' ? item.node_name || 'Node ' + item.node_id : 'Local server',
          item.peer_id ? item.name : ''].filter(Boolean).join(' · ');
}

function configFacts(item) {
  const net = item.network || {};
  const creating = item.pick_kind === 'new';
  const form = creating ? $('#sub-form').elements : null;
  const rows = [
    [creating ? 'Interface address' : 'Tunnel address', item.address || item.interface_address],
    ['Server endpoint', form?.endpoint.value || net.server_endpoint || item.endpoint || 'Automatic'],
    ['Allowed IPs', form?.allowed_ips.value || net.allowed_ips || item.allowed_ips || 'Interface default'],
    ['DNS', form?.dns.value || net.effective_dns || item.dns || 'Interface default'],
    ['MTU', form?.mtu.value || net.mtu || item.mtu || 'Interface default'],
    ['Keepalive (seconds)', form?.persistent_keepalive.value || (net.persistent_keepalive ?? item.persistent_keepalive ?? 'Interface default')]
  ];
  return novaSubFacts(rows);
}

function configReadout(item) {
  const protocol = configProtocol(item);
  const title = '<h4>' + esc(protocol) + ' settings</h4>';
  const fields = {...(item.network?.awg_parameters || item.awg_parameters),
                  ...(item.network?.awg_client_options || item.awg_client_options)};
  let parameters = '';
  if (protocol === 'AmneziaWG') {
    parameters = '<h4>AmneziaWG parameters</h4>' + (Object.keys(fields).length
      ? novaSubFacts(Object.entries(fields))
      : '<p>Interface parameters are unavailable.</p>');
  }
  return title + configFacts(item) + parameters;
}

function configActions(client, item) {
  const actions = [];
  if(!client.public_url&&novaSubActive()&&novaSubAllowed('download'))actions.push('<button type="button" data-recover-sub-link="'+esc(client.id)+'" data-link-kind="restore">'+novaConfigIcon('qr')+' Restore sharing links</button>');
  if (client.public_url && novaSubAllowed('download')) {
    try {
      const portal = new URL(client.public_url, location.href);
      if (['http:', 'https:'].includes(portal.protocol) && /\/s\/[^/]+\/?$/.test(portal.pathname)) {
        const path = portal.pathname.replace(/\/$/, '') + '/inbound/' + encodeURIComponent(item.link_id) + '/config';
        actions.push('<a href="' + esc(path) + '" download>'+(novaSubActive()?novaConfigIcon('download'):'<i class="fas fa-download" aria-hidden="true"></i>')+' Download .conf</a>');
        if(novaSubActive())actions.push('<button type="button" data-nova-qr="'+esc(path.replace(/\/config$/,'/qr'))+'" data-nova-qr-label="'+esc(novaConfigLabel(item))+'" data-nova-qr-context="'+esc(configProtocol(item)+' · '+novaConfigHost(item)+' · '+(item.iface||'Interface'))+'">'+novaConfigIcon('qr')+' QR code</button>');
      }
    } catch (_) {}
  }
  const defaults = item.network?.awg_parameters;
  if (configProtocol(item) === 'AmneziaWG' && defaults && ['Jc','Jmin','Jmax'].every(key => Object.hasOwn(defaults,key)) &&
      ['edit','manage_inbounds','network_options'].every(novaSubAllowed)) {
    actions.push('<button type="button" data-edit-awg-link="' + esc(item.link_id) + '" data-client-id="' + esc(client.id) + '">'+(novaSubActive()?novaConfigIcon('sliders'):'')+' Edit AWG settings</button>');
  }
  return actions.length ? '<div class="nova-config-actions">' + actions.join('') + '</div>' : '';
}

function editAttachedConfigs() {
  return !!EDIT_ID && $('#sub-inbound-section').classList.contains('is-edit-only');
}

const attachedAwgEditor = $('#nova-awg-attachment-editor');
document.addEventListener('click', event => {
  const button = event.target.closest('[data-edit-awg-link]');
  if (!button || !novaSubActive() || attachedAwgEditor.open) return;
  const client = novaSubFind(button.dataset.clientId);
  const item = client && novaNetworkRows(client).find(row => String(row.link_id) === button.dataset.editAwgLink);
  if (!item?.network?.awg_parameters) return;
  attachedAwgEditor.dataset.client = client.id;
  attachedAwgEditor.dataset.link = item.link_id;
  $('#nova-awg-editor-target').textContent = configHeading(item);
  attachedAwgEditor.querySelector('[role=alert]').hidden = true;
  window.WGAwgFields.render(attachedAwgEditor.querySelector('.awg-fields'), item.network,
    item.network.awg_client_options || {}, true, 'Client parameters');
  attachedAwgEditor.showModal();
});
attachedAwgEditor.querySelector('[data-awg-cancel]').onclick = () => attachedAwgEditor.close();
attachedAwgEditor.addEventListener('cancel', event => {
  if (attachedAwgEditor.getAttribute('aria-busy') === 'true') event.preventDefault();
});
attachedAwgEditor.addEventListener('submit', async event => {
  event.preventDefault();
  if (attachedAwgEditor.getAttribute('aria-busy') === 'true') return;
  const {client: sid, link: lid} = attachedAwgEditor.dataset;
  const fields = attachedAwgEditor.querySelector('.awg-fields');
  const error = attachedAwgEditor.querySelector('[role=alert]');
  const buttons = Array.from(attachedAwgEditor.querySelectorAll('footer button'));
  attachedAwgEditor.setAttribute('aria-busy', 'true');
  buttons.forEach(button => button.disabled = true);
  error.hidden = true;
  try {
    const response = await fetch('/api/subscriptions/' + encodeURIComponent(sid) + '/inbounds/' + encodeURIComponent(lid), {
      method:'PATCH', headers:csrfHeaders(true), credentials:'same-origin',
      body:JSON.stringify({awg_client_options:window.WGAwgFields.value(fields)})
    });
    const result = await response.json();
    if (!response.ok || result.ok === false) throw Error(result.detail || result.error || 'Could not save interface settings.');
    attachedAwgEditor.close();
    novaClearNetwork();
    const client = novaSubFind(sid);
    if (client) novaLoadNetwork(client);
    toastOk('AmneziaWG settings saved for this configuration.');
  } catch (reason) {
    error.textContent = reason.message || 'Could not save interface settings.';
    error.hidden = false;
  } finally {
    buttons.forEach(button => button.disabled = false);
    attachedAwgEditor.removeAttribute('aria-busy');
  }
});

function refreshAwgSubscriptionFields(items) {
  const nova = novaSubActive();
  const fallback = $('#awg-subscription-fields');
  const view = $('#nova-config-view');
  const attached = nova && editAttachedConfigs();
  const client = attached ? novaSubFind(EDIT_ID) : null;
  if (attached) items = client ? novaNetworkRows(client) : [];
  const host = nova ? $('#nova-interface-panels') : fallback;
  if (!nova) items = MODE === 'new' ? items.filter(x => configProtocol(x) === 'AmneziaWG') : [];
  const keys = new Set(items.map(configKey));
  if (!keys.has(activeEditorConfig)) activeEditorConfig = items.length ? configKey(items[0]) : '';
  for (const panel of Array.from(host.children)) {
    const key = panel.dataset.configKey;
    if (keys.has(key)) continue;
    if (newInterfaceSelection.has(key)) {
      const draft = window.WGAwgFields.value(panel.querySelector('.awg-fields'));
      if (draft) newAwgDrafts.set(key, draft);
      else newAwgDrafts.delete(key);
    }
    panel.remove();
  }
  for (const key of newAwgDrafts.keys()) if (!newInterfaceSelection.has(key)) newAwgDrafts.delete(key);
  fallback.hidden = nova || !items.length;
  view.hidden = !nova || (!items.length && !attached);
  if (nova) {
    $('#nova-config-view-title').textContent = attached ? 'Attached configurations' : 'Selected configuration settings';
    const choices = $('#nova-interface-choices');
    const markup = items.map(item => {
      const key = configKey(item);
      return `<button type="button" class="nova-config-choice" data-config-choice="${esc(key)}" aria-pressed="${key === activeEditorConfig}"><b>${esc(configProtocol(item))}</b> ${esc(configHeading(item))}</button>`;
    }).join('');
    if (choices.dataset.markup !== markup) { choices.innerHTML = markup; choices.dataset.markup = markup; }
    if (!items.length && attached) host.innerHTML = '<p>No configurations are attached to this client.</p>';
  }
  for (const item of items) {
    const key = configKey(item);
    let panel = Array.from(host.children).find(el => el.dataset.configKey === key);
    if (!panel) {
      panel = document.createElement('section');
      panel.className = 'nova-config-panel';
      panel.dataset.configKey = key;
      host.append(panel);
    }
    panel.hidden = nova && key !== activeEditorConfig;
    if (item.pick_kind === 'new' && configProtocol(item) === 'AmneziaWG') {
      if (!panel.querySelector('.awg-fields')) {
        const fields = document.createElement('div');
        fields.className = 'awg-fields';
        panel.append(fields);
        window.WGAwgFields.render(fields, {...item,protocol:'amneziawg'}, newAwgDrafts.get(key) || {}, novaSubAllowed('network_options'), item.iface + ' · AmneziaWG settings');
      }
      if (nova) {
        let network = panel.querySelector('.nova-config-network');
        if (!network) { network = document.createElement('div'); network.className = 'nova-config-network'; panel.append(network); }
        network.innerHTML = configFacts(item);
      }
    } else {
      const markup = configReadout(item) + (attached && client ? configActions(client, item) : '');
      if (panel.innerHTML !== markup) panel.innerHTML = markup;
    }
  }
}

$('#nova-interface-choices')?.addEventListener('click', event => {
  const choice = event.target.closest('[data-config-choice]');
  if (!choice) return;
  activeEditorConfig = choice.dataset.configChoice;
  if (editAttachedConfigs() && String(EDIT_ID) === NOVA_CLIENT) activeClientConfig = activeEditorConfig;
  refreshAwgSubscriptionFields(selectedItems());
  $('#nova-interface-choices [aria-pressed=true]')?.focus({preventScroll:true});
});
$('#sub-form')?.addEventListener('input', event => {
  if (novaSubActive() && event.target.closest('#new-defaults')) refreshAwgSubscriptionFields(selectedItems());
});
$('#sub-form')?.addEventListener('invalid', event => {
  const panel = event.target.closest('.nova-config-panel[hidden]');
  if (novaSubActive() && panel) {
    activeEditorConfig = panel.dataset.configKey;
    refreshAwgSubscriptionFields(selectedItems());
  }
}, true);

function updateSelected(){
  const arr=selectedItems();
  refreshAwgSubscriptionFields(arr);
  $('#selected-count').textContent = arr.length;
  $('#selected-preview').textContent = arr.length ? `${arr.length} inbound${arr.length>1?'s':''} ready for this client` : 'No inbound selected';

  const counts = {};
  arr.forEach(item => {
    const key = groupKey(item);
    counts[key] = (counts[key] || 0) + 1;
  });
  $$('[data-group-count]').forEach(el => {
    const n = counts[el.dataset.groupCount] || 0;
    el.textContent = n ? `${n} selected` : '';
  });  refreshSubscriptionInternalNetworks();
}

function subscriptionPeerCounts(s){
  const out={online:0, offline:0, blocked:0, total:0};
  (s.locations||[]).forEach(l=>{
    const st=String(l.status||'offline').toLowerCase();
    out.total += 1;
    if(st === 'blocked') out.blocked += 1;
    else if(st === 'online') out.online += 1;
    else out.offline += 1;
  });
  return out;
}

function inboundLabel(l, i){
  return esc(l.location_label || l.name || `Inbound ${i+1}`);
}

function locationKeyForInbound(l){
  if(String(l.scope||'').toLowerCase() === 'node') return `node:${l.node_id || l.node_name || l.node || l.location || 'node'}`;
  return 'local:this-server';
}
function locationNameForInbound(l){
  if(String(l.scope||'').toLowerCase() === 'node') return l.node_name || l.node || l.location || 'Node server';
  return 'Local server';
}
function uniqueLocationCount(s){
  const set = new Set((s.locations||[]).map(locationKeyForInbound));
  return set.size;
}
function groupedInboundLocations(locs){
  const map = new Map();
  (locs||[]).forEach((l, i) => {
    const key = locationKeyForInbound(l);
    if(!map.has(key)){
      map.set(key, {
        key,
        name: locationNameForInbound(l),
        scope: String(l.scope||'local').toLowerCase(),
        flag: l.flag || '',
        rows: []
      });
    }
    map.get(key).rows.push({...l, _index:i});
  });
  return [...map.values()];
}

function activeInboundText(s){
  const locs = s.locations || [];
  const state = subscriptionState(s);
  if(state.cls === 'blocked') return 'Blocked';
  if(state.cls === 'disabled') return 'Disabled';
  return locs.length ? `${locs.length} config${locs.length>1?'s':''}` : 'No inbound selected yet';
}

function subscriptionState(s){
  const c = subscriptionPeerCounts(s);
  if(!s.enabled) return {label:'Disabled', cls:'disabled', sub:''};
  if(c.blocked > 0) return {label:'Blocked', cls:'blocked', sub:''};
  if(c.total > 0) return {label:'Active', cls:'online', sub:''};
  return {label:'No inbounds', cls:'offline', sub:''};
}

function showSubscriptionDiagnosis(s){
  document.getElementById('sub-diagnosis')?.remove();
  const dialog=document.createElement('dialog');dialog.id='sub-diagnosis';dialog.className='sub-diagnosis';dialog.setAttribute('aria-labelledby','sub-diagnosis-title');
  const access=s.access||{},locations=s.locations||[];
  const status=access.allowed===true?'Allowed':access.allowed===false?String(access.reason||'Restricted').replaceAll('_',' '):!s.enabled?'Disabled':'Not reported';
  dialog.innerHTML=`<header><h2 id="sub-diagnosis-title"><i class="fas fa-stethoscope" aria-hidden="true"></i> Subscription diagnosis</h2><button type="button" data-close aria-label="Close diagnosis">×</button></header><div class="diagnosis-body"><p><strong>${esc(s.name||'Client')}</strong> · Access and usage from the last refresh. Check a peer below to test its connection.</p><dl>${[['Access policy',status],['Data used',fmtBytes(s.used_bytes)],['Data allowance',s.limit_bytes?fmtBytes(s.limit_bytes):'Unlimited'],['Time limit',subscriptionTimeLabel(s)]].map(([k,v])=>`<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl><h3>Attached configurations · ${locations.length}</h3><p>${locations.length?'Check each peer’s interface and connection. These checks do not change settings.':'Attach a configuration from Manage inbounds before checking a connection.'}</p><ul>${locations.map(l=>`<li><span>${esc(l.location_label||l.iface||l.interface||'WireGuard')}<small>${esc(l.node_name||l.scope||'Local panel')}</small></span>${window.WG_PANEL_IS_ADMIN===true&&Number.isInteger(Number(l.peer_id))&&Number(l.peer_id)>0?`<button type="button" data-diagnose-config="${Number(l.peer_id)}">Check peer</button>`:'<small>Peer diagnosis unavailable</small>'}</li>`).join('')}</ul><p class="diagnosis-note">${esc(access.reason==='expired'?'The time limit has ended. Review the client’s time allowance before resetting its timer.':access.reason==='data_exhausted'?'The data allowance is used up. Review the limit before resetting usage.':!s.enabled?'This client is disabled. Review its limits before enabling access.':'Check the attached peers below if the client cannot connect.')}</p><button type="button" data-diagnosis-edit="${Number(s.id)}">Open client limits</button></div>`;
  document.body.append(dialog);dialog.querySelector('[data-close]').onclick=()=>dialog.close();
  dialog.addEventListener('click',e=>{if(e.target.closest('[data-diagnosis-edit]')){dialog.close();openDiagnosisClient(s.id);return;}const b=e.target.closest('[data-diagnose-config]');if(b){const peerId=Number(b.dataset.diagnoseConfig);dialog.close();window.dispatchEvent(new CustomEvent('wgpanel:peer-diagnose',{detail:{peerId}}));}});
  window.wgMountDiagnosisActions?.(dialog.querySelector('.diagnosis-body'),{subscription_id:s.id},async()=>{await loadSubs({force:true});const fresh=SUBS.find(x=>String(x.id)===String(s.id));if(fresh){dialog.close();showSubscriptionDiagnosis(fresh);}});
  dialog.showModal();
}

function modernSubscriptionActions(s){
  const state = subxSubscriptionState(s);
  const enable = state.cls === 'blocked' || !s.enabled || state.cls === 'disabled';
  const actions = [
    ['sub-diagnose','fa-stethoscope','Subscription diagnosis'],
    ['subscription-logs','fa-clock-rotate-left','Activity logs'],
    ['template','fa-wand-magic-sparkles','Portal theme'],
    [enable ? 'sub-enable' : 'sub-disable','fa-power-off',enable ? (window.RESELLER_PERMISSIONS ? 'Enable client' : 'Enable and reset') : 'Disable client'],
    ['reset-data','fa-gauge-high','Reset used data'],
    ['reset-timer','fa-clock','Reset time limit'],
    ['inbounds','fa-network-wired','Manage inbounds'],
    ['more','fa-circle-info','Client details'],
    ['del','fa-trash','Delete client']
  ];
  return `<div class="subscription-menu-items">${window.RESELLER_PERMISSIONS?.includes('manage_content_protection')?`<a class="nova-client-action" href="/r/adguard?kind=subscriptions&amp;customer=${esc(s.id)}"><i class="fas fa-shield-halved"></i><span>AdGuard protection</span></a>`:''}${actions.map(([action,icon,label])=>`<button type="button" data-${action}="${s.id}"${action==='del'?' class="danger"':''}><i class="fas ${icon}" aria-hidden="true"></i><span>${label}</span></button>`).join('')}</div>`;
}

function syncResellerCreationProtection(){
  for(const el of document.querySelectorAll("#sub-form [data-rp-create-protection]")){
    el.hidden=!!EDIT_ID||MODE!=="new";
  }
}
function setEditLayout(isEdit, allowInboundPicker=false){
  syncResellerCreationProtection();
  const modal = $('#sub-modal');
  const inbound = $('#sub-inbound-section');
  const clean = $('#sub-edit-clean-card');
  const defaultsBox = $('#new-defaults');
  const editNote = $('#edit-inbound-note');
  const syncBox = $('#sync-box');

  if(modal){
    modal.classList.toggle('edit-mode', !!isEdit);
    modal.classList.toggle('manage-inbounds-mode', !!allowInboundPicker);
  }

  if(inbound){
    inbound.hidden = false;
    inbound.classList.toggle('is-edit-only', !!isEdit && !allowInboundPicker);
  }
  if(clean) clean.hidden = true;
  if(editNote) editNote.hidden = true;

  if(syncBox) syncBox.hidden = true;
  const syncInput = $('#sync-existing');
  if(syncInput) syncInput.checked = true;

  if(defaultsBox){
    defaultsBox.style.display = '';
    defaultsBox.open = !!isEdit && !allowInboundPicker;
  }
}

function fillForm(s=null){
  const internalAllowed = document.querySelector('#sub-form [name="allowed_ips"]'); if(internalAllowed) internalAllowed.dataset.autoInternalNetworks = '';
  const f=$('#sub-form'); f.reset(); $('#sub-sid').value=s?.id||''; EDIT_ID=s?.id||null;
  $('#sub-modal-title').innerHTML = s ? '<i class="fas fa-pen"></i> Edit client subscription' : '<i class="fas fa-user-plus"></i> Create client subscription';
  const headHint = $('#sub-modal .subx-modal-head p');
  if(headHint) headHint.textContent = s
    ? 'Update client details, shared limits and network defaults.'
    : 'Create a client in one simple form. Only choose a name, limits, and where this client should work.';
  $('#sub-submit').innerHTML = s ? '<i class="fas fa-check"></i> Save changes' : '<i class="fas fa-check"></i> Create subscription';
  if(!s) return;
  void window.WGContentProtection?.current(f,'subscription',s.id);
  for(const key of ['endpoint','peer_endpoint','allowed_ips','dns','mtu','persistent_keepalive']){const field=f.elements.namedItem(key);if(field && s[key]!=null)field.value=s[key];}
  for(const key of ['qos_down','qos_up'])if(f.elements[key])f.elements[key].value=s[key]||0;
  f.name.value=s.name||''; f.note.value=s.note||''; f.data_limit_value.value=s.data_limit_value||0; f.data_limit_unit.value=s.data_limit_unit||'Gi';
  const days=Number(s.time_limit_days||0);
  const wholeDays=Math.floor(days);
  const totalMinutes=Math.round((days-wholeDays)*1440);
  f.time_limit_days.value=wholeDays;
  f.time_limit_hours.value=Math.floor(totalMinutes/60);
  if(f.time_limit_minutes) f.time_limit_minutes.value=totalMinutes%60;
  f.phone_number.value=s.phone_number||''; f.telegram_id.value=s.telegram_id||''; f.start_on_first_use.checked=!!s.start_on_first_use; if(f.unlimited) f.unlimited.checked=!!s.unlimited;
}

async function openCreate(){
  resetInterfacePicker();
  MODE='new'; SCOPE='all'; STATUS_SCOPE='all'; SEARCH='';
  if($('#inbound-search')) $('#inbound-search').value='';
  EDIT_ID=null; fillForm(null);
  setEditLayout(false);

  $$('#inbound-list input[type="checkbox"]').forEach(ch => ch.checked = false);
  if(typeof updateSelected === 'function') updateSelected();

  const list = $('#inbound-list');
  if(list){
    list.innerHTML = `
      <div class="subx-empty subx-loading-state" style="padding:28px;display:grid">
        <span class="subx-loading-spinner" aria-hidden="true"></span>
        <b>Loading interfaces…</b>
        <span>Please wait while local and node interfaces are loaded.</span>
      </div>
    `;
  }
  const count = $('#picker-count');
  if(count) count.textContent = 'Loading…';
  const hint = $('#picker-hint');
  if(hint) hint.textContent = 'Fetching local and node interfaces.';

  openModal();

  try {
    await loadPickers();
    setModeButtons();
  } catch (err) {
    if(list){
      list.innerHTML = `
        <div class="subx-empty" style="padding:28px;display:grid">
          <b>Could not load interfaces</b>
          <span>Close this window and try again.</span>
        </div>
      `;
    }
    if(count) count.textContent = 'Unavailable';
    if(hint) hint.textContent = 'Interface loading failed.';
    toastBad('Could not load local and node interfaces.');
  }
}

async function openEdit(id, opts={}){
  resetInterfacePicker();
  const s=SUBS.find(x=>String(x.id)===String(id));
  if(!s) return;

  const manageInbounds = !!opts.manageInbounds;
  if (!manageInbounds && String(id) === NOVA_CLIENT) activeEditorConfig = activeClientConfig;

  MODE='new';
  SCOPE='all';
  STATUS_SCOPE='all';
  SEARCH='';


  if($('#inbound-search')) $('#inbound-search').value='';

  fillForm(s);
  setEditLayout(true, manageInbounds);

  const titleEl = $('#sub-modal-title');
  const hintEl = $('#sub-modal .subx-modal-head p');

  if(manageInbounds){
    if(titleEl) titleEl.innerHTML = '<i class="fas fa-network-wired"></i> Add inbound to client';
    if(hintEl) hintEl.textContent = 'Choose a local or node interface to create a new config, or attach an existing config to this subscription.';
    if($('#sub-submit')) $('#sub-submit').innerHTML = '<i class="fas fa-plus"></i> Save and add selected inbound';

    const list = $('#inbound-list');
    if(list){
      list.innerHTML = `
        <div class="subx-empty" style="padding:24px;display:grid">
          <b>Loading available inbounds…</b>
          <span>Please wait while local and node interfaces are loaded.</span>
        </div>
      `;
    }

    const count = $('#picker-count');
    if(count) count.textContent = 'Loading…';

    const hint = $('#picker-hint');
    if(hint) hint.textContent = 'Fetching local and node interfaces.';

    openModal();

    try{
      await loadPickers();
      setModeButtons();
    }catch(_){
      if(list){
        list.innerHTML = `
          <div class="subx-empty" style="padding:24px;display:grid">
            <b>Could not load inbounds</b>
            <span>Please close and try again.</span>
          </div>
        `;
      }
      toastBad('Could not load available inbounds.');
    }

    return;
  }

  openModal();
  if (novaSubActive()) {
    refreshAwgSubscriptionFields([]);
    novaLoadNetwork(s);
  }
  if (opts.advanced) requestAnimationFrame(() => $('#sub-modal [data-nova-sub-jump="new-defaults"]')?.click());

  try {
    await loadPickers({includePeers:false});
    refreshSubscriptionInternalNetworks();
  } catch (err) {
    console.debug('Could not refresh subscription networks while editing:', err);
  }
}


function showSubscriptionPickerLoading(mode) {
  const list = $('#inbound-list');
  const count = $('#picker-count');
  const hint = $('#picker-hint');
  const existing = mode === 'current';

  if (list) {
    list.innerHTML = `
      <div class="subx-empty subx-loading-state" style="padding:28px;display:grid">
        <span class="subx-loading-spinner" aria-hidden="true"></span>
        <b>${existing ? 'Loading existing configs…' : 'Loading interfaces…'}</b>
        <span>${existing
          ? 'Please wait while local and node configs are loaded.'
          : 'Please wait while local and node interfaces are loaded.'}</span>
      </div>
    `;
  }

  if (count) count.textContent = 'Loading…';
  if (hint) {
    hint.textContent = existing
      ? 'Fetching existing local and node configurations.'
      : 'Fetching local and node interfaces.';
  }
}

function setModeButtons(){
  syncResellerCreationProtection();
  const modal = $('#sub-modal');
  if(modal) modal.dataset.inboundMode = MODE;
  $$('.subx-mode button').forEach(b=>b.classList.toggle('active', b.dataset.mode===MODE));
  $$('.subx-filters button[data-scope]').forEach(b=>b.classList.toggle('active', b.dataset.scope===SCOPE));
  const search = $('#inbound-search');
  if(search) search.placeholder = MODE === 'current' ? 'Search by config name, IP, phone, Telegram...' : 'Search interfaces...';
  renderPicker();
}


function subIpv4NetworkFromCidr(cidr) {
  const raw = String(cidr || '')
    .split(',')[0]
    .trim();

  const match =
    /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/
      .exec(raw);

  if (!match) return '';

  const octets = match[1]
    .split('.')
    .map(Number);

  const prefix = Number(match[2]);

  if (
    octets.length !== 4 ||
    octets.some(
      value =>
        !Number.isInteger(value) ||
        value < 0 ||
        value > 255
    ) ||
    prefix < 0 ||
    prefix > 32
  ) {
    return '';
  }

  const ip = (
    ((octets[0] << 24) >>> 0) |
    (octets[1] << 16) |
    (octets[2] << 8) |
    octets[3]
  ) >>> 0;

  const mask =
    prefix === 0
      ? 0
      : (0xffffffff << (32 - prefix)) >>> 0;

  const network = (ip & mask) >>> 0;

  return [
    (network >>> 24) & 255,
    (network >>> 16) & 255,
    (network >>> 8) & 255,
    network & 255,
  ].join('.') + `/${prefix}`;
}

function subAppendAllowedRoute(current, route) {
  const routes = String(current || '')
    .split(',')
    .map(value => value.trim())
    .filter(Boolean);

  if (route && !routes.includes(route)) {
    routes.push(route);
  }

  return routes.join(', ');
}

function subscriptionAllowedIpsWithNetworks(
  allowedIps,
  items
) {
  let result = String(allowedIps || '').trim();

  const routes = result
    .split(',')
    .map(value => value.trim())
    .filter(Boolean);

  if (
    routes.includes('0.0.0.0/0') ||
    routes.includes('::/0')
  ) {
    return result || '0.0.0.0/0, ::/0';
  }

  for (const item of items || []) {
    const network = subIpv4NetworkFromCidr(
      item?.server_cidr ||
      item?.interface_address ||
      item?.address ||
      item?.cidr ||
      ''
    );

    if (network) {
      result = subAppendAllowedRoute(
        result,
        network
      );
    }
  }

  return result;
}


function subNormalizeNetworkList(v){const o=[];for(const x of String(v||'').split(',')){const n=subIpv4NetworkFromCidr(x.trim());if(n&&!o.includes(n))o.push(n);}return o;}
function subscriptionEditNetworkItems() {
  if (!EDIT_ID || !Array.isArray(NEW_ITEMS) || !NEW_ITEMS.length) return [];

  const subscription = SUBS.find(item => String(item?.id) === String(EDIT_ID));
  const locations = Array.isArray(subscription?.locations) ? subscription.locations : [];
  if (!locations.length) return [];

  const sameText = (a, b) => String(a ?? '').trim().toLowerCase() === String(b ?? '').trim().toLowerCase();

  return NEW_ITEMS.filter(item => locations.some(location => {
    const itemScope = String(item?.scope || 'local').toLowerCase();
    const locationScope = String(location?.scope || 'local').toLowerCase();
    if (itemScope !== locationScope) return false;

    const itemIface = item?.iface || item?.interface || item?.interface_name || item?.name || '';
    const locationIface = location?.iface || location?.interface || location?.interface_name || '';
    if (locationIface && !sameText(itemIface, locationIface)) return false;

    if (itemScope === 'node') {
      const itemNodeId = item?.node_id;
      const locationNodeId = location?.node_id;
      if (itemNodeId != null && locationNodeId != null && String(itemNodeId) !== String(locationNodeId)) return false;

      if (locationNodeId == null) {
        const itemNodeName = item?.node_name || item?.location || item?.label || '';
        const locationNodeName = location?.node_name || location?.node || location?.location || '';
        if (locationNodeName && itemNodeName && !sameText(itemNodeName, locationNodeName)) return false;
      }
    }

    return true;
  }));
}

function detectSelectedSubscriptionNetworks() {
  const chosen =
    MODE === 'new'
      ? selectedItems()
      : [];

  const editItems = subscriptionEditNetworkItems();

  const source =
    chosen.length
      ? chosen
      : editItems.length
        ? editItems
        : (EDIT_ID ? [] : (Array.isArray(NEW_ITEMS) ? NEW_ITEMS : []));

  const networks = [];

  const addNetwork = value => {
    const network = subIpv4NetworkFromCidr(value);
    if (network && !networks.includes(network)) networks.push(network);
  };

  for (const item of source) {
    const scopeNetworks = item?.scope_networks;
    if (Array.isArray(scopeNetworks)) {
      scopeNetworks.forEach(addNetwork);
    } else if (scopeNetworks) {
      String(scopeNetworks).split(',').forEach(addNetwork);
    }

    addNetwork(
      item?.server_cidr ||
      item?.interface_address ||
      item?.address ||
      item?.cidr ||
      ''
    );
  }

  return networks;
}
function subRouteList(value){
  return String(value || '').split(',').map(v => v.trim()).filter(Boolean);
}
function subUniqueRoutes(value){
  return [...new Set(subRouteList(value))];
}
function getSelectedInternalNetworks(){
  return subUniqueRoutes(document.getElementById('sub-selected-internal-networks')?.value || '');
}
function setSelectedInternalNetworks(routes){
  const input=document.getElementById('sub-selected-internal-networks');
  if(input) input.value=subUniqueRoutes((routes||[]).join(', ')).join(', ');
}
function renderAutoNetworkChooser(){
  const mount=document.getElementById('sub-auto-network-route-list');
  const input=document.getElementById('sub-internal-networks');
  if(!mount||!input) return;
  const detected=subNormalizeNetworkList(input.value);
  let selected=getSelectedInternalNetworks();
  if(!selected.length && detected.length) selected=[...detected];
  selected=selected.filter(route=>detected.includes(route));
  setSelectedInternalNetworks(selected);
  if(!detected.length){
    mount.innerHTML='<div class="subx-network-route-empty">No private networks detected yet. Select interfaces first.</div>';
    return;
  }
  mount.innerHTML=detected.map((route,index)=>{
    const checked=selected.includes(route)?'checked':'';
    const scope=route.startsWith('10.')?'Private LAN':route.startsWith('172.')?'Private subnet':route.startsWith('192.168.')?'Local segment':'Detected route';
    return `<label class="subx-network-route"><input type="checkbox" value="${route}" ${checked}><span class="subx-network-route-card-item"><span class="subx-network-route-badge"><i class="fas fa-plus"></i></span><span class="subx-network-route-copy"><b>${route}</b><small>${scope}</small></span><span class="subx-network-route-check"><i class="fas fa-check"></i></span></span></label>`;
  }).join('');
  mount.querySelectorAll('input[type="checkbox"]').forEach(box=>box.addEventListener('change',()=>{
    const selected=[...mount.querySelectorAll('input[type="checkbox"]:checked')].map(el=>el.value);
    setSelectedInternalNetworks(selected);
    updateAutoNetworkPreview();
    subApplyInternalNetworksToAllowed();
  }));
}
function subApplyInternalNetworksToAllowed(){
  const allowed = document.querySelector('#sub-form [name="allowed_ips"]');
  const detectedInput = document.getElementById('sub-internal-networks');
  const toggle = document.getElementById('sub-include-internal-network');
  if(!allowed || !detectedInput) return;

  const previouslyAdded = subUniqueRoutes(allowed.dataset.autoInternalNetworks || '');
  let current = subUniqueRoutes(allowed.value);

  if(previouslyAdded.length){
    const remove = new Set(previouslyAdded);
    current = current.filter(route => !remove.has(route));
  }

  const enabled = !!toggle?.checked;
  const detected = enabled ? getSelectedInternalNetworks() : [];
  for(const route of detected){
    if(!current.includes(route)) current.push(route);
  }

  allowed.dataset.autoInternalNetworks = enabled ? detected.join(', ') : '';
  allowed.value = current.join(', ');
  allowed.dispatchEvent(new Event('input', {bubbles:true}));
  allowed.dispatchEvent(new Event('change', {bubbles:true}));
  updateAutoNetworkPreview();
}
function updateAutoNetworkPreview(){
  const title=document.getElementById('sub-auto-network-title');
  const note=document.getElementById('sub-auto-network-note');
  const tags=document.getElementById('sub-auto-network-tags');
  const toggle=document.getElementById('sub-include-internal-network');
  const input=document.getElementById('sub-internal-networks');
  if(!title||!note||!tags||!input) return;
  const detected=subNormalizeNetworkList(input.value);
  const selected=getSelectedInternalNetworks().filter(route=>detected.includes(route));
  const enabled=!!toggle?.checked;
  tags.innerHTML='';
  if(!detected.length){
    title.textContent='No extra private networks detected yet';
    note.textContent='Select one or more interfaces to preview which private networks can be appended here.';
    tags.innerHTML='<span class="net-chip muted"><i class="fas fa-info-circle"></i>No detected private routes</span>';
    return;
  }
  if(enabled){
    title.textContent=`${selected.length} selected private route${selected.length===1?'':'s'} will be appended`;
    note.textContent=selected.length ? 'Only the selected routes are appended to Allowed IPs. Uncheck any route below to leave it out.' : 'No route is selected yet. Pick one or more routes below to append them.';
  }else{
    title.textContent=`${detected.length} private route${detected.length===1?'':'s'} detected`;
    note.textContent='You can preselect routes below first, then enable the toggle when you want them appended automatically.';
  }
  tags.innerHTML=(enabled?selected:detected).map(net=>`<span class="net-chip"><i class="fas ${selected.includes(net)?'fa-check':'fa-plus'}"></i>${net}</span>`).join('') || '<span class="net-chip muted"><i class="fas fa-circle-exclamation"></i>No route selected yet</span>';
}

function refreshSubscriptionInternalNetworks(){
  if(window.SubscriptionAdvancedV9?.refresh){window.SubscriptionAdvancedV9.refresh();return;}
  const input=document.getElementById('sub-internal-networks');
  if(!input)return;
  const detected=detectSelectedSubscriptionNetworks();
  input.value=detected.join(', ');
  const current=getSelectedInternalNetworks().filter(route=>detected.includes(route));
  setSelectedInternalNetworks(current.length?current:detected);
  renderAutoNetworkChooser();
  subApplyInternalNetworksToAllowed();
  updateAutoNetworkPreview();
}
function subFixedClientEndpointError(value) {
  const raw = String(value || '').trim();
  if(!raw) return '';

  if(/\s/.test(raw) || raw.includes('://') || raw.includes('/') || raw.includes('?') || raw.includes('#')){
    return 'Fixed client endpoint must contain only a host and UDP port, for example client.example.com:51820.';
  }

  let portText = '';

  if(raw.startsWith('[')){
    const match = /^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/.exec(raw);
    if(!match) return 'IPv6 fixed client endpoints must use [IPv6-address]:port format.';
    portText = match[2];
  } else {
    const split = raw.lastIndexOf(':');
    if(split <= 0 || raw.indexOf(':') !== split){
      return 'Fixed client endpoint must use host:port format. Put IPv6 addresses inside brackets.';
    }
    const host = raw.slice(0, split).trim();
    portText = raw.slice(split + 1).trim();
    if(!host || !/^[A-Za-z0-9._-]+$/.test(host)){
      return 'Fixed client endpoint host is invalid.';
    }
  }

  const port = Number(portText);
  if(!Number.isInteger(port) || port < 1 || port > 65535){
    return 'Fixed client endpoint port must be between 1 and 65535.';
  }

  return '';
}

function syncSubscriptionFixedClientInfo(){
  const input = document.getElementById('sub-peer-endpoint');
  const info = document.getElementById('sub-fixed-client-info');
  if(!input || !info) return;
  info.classList.toggle('has-value', !!String(input.value || '').trim());
}

function payloadFromForm() {
  const form = $('#sub-form');
  const fd = new FormData(form);
  const body = Object.fromEntries(fd.entries());
  if(window.RESELLER_SECTION==='subscriptions'){
    if(!EDIT_ID&&MODE==='new'&&body.rp_protection_preset==='custom')body.rp_protection_categories=[...form.querySelectorAll('[data-rp-protection-category]:checked')].map(x=>x.value).join(',');
    if(EDIT_ID||MODE!=='new'){delete body.rp_protection_preset;delete body.rp_protection_categories;delete body.rp_protection_definition;delete body.rp_protection_definition_revision;}
  }
  body.time_limit_days =Number(fd.get('time_limit_days') || 0) +(Number(fd.get('time_limit_hours') || 0) / 24) +(Number(fd.get('time_limit_minutes') || 0) / 1440);
  body.start_on_first_use = fd.has('start_on_first_use'); body.unlimited = fd.has('unlimited'); body.include_internal_network = fd.has('include_internal_network'); body.sync_existing = !!$('#sync-existing')?.checked;
  if (MODE === 'new' && document.getElementById('sub-include-internal-network')?.checked) {
    const selectedNetworks = window.SubscriptionAdvancedV9?.getSelectedInternalNetworks?.() || getSelectedInternalNetworks();
    for (const network of selectedNetworks) body.allowed_ips=subAppendAllowedRoute(body.allowed_ips,network);
  }

  const prefix=(fd.get('peer_name_prefix')||'').trim();
  body.targets=selectedItems().map((x,i)=>{
    if(MODE==='current') return {peer_id:x.peer_id, scope:x.scope, location_label:x.location_label||`${x.scope==='node'?x.node_name:'Local'} · ${x.iface}`, flag:x.flag, country_code:x.country_code||''};
    const host = novaSubActive() ? $('#nova-interface-panels') : $('#awg-subscription-fields');
    const panel = Array.from(host.children).find(el => el.dataset.configKey === configKey(x));
    const awgOptions = configProtocol(x) === 'AmneziaWG' && novaSubAllowed('network_options')
      ? window.WGAwgFields.value(panel?.querySelector('.awg-fields')) : null;
    return {
      scope: x.scope,
      iface_id: x.iface_id,
      iface: x.iface,
      node_id: x.node_id,
      label: x.label,
      location: x.location,
      server_cidr: x.server_cidr || x.interface_address || '',
      ...(awgOptions ? {awg_client_options:awgOptions} : {}),
      peer_name: prefix ? `${prefix}-${i+1}` : ''
    };
  });
  return body;
}

$('#open-sub-modal').onclick=openCreate; $('#sub-close').onclick=closeModal; $('#sub-cancel').onclick=closeModal;
$('#details-close').onclick=closeDetails;

$('#open-sub-settings').onclick=async()=>{ try{await loadSubscriptionSettings(null);openSettings();}catch(err){toastBad(err.message||String(err));} };
$('#settings-close').onclick=requestStudioClose;
$('#settings-cancel').onclick=requestStudioClose;
$('#settings-save').onclick=async function(){if(this.disabled)return;this.disabled=true;try{await saveSubscriptionSettings();}catch(err){toastBad(err.message||String(err));}finally{this.disabled=false;}};
$('#sub-settings-modal').addEventListener('click',e=>{if(e.target.dataset.closeSettings) requestStudioClose();});
document.querySelectorAll('input[name="sub-layout"]').forEach(r=>r.addEventListener('change',()=>updateLayoutPreview(r.value)));

$('#sub-modal').addEventListener('click',e=>{if(e.target.dataset.close) closeModal();});
$('#details-modal').addEventListener('click',e=>{if(e.target.dataset.closeDetails) closeDetails();});
$$('.subx-mode button').forEach(button => {
  button.onclick = async () => {
    const nextMode = button.dataset.mode || 'new';
    if (MODE === nextMode) return;

    MODE = nextMode;
    SEARCH = '';
    EXISTING_GROUP_LIMITS = {};

    const search = $('#inbound-search');
    if (search) search.value = '';

    showSubscriptionPickerLoading(MODE);

    const modeButtons = $$('.subx-mode button');
    modeButtons.forEach(item => {
      item.classList.toggle('active', item.dataset.mode === MODE);
      item.disabled = true;
    });

    try {
      await loadPickers();
      setModeButtons();
    } catch (error) {
      console.error('Subscription picker loading failed:', error);

      const list = $('#inbound-list');
      const count = $('#picker-count');
      const hint = $('#picker-hint');
      const existing = MODE === 'current';

      if (list) {
        list.innerHTML = `
          <div class="subx-empty" style="padding:28px;display:grid">
            <b>${existing ? 'Could not load existing configs' : 'Could not load interfaces'}</b>
            <span>Please try again.</span>
          </div>
        `;
      }

      if (count) count.textContent = 'Unavailable';
      if (hint) hint.textContent = 'Loading failed.';
      toastBad(existing
        ? 'Could not load existing configurations.'
        : 'Could not load interfaces.');
    } finally {
      modeButtons.forEach(item => { item.disabled = false; });
    }
  };
});
$$('.subx-filters button[data-scope]').forEach(b=>b.onclick=()=>{SCOPE=b.dataset.scope; setModeButtons();});

const searchEl = $('#inbound-search');
if(searchEl) searchEl.addEventListener('input', () => { SEARCH = searchEl.value || ''; EXISTING_GROUP_LIMITS = {}; renderPicker(); });


$('#sub-form').addEventListener('submit', async e=>{
  e.preventDefault();
  const form=e.currentTarget;
  if(form.dataset.submitting==='1') return;
  form.dataset.submitting='1';
  const submitter=e.submitter;
  if(submitter) submitter.disabled=true;
  try {
  const body=payloadFromForm(), sid=$('#sub-sid').value;
  if(!sid&&MODE==='new'&&!window.WGContentProtection?.covers(form,body.targets.map(t=>t.scope==='node'?t.node_id:'local'))&&window.WGContentProtection?.hasSelection(form)){toastBad('The saved definition must exist on every selected host. Choose another definition or profile.');return;}
  const fixedEndpointError = subFixedClientEndpointError(body.peer_endpoint);
  if(fixedEndpointError){
    const advanced = document.getElementById('new-defaults');
    const info = document.getElementById('sub-fixed-client-info');
    const input = document.getElementById('sub-peer-endpoint');
    if(advanced) advanced.open = true;
    if(info) info.open = true;
    toastBad(fixedEndpointError);
    input?.focus();
    return;
  }
  if(!sid && !body.targets.length){ toastBad('Select at least one interface or existing config.'); return; }
  if(MODE === 'new' && window.WGResellerAssignment && !(await window.WGResellerAssignment.confirm(selectedItems()))) return;
  if(MODE === 'current' && body.targets.length && body.sync_existing){
    const names = selectedItems().map(x => x.name || x.address || x.iface).slice(0, 6).join(', ');
    const extra = body.targets.length > 6 ? ` and ${body.targets.length - 6} more` : '';
        const ok = await subConfirm({
      title: 'Use existing configs?',
      body: `Use ${body.targets.length} existing config(s) for this client: ${names}${extra}. After this, the subscription will manage their shared data limit, timer, and first-use policy.`,
      yesText: 'Use configs',
      noText: 'Cancel'
    });
    if(!ok) return;
  }
  let url='/api/subscriptions', method='POST', savedId=sid, protectionResult=null;
  if(sid && body.targets.length){
    let r=await fetch(`/api/subscriptions/${sid}`,{method:'PUT',headers:csrfHeaders(true),credentials:'same-origin',body:JSON.stringify(body)});
    if(!r.ok){ const j=await r.json().catch(()=>({})); toastBad(j.detail||j.error||'Update failed'); return; }
    r=await fetch(`/api/subscriptions/${sid}/inbounds`,{method:'POST',headers:csrfHeaders(true),credentials:'same-origin',body:JSON.stringify(body)});
    if(!r.ok){ const j=await r.json().catch(()=>({})); toastBad(j.detail||j.error||'Adding inbounds failed'); return; }
  } else if(sid) {
    const r=await fetch(`/api/subscriptions/${sid}`,{method:'PUT',headers:csrfHeaders(true),credentials:'same-origin',body:JSON.stringify(body)});
    if(!r.ok){ const j=await r.json().catch(()=>({})); toastBad(j.detail||j.error||'Update failed'); return; }
  } else {
    const r=await fetch(url,{method,headers:csrfHeaders(true),credentials:'same-origin',body:JSON.stringify(body)});
    if(!r.ok){ const j=await r.json().catch(()=>({})); toastBad(j.detail||j.error||'Create failed'); return; }
    const saved=await r.json().catch(()=>({}));savedId=saved.subscription?.id||saved.id;protectionResult=saved.protection;
  }
  if(protectionResult&&protectionResult.state!=='confirmed')toastBad(protectionResult.message);else toastOk(protectionResult?.message||(sid?'Subscription updated.':'Subscription created.'));
  await window.WGContentProtection?.review(form,'subscription',savedId);
  closeModal(); await loadSubs({force:true});
  } catch(error) { toastBad(error.message || 'Subscription request failed. Check the current state before retrying.'); }
  finally { delete form.dataset.submitting; if(submitter) submitter.disabled=false; }
});


async function copyText(txt){
  txt = String(txt || '');
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(txt);
      return true;
    }
  } catch (_) {}
  try {
    const ta = document.createElement('textarea');
    ta.value = txt;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    ta.style.top = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return !!ok;
  } catch (_) {
    return false;
  }
}

function statusBadgeClass(status){
  const st=String(status||'offline').toLowerCase();
  if(st==='blocked') return 'blocked';
  if(st==='online') return 'online';
  if(st==='disabled') return 'disabled';
  return 'offline';
}


function subxRelativeTime(value){
  if(value === null || value === undefined || value === '') return '';
  const parsedDate = subscriptionDateObject(value);
  if(!parsedDate) return String(value);
  const ms = parsedDate.getTime();
  const diff = Math.round((Date.now() - ms) / 1000);
  const future = diff < 0;
  const sec = Math.abs(diff);
  let n, unit;
  if(sec < 10) return future ? 'in a few seconds' : 'just now';
  if(sec < 60){ n=sec; unit='s'; }
  else if(sec < 3600){ n=Math.floor(sec/60); unit='m'; }
  else if(sec < 86400){ n=Math.floor(sec/3600); unit='h'; }
  else if(sec < 604800){ n=Math.floor(sec/86400); unit='d'; }
  else if(sec < 2592000){ n=Math.floor(sec/604800); unit='w'; }
  else if(sec < 31536000){ n=Math.floor(sec/2592000); unit='mo'; }
  else { n=Math.floor(sec/31536000); unit='y'; }
  return future ? `in ${n}${unit}` : `${n}${unit} ago`;
}

function subxExactTime(value){
  if(!value) return '';
  if(typeof window.wgPanelFormatDateTime === 'function') return window.wgPanelFormatDateTime(value,{seconds:true,monthStyle:'short',fallback:String(value)});
  const d = subscriptionDateObject(value);
  if(!d || Number.isNaN(d.getTime())) return String(value);
  return new Intl.DateTimeFormat(undefined,{timeZone:String(window.WG_PANEL_TIMEZONE||'UTC'),dateStyle:'medium',timeStyle:'medium'}).format(d);
}

function subscriptionConnectionPresentation(s){
  const locs = Array.isArray(s?.locations) ? s.locations : [];
  const api = s?.connection || {};
  const connectedLocs = locs.filter(loc => loc?.connected === true || String(loc?.connection_status || loc?.conn_status || '').toLowerCase() === 'connected' || String(loc?.conn_status || '').toLowerCase() === 'online');
  let active = null;
  if(api.active_peer_id != null) active = locs.find(loc => String(loc.peer_id) === String(api.active_peer_id)) || null;
  if(!active && connectedLocs.length) active = connectedLocs.slice().sort((a,b)=>(Number(b.latest_handshake)||0)-(Number(a.latest_handshake)||0))[0];
  if(!active) active = locs.slice().sort((a,b)=>(Number(b.latest_handshake)||0)-(Number(a.latest_handshake)||0))[0] || null;

  const connected = api.connected === true || connectedLocs.length > 0;
  const runtimeUnavailable = locs.length > 0 && locs.every(loc => loc.runtime_available === false);
  const peerName = api.active_peer_name || active?.name || '';
  const scope = api.active_scope || active?.scope || '';
  const nodeName = api.active_node_name || active?.node_name || '';
  const iface = api.active_iface || active?.iface || '';
  const last = api.last_activity_at || active?.last_activity_at || '';
  const where = [scope === 'node' ? (nodeName || 'Node') : (scope === 'local' ? 'Local' : ''), iface].filter(Boolean).join(' / ');

  if(!locs.length) return {cls:'none', label:'No connection', detail:'No configs attached', title:'No WireGuard configs are attached to this client.'};
  if(runtimeUnavailable) return {cls:'unknown', label:'Status unavailable', detail:'Runtime could not be reached', title:'The panel could not read the attached WireGuard runtime.'};
  if(connected){
    const count = Number(api.connected_count || connectedLocs.length || 1);
    const detail = count > 1
      ? `${count} peers active${peerName ? ` · latest ${peerName}` : ''}${where ? ` · ${where}` : ''}`
      : `${peerName || 'Peer'}${where ? ` · ${where}` : ''}`;
    return {cls:'connected', label:'Connected', detail, title:`Live WireGuard activity${last ? ` · ${subxExactTime(last)}` : ''}`};
  }
  return {
    cls:'disconnected',
    label:'Disconnected',
    detail:last ? `Last activity ${subxRelativeTime(last)}${peerName ? ` · ${peerName}` : ''}` : 'No recent WireGuard activity',
    title:last ? `Last WireGuard handshake: ${subxExactTime(last)}` : 'No recent WireGuard handshake was detected.'
  };
}

function subscriptionLogEventLabel(value, duplicateCount=1){
  const event=String(value || 'event').trim().toLowerCase();
  const many=Number(duplicateCount || 1) > 1;
  const labels={
    subscription_reset_timer:'Subscription timer reset',
    subscription_reset_data:'Subscription data reset',
    subscription_expired:'Subscription expired',
    subscription_blocked:'Subscription blocked',
    subscription_enabled:'Subscription enabled',
    subscription_disabled:'Subscription disabled',
    reset_timer:many ? 'Config timers reset' : 'Config timer reset',
    reset_data:many ? 'Config data reset' : 'Config data reset',
    expired:many ? 'Configs expired' : 'Config expired',
    blocked:many ? 'Configs blocked' : 'Config blocked',
    enabled:many ? 'Configs enabled' : 'Config enabled',
    disabled:many ? 'Configs disabled' : 'Config disabled'
  };
  return labels[event] || String(value || 'event').replace(/[_-]+/g, ' ').replace(/\b\w/g, ch=>ch.toUpperCase());
}

function subscriptionLogSourceName(loc){
  if(!loc) return 'Attached config';
  const label = String(loc.location_label || '').trim();
  const iface = String(loc.iface || '').trim();
  const node = String(loc.node_name || '').trim();
  const scope = String(loc.scope || '').toLowerCase();
  const address = String(loc.address || '').trim().split('/')[0];
  if(label) return address && !label.includes(address) ? `${label} · ${address}` : label;
  if(scope === 'node'){
    const base=[node || 'Node', iface].filter(Boolean).join(' · ') || 'Node config';
    return address ? `${base} · ${address}` : base;
  }
  if(scope === 'local'){
    const base=['Local', iface].filter(Boolean).join(' · ') || 'Local config';
    return address ? `${base} · ${address}` : base;
  }
  if(iface){
    return address ? `${iface} · ${address}` : iface;
  }
  if(address) return address;
  return String(loc.name || `Config ${loc.peer_id || ''}`).trim() || 'Attached config';
}

function subscriptionBlockReason(s){
  if(!s) return '';
  const reason=String(s?.access?.reason || s?.state_reason || '').toLowerCase();
  if(reason === 'disabled') return 'subscription is disabled by an administrator';
  if(reason === 'expired') return 'subscription timer has expired';
  if(reason === 'data_exhausted') return 'shared data allowance is exhausted';
  const reasons=[];
  const limit=Number(s.limit_bytes || 0);
  const remaining=s.remaining_bytes == null ? null : Number(s.remaining_bytes || 0);
  const ttl=s.ttl_seconds == null ? null : Number(s.ttl_seconds || 0);
  if(limit > 0 && remaining !== null && remaining <= 0) reasons.push('shared data allowance is exhausted');
  if(ttl !== null && ttl <= 0 && !s.unlimited) reasons.push('subscription timer has expired');
  if(!reasons.length) reasons.push('one or more attached configs are administratively blocked');
  return reasons.join(' and ');
}

function subscriptionCurrentLogState(s){
  const locations = Array.isArray(s?.locations) ? s.locations.filter(x=>x?.peer_id) : [];
  const counts = s?.runtime_counts || {};
  const blockedCount = Number(counts.blocked || locations.filter(x=>String(x.panel_status||x.status||'').toLowerCase()==='blocked').length || 0);
  const state = typeof subxSubscriptionState === 'function' ? subxSubscriptionState(s) : subscriptionState(s);
  const connection = subscriptionConnectionPresentation(s);
  if(state.cls === 'blocked'){
    return {
      cls:'blocked', label:'Blocked', icon:'fa-ban',
      detail:`${subscriptionBlockReason(s)}. ${blockedCount || locations.length || 1} of ${locations.length || blockedCount || 1} attached config${(locations.length || blockedCount || 1)===1?' is':'s are'} blocked.`
    };
  }
  if(state.cls === 'disabled'){
    return {cls:'disabled', label:'Disabled', icon:'fa-power-off', detail:'The subscription is disabled. Attached configs are not allowed to pass traffic.'};
  }
  if(connection.cls === 'connected'){
    return {cls:'connected', label:'Connected', icon:'fa-signal', detail:connection.detail || 'Recent WireGuard activity detected.'};
  }
  if(connection.cls === 'unknown'){
    return {cls:'unknown', label:'Status unavailable', icon:'fa-circle-question', detail:connection.detail || 'WG Panel could not read the WireGuard runtime.'};
  }
  return {cls:'idle', label:'Connection idle', icon:'fa-circle-pause', detail:connection.detail || 'No recent WireGuard activity.'};
}

function renderSubscriptionCurrentState(s){
  const state=subscriptionCurrentLogState(s);
  return `<section class="subx-log-state state-${esc(state.cls)}" aria-label="Current subscription state">
    <span class="subx-log-state-icon"><i class="fas ${esc(state.icon)}"></i></span>
    <span class="subx-log-state-copy"><small>Current state</small><b>${esc(state.label)}</b><span>${esc(state.detail)}</span></span>
  </section>`;
}

function subscriptionLogTimeMs(row){
  const d=subscriptionDateObject(row?.time || row?.ts || row?.timestamp || '');
  return d && !Number.isNaN(d.getTime()) ? d.getTime() : 0;
}

function subscriptionLogCanGroup(row){
  const event=String(row?.event || '').toLowerCase();
  return event.startsWith('subscription_') || [
    'expired','blocked','enabled','disabled','reset_timer','reset_data'
  ].includes(event);
}

function compactSubscriptionLogs(rows){
  const sorted=(Array.isArray(rows)?rows:[]).slice().sort((a,b)=>subscriptionLogTimeMs(b)-subscriptionLogTimeMs(a));
  const groups=[];
  for(const row of sorted){
    const event=String(row?.event || row?.level || 'event').trim().toLowerCase();
    const details=String(row?.details || row?.text || '').trim().replace(/\s+/g,' ');
    const ms=subscriptionLogTimeMs(row);
    let group=null;
    if(subscriptionLogCanGroup(row)){
      group=groups.find(g => g._groupable && g._event===event && g._details===details && Math.abs(g._timeMs-ms)<=5000);
    }
    if(!group){
      group={...row,_event:event,_details:details,_timeMs:ms,_groupable:subscriptionLogCanGroup(row),_sources:new Set(),_peerIds:new Set(),duplicate_count:1};
      groups.push(group);
    }else{
      group.duplicate_count += 1;
      if(ms > group._timeMs){
        group.time=row.time || row.ts || group.time;
        group.ts=row.ts || row.time || group.ts;
        group.time_display=row.time_display || group.time_display;
        group._timeMs=ms;
      }
    }
    if(row.source_name) group._sources.add(String(row.source_name));
    if(row.peer_id != null) group._peerIds.add(String(row.peer_id));
  }
  return groups.map(group=>{
    const sources=[...group._sources];
    let source_name=group.source_name || 'Attached config';
    if(sources.length>1) source_name=`${sources.length} configs`;
    else if(sources.length===1) source_name=sources[0];
    const source_title=sources.length>1 ? sources.join(' · ') : source_name;
    const result={...group,source_name,source_title};
    delete result._sources; delete result._peerIds; delete result._event; delete result._details; delete result._timeMs; delete result._groupable;
    return result;
  });
}

function subxFormatDateTimesInText(value){
  return typeof window.wgPanelFormatDateTimesInText==='function'
    ? window.wgPanelFormatDateTimesInText(value)
    : String(value??'');
}

function subscriptionLogVisual(eventValue, levelValue){
  const event=String(eventValue || '').trim().toLowerCase();
  const level=String(levelValue || '').trim().toLowerCase();
  if(['subscription_expired','expired','subscription_blocked','blocked'].includes(event)) return {tone:'danger',icon:event.includes('expired')?'fa-hourglass-end':'fa-ban'};
  if(['subscription_reset_timer','reset_timer'].includes(event)) return {tone:'timer',icon:'fa-clock-rotate-left'};
  if(['subscription_reset_data','reset_data'].includes(event)) return {tone:'data',icon:'fa-database'};
  if(['subscription_enabled','enabled'].includes(event)) return {tone:'success',icon:'fa-circle-play'};
  if(['subscription_disabled','disabled'].includes(event)) return {tone:'muted',icon:'fa-circle-pause'};
  if(level==='warning' || level==='error' || level==='danger') return {tone:'warning',icon:'fa-triangle-exclamation'};
  if(level==='success') return {tone:'success',icon:'fa-circle-check'};
  return {tone:'info',icon:'fa-circle-info'};
}

function subscriptionLogDayLabel(value){
  const d=subscriptionDateObject(value || '');
  if(!d || Number.isNaN(d.getTime())) return 'Earlier';
  const now=new Date();
  const day=new Date(d.getFullYear(),d.getMonth(),d.getDate());
  const today=new Date(now.getFullYear(),now.getMonth(),now.getDate());
  const diff=Math.round((today-day)/86400000);
  if(diff===0) return 'Today';
  if(diff===1) return 'Yesterday';
  try{return new Intl.DateTimeFormat(undefined,{month:'short',day:'numeric',year:d.getFullYear()===now.getFullYear()?undefined:'numeric'}).format(d);}catch(_){return d.toLocaleDateString();}
}

function renderSubscriptionLogRows(logs){
  const rows = Array.isArray(logs) ? logs : [];
  if(!rows.length){
    return `<div class="subx-peer-log-empty"><i class="fas fa-clock-rotate-left"></i><b>No subscription activity yet</b><span>Timer resets, blocks, expiry, enable/disable actions, and other subscription events will appear here.</span></div>`;
  }
  const groups=[];
  for(const row of rows){
    const label=subscriptionLogDayLabel(row.time || row.ts || '');
    let group=groups.find(x=>x.label===label);
    if(!group){group={label,rows:[]};groups.push(group);}
    group.rows.push(row);
  }
  return `<section class="subx-log-history" aria-label="Subscription activity history">
    <div class="subx-log-history-head"><span><b>Activity history</b><small>Shared actions from attached configs are merged into one event.</small></span><em>${rows.length} event${rows.length===1?'':'s'}</em></div>
    ${groups.map(group=>`<section class="subx-log-day"><div class="subx-log-day-label"><span>${esc(group.label)}</span></div><div class="subx-peer-log-list">${group.rows.map(row=>{
      const event = row.event || row.level || 'event';
      const details = row.details || row.text || '';
      const time = row.time || row.ts || '';
      const source = row.source_name || 'Attached config';
      const sourceTitle = row.source_title || source;
      const duplicateCount = Number(row.duplicate_count || 1);
      const level = String(row.level || 'info').toLowerCase();
      const visual=subscriptionLogVisual(event,level);
      const relative = time ? subxRelativeTime(time) : '';
      const exact = row.time_display || (time ? subxExactTime(time) : '');
      return `<article class="subx-peer-log-row tone-${esc(visual.tone)}">
        <span class="subx-log-event-icon"><i class="fas ${esc(visual.icon)}"></i></span>
        <div class="subx-peer-log-copy">
          <div class="subx-log-mainline"><b>${esc(subscriptionLogEventLabel(event, duplicateCount))}</b>${time ? `<time title="${esc(exact)}">${esc(relative || exact)}</time>` : ''}</div>
          <div class="subx-log-meta"><span class="subx-log-source" title="${esc(sourceTitle)}"><i class="fas fa-network-wired"></i>${esc(source)}</span>${duplicateCount>1?`<span class="subx-log-merged" title="Merged identical events from attached configs"><i class="fas fa-layer-group"></i>${duplicateCount} configs</span>`:''}</div>
          <p>${esc(subxFormatDateTimesInText(details || 'No additional details.'))}</p>
        </div>
      </article>`;
    }).join('')}</div></section>`).join('')}
  </section>`;
}

function ensureSubscriptionLogsDrawer(){
  let shell = document.getElementById('subscription-logs-drawer');
  if(shell) return shell;

  shell = document.createElement('div');
  shell.id = 'subscription-logs-drawer';
  shell.className = 'subx-logs-drawer-shell';
  shell.setAttribute('aria-hidden', 'true');
  shell.innerHTML = `
    <button class="subx-logs-drawer-backdrop" type="button" data-close-subscription-logs aria-label="Close subscription logs"></button>
    <aside class="subx-logs-drawer" role="dialog" aria-modal="true" aria-labelledby="subscription-logs-title">
      <div id="subscription-logs-content" class="subx-logs-drawer-content"></div>
    </aside>`;
  document.body.appendChild(shell);
  return shell;
}

function closeSubscriptionLogs(){
  OPEN_SUBSCRIPTION_LOGS_SID = null;
  const shell = document.getElementById('subscription-logs-drawer');
  if(!shell) return;
  shell.classList.remove('open');
  shell.setAttribute('aria-hidden','true');
  document.body.classList.remove('subx-logs-drawer-open');
}

async function openSubscriptionLogs(subscription, opts={}){
  if(!subscription) return;
  const shell = ensureSubscriptionLogsDrawer();
  const panel = document.getElementById('subscription-logs-content');
  if(!panel) return;

  OPEN_SUBSCRIPTION_LOGS_SID = String(subscription.id);
  shell.classList.add('open');
  shell.setAttribute('aria-hidden','false');
  document.body.classList.add('subx-logs-drawer-open');

  panel.innerHTML = `<div class="subx-peer-log-head"><div><i class="fas fa-rectangle-list"></i><span><b id="subscription-logs-title">${esc(subscription.name || 'Subscription')} logs</b><small>Loading events from all attached configs…</small></span></div><div class="subx-peer-log-actions"><button class="subx-icon-btn" data-close-subscription-logs title="Close logs"><i class="fas fa-xmark"></i></button></div></div><div class="subx-peer-log-loading"><span class="subx-mini-spinner"></span> Loading subscription logs…</div>`;

  try{
    const locations = Array.isArray(subscription.locations) ? subscription.locations.filter(x=>x.peer_id) : [];
    const responses = await Promise.all(locations.map(async loc=>{
      const r = await fetch(`/api/peer/${encodeURIComponent(loc.peer_id)}/logs`, {credentials:'same-origin', cache:'no-store', signal:AbortSignal.timeout(15000)});
      const j = await r.json().catch(()=>({}));
      if(!r.ok) throw new Error(j.detail || j.error || `HTTP ${r.status}`);
      const sourceName = subscriptionLogSourceName(loc);
      return (j.logs || []).map(row=>({...row, source_name: sourceName, peer_id: loc.peer_id}));
    }));
    if(OPEN_SUBSCRIPTION_LOGS_SID!==String(subscription.id))return;
    const logs = compactSubscriptionLogs(responses.flat()).slice(0,500);
    panel.innerHTML = `<div class="subx-peer-log-head">
      <div><i class="fas fa-rectangle-list"></i><span><b id="subscription-logs-title">${esc(subscription.name || 'Subscription')} logs</b><small>${locations.length} attached config${locations.length===1?'':'s'} · shared subscription timeline</small></span></div>
      <div class="subx-peer-log-actions">
        <button class="subx-icon-btn" data-refresh-subscription-logs="${esc(subscription.id)}" title="Refresh subscription logs"><i class="fas fa-rotate"></i></button>
        <button class="subx-icon-btn" data-close-subscription-logs title="Close logs"><i class="fas fa-xmark"></i></button>
      </div>
    </div>${renderSubscriptionCurrentState(subscription)}${renderSubscriptionLogRows(logs)}`;
  }catch(err){
    if(OPEN_SUBSCRIPTION_LOGS_SID!==String(subscription.id))return;
    panel.innerHTML = `<div class="subx-peer-log-head"><div><i class="fas fa-triangle-exclamation"></i><span><b id="subscription-logs-title">Could not load subscription logs</b><small>${esc(err.message || 'Request failed')}</small></span></div><button class="subx-icon-btn" data-close-subscription-logs title="Close"><i class="fas fa-xmark"></i></button></div>`;
  }
}

function subscriptionDetailMarkup(s){
  const locs = s.locations || [];
  const groups = groupedInboundLocations(locs);
  const state = subscriptionState(s);
  const title = esc(s.name || 'Subscription details');
  const limit = s.limit_bytes ? fmtBytes(s.limit_bytes) : 'Unlimited';
  const used = fmtBytes(s.used_bytes);
  const remaining = s.remaining_bytes == null ? 'Unlimited' : fmtBytes(s.remaining_bytes);
  return `
    <div class="detail-hero">
      <section class="detail-panel">
        <div class="detail-panel-title"><i class="fas fa-chart-pie"></i><span>Client overview</span></div>
        <div class="detail-grid">
          <div class="detail-card"><span>Locations</span><b>${groups.length}</b></div>
          <div class="detail-card"><span>Inbounds</span><b>${locs.length}</b></div>
          <div class="detail-card"><span>Used</span><b>${used}</b></div>
          <div class="detail-card"><span>${subscriptionTimePresentation(s).title}</span><b>${esc(subscriptionTimePresentation(s).value)}</b><small>${esc(subscriptionTimePresentation(s).hint)}</small></div>
          <div class="detail-card"><span>Created</span><b>${esc(subDate(s.created_at,s.created_at_display))}</b><small>${esc(s.display_timezone || String(window.WG_PANEL_TIMEZONE || 'UTC'))}</small></div>
          <div class="detail-card"><span>Active since</span><b>${esc(s.first_used_at ? subDate(s.first_used_at,s.first_used_at_display) : 'Not started')}</b></div>
          <div class="detail-card"><span>Expires</span><b>${esc(s.expires_at ? subDate(s.expires_at,s.expires_at_display) : 'No expiry')}</b></div>
        </div>
      </section>
      <section class="detail-panel">
        <div class="detail-panel-title"><i class="fas fa-link"></i><span>Share links</span></div>
        <div class="detail-link-actions">
          <button class="btn secondary" data-recover-sub-link="${esc(s.id)}"><i class="fas fa-copy"></i> Copy public page</button>
          <button class="btn secondary" data-recover-sub-link="${esc(s.id)}" data-link-kind="config"><i class="fas fa-file-lines"></i> Copy config URL</button>
        </div>
        <div class="detail-meta-row">
          <span class="detail-meta-pill"><i class="fas fa-signal"></i> ${esc(state.label)}</span>
          <span class="detail-meta-pill"><i class="fas fa-database"></i> ${used} / ${limit}</span>
          <span class="detail-meta-pill"><i class="fas fa-boxes-stacked"></i> ${remaining} remaining</span>
        </div>
      </section>
    </div>

    <section class="detail-panel">
      <div class="detail-locations-head">
        <h3><i class="fas fa-location-dot"></i> Locations & inbounds</h3>
        <div class="detail-head-actions">
          <span class="detail-count-pill">${groups.length} location${groups.length===1?'':'s'} · ${locs.length} inbound${locs.length===1?'':'s'}</span>
          <button class="btn secondary detail-log-btn" data-subscription-logs="${s.id}"><i class="fas fa-rectangle-list"></i> Subscription logs</button>
          <button class="btn secondary detail-add-btn" data-add-inbound="${s.id}"><i class="fas fa-plus"></i> Add inbound</button>
        </div>
      </div>
      <div class="detail-location-list">
        ${groups.map(g=>{
          const icon = g.flag ? esc(g.flag) : (g.scope === 'node' ? '<i class="fas fa-server"></i>' : '<i class="fas fa-house-signal"></i>');
          return `<div class="detail-location-group">
            <div class="detail-location-group-head">
              <div class="detail-location-name">
                <span class="detail-loc-icon">${icon}</span>
                <div><b>${esc(g.name)}</b><small>${g.scope === 'node' ? 'Node location' : 'This local server'}</small></div>
              </div>
              <span class="detail-location-count">${g.rows.length} inbound${g.rows.length===1?'':'s'}</span>
            </div>
            <div class="detail-location-inbounds">
              ${g.rows.map((l)=>{
                const customLabel = l.location_label || '';
                const displayName = customLabel || l.iface || l.name || `Inbound ${Number(l._index)+1}`;
                const status = statusBadgeClass(l.status);
                const iface = l.iface || 'Interface';
                const address = l.address || '';
                const endpoint = l.endpoint || '';
                const peerName = l.name && l.name !== displayName ? l.name : '';
                return `<div class="detail-inbound compact-inbound" data-link="${l.link_id}">
                  <div class="detail-inbound-main">
                    <div class="detail-inbound-top">
                      <span class="detail-loc-icon"><i class="fas fa-network-wired"></i></span>
                      <div>
                        <div class="detail-inbound-title"><b>${esc(displayName)}</b><span class="subx-status ${status}">${esc(l.status || 'offline')}</span></div>
                        <div class="detail-inbound-sub"><span class="detail-kind">${esc(iface)}</span>${address ? ' · '+esc(address) : ''}</div>
                      </div>
                    </div>
                    <div class="detail-meta-row clean-meta">
                      ${peerName ? `<span class="detail-meta-pill"><i class="fas fa-user-shield"></i> ${esc(peerName)}</span>` : ''}
                      ${endpoint ? `<span class="detail-meta-pill"><i class="fas fa-globe"></i> ${esc(endpoint)}</span>` : ''}
                      ${l.first_used_at ? `<span class="detail-meta-pill"><i class="fas fa-clock"></i> ${esc(subDate(l.first_used_at,l.first_used_at_display))}</span>` : ''}
                    </div>
                  </div>
                  <div class="detail-actions">
                    <button class="detail-label-btn" data-edit-inbound-label="${l.link_id}" data-current-label="${esc(customLabel)}" title="Edit display label"><i class="fas fa-pen"></i></button>
                    <button class="subx-icon-btn" data-up="${l.link_id}" title="Move up"><i class="fas fa-arrow-up"></i></button>
                    <button class="subx-icon-btn" data-down="${l.link_id}" title="Move down"><i class="fas fa-arrow-down"></i></button>
                    <button class="subx-icon-btn danger" data-remove-inbound="${l.link_id}" title="Remove"><i class="fas fa-xmark"></i></button>
                  </div>
                </div>`;
              }).join('')}
            </div>
          </div>`;
        }).join('') || '<div class="detail-empty"><i class="fas fa-inbox"></i><br>No inbound is attached to this client.</div>'}
      </div>
    </section>`;
}
function renderDetails(s, opts={}){
  if(novaSubActive() && !opts.keepOpen){novaOpenClient(s.id,'configurations');return;}
  $('#details-title').innerHTML=`<i class="fas fa-circle-info"></i> ${esc(s.name || 'Subscription details')}`;
  $('#details-body').innerHTML=subscriptionDetailMarkup(s);
    const dm = $('#details-modal');
  if(dm) dm.dataset.sid = s.id;


  if(!opts.keepOpen) {
    openDetails();

    setTimeout(() => {
      if(!$('#sub-modal')?.classList.contains('open')){
        loadPickers().catch(()=>{});
      }
    }, 80);
  }
}

let LABEL_EDIT_LINK_ID = null;
function openLabelEditor(linkId, currentLabel=''){
  LABEL_EDIT_LINK_ID = linkId;
  const modal = $('#label-edit-modal');
  const input = $('#label-edit-input');

  if(input) input.value = currentLabel || '';

  if(modal){
    modal.classList.add('open');
    modal.setAttribute('aria-hidden','false');
  }

  subxUpdateModalBodyState();
  setTimeout(()=>input?.focus(), 30);
}

function closeLabelEditor(){
  LABEL_EDIT_LINK_ID = null;
  const modal = $('#label-edit-modal');

  if(modal){
    modal.classList.remove('open');
    modal.setAttribute('aria-hidden','true');
  }

  subxUpdateModalBodyState();
}
async function saveLabelEditor(){
  const lid = LABEL_EDIT_LINK_ID;
  if(!lid) return;
  const sid = SUBS.find(s=>(s.locations||[]).some(l=>String(l.link_id)===String(lid)))?.id;
  if(!sid){ toastBad('Subscription not found.'); return; }
  const btn = $('#label-edit-save');
  if(btn) btn.disabled = true;
  const body = {location_label: $('#label-edit-input')?.value || ''};
  const r = await fetch(`/api/subscriptions/${sid}/inbounds/${lid}`,{method:'PATCH',headers:csrfHeaders(true),credentials:'same-origin',body:JSON.stringify(body)});
  if(btn) btn.disabled = false;
  if(r.ok){
    toastOk('Label saved.');
    closeLabelEditor();
    await loadSubs({force:true});
  } else {
    const j = await r.json().catch(()=>({}));
    toastBad(j.detail || j.error || 'Save failed.');
  }
}

$('#label-edit-close')?.addEventListener('click', closeLabelEditor);
$('#label-edit-cancel')?.addEventListener('click', closeLabelEditor);
$('#label-edit-save')?.addEventListener('click', saveLabelEditor);
$('#label-edit-modal')?.addEventListener('click', e=>{ if(e.target.dataset.closeLabel) closeLabelEditor(); });
$('#label-edit-input')?.addEventListener('keydown', e=>{ if(e.key === 'Enter'){ e.preventDefault(); saveLabelEditor(); } if(e.key === 'Escape'){ closeLabelEditor(); } });

document.addEventListener('click', async e=>{
  const mobileManage=e.target.closest('[data-sub-mobile-manage]'); if(mobileManage){
    const row=mobileManage.closest('.subx-row, .subscription-card');
    const id=String(mobileManage.dataset.subMobileManage || row?.dataset.sub || '');
    const open=!row?.classList.contains('subx-mobile-actions-open');
    SUBX_MOBILE_MANAGE_ID = open ? id : null;
    document.querySelectorAll('.subx-row.subx-mobile-actions-open').forEach(x=>{ if(x!==row){ x.classList.remove('subx-mobile-actions-open'); x.querySelector('[data-sub-mobile-manage]')?.setAttribute('aria-expanded','false'); }});
    row?.classList.toggle('subx-mobile-actions-open',open);
    mobileManage.setAttribute('aria-expanded',open?'true':'false');
    return;
  }
  const recover=e.target.closest('[data-recover-sub-link]');
  if(recover){
    if(recover.disabled||!novaSubAllowed('download'))return;
    recover.disabled=true;recover.setAttribute('aria-busy','true');
    try{
      const sid=recover.dataset.recoverSubLink,kind=recover.dataset.linkKind||'public';
      const r=await fetch(`/api/subscriptions/${encodeURIComponent(sid)}/shortlink`,{method:'GET',headers:{Accept:'application/json'},credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(15000)});
      const j=await r.json().catch(()=>null);
      if(!r.ok)throw Error(j?.detail||(r.status===404?'Subscription not found or link endpoint unavailable. Refresh the list.':`Link request failed (HTTP ${r.status}).`));
      const valid=(value,config=false)=>{
        if(typeof value!=='string'||!value.trim())throw Error('No customer link returned.');
        const u=new URL(value,location.href);
        if(!['http:','https:'].includes(u.protocol)||u.username||u.password||!(config?/^\/s\/[^/]+\/config$/:/^\/s\/[^/]+\/?$/).test(u.pathname))throw Error('Invalid customer link returned.');
        return u.href;
      };
      const publicUrl=valid(j?.url),configUrl=valid(j?.config_url,true);
      const sub=SUBS.find(x=>String(x.id)===String(sid));
      if(sub){sub.public_url=publicUrl;sub.config_url=configUrl;}
      if(kind==='restore')toastOk('Sharing links are ready.');
      else if(await copyText(kind==='config'?configUrl:publicUrl)){
        if(novaSubActive()&&window.toast)window.toast('Link copied to clipboard.','success',{title:'Link copied'});else toastOk('Customer link copied.');
      }else toastBad('Could not copy the link. Open HTTPS or copy manually.');
      NOVA_WORKSPACE_KEY='';NOVA_INSPECTOR_KEY='';novaRefreshViews();
    }catch(err){toastBad(err.message||'Could not restore customer link.');}
    finally{recover.disabled=false;recover.removeAttribute('aria-busy');}
    return;
  }
  const copy=e.target.closest('[data-copy]'); if(copy){ const ok = await copyText(copy.dataset.copy); ok ? (novaSubActive()&&window.toast?window.toast('Link copied to clipboard.','success',{title:'Link copied'}):toastOk('Copied.')) : toastBad('Copy failed. Open HTTPS or copy manually.'); return; }
  const diagnose=e.target.closest('[data-sub-diagnose]');if(diagnose){const s=SUBS.find(x=>String(x.id)===String(diagnose.dataset.subDiagnose));if(s)showSubscriptionDiagnosis(s);return;}
  const more=e.target.closest('[data-more]'); if(more){ const s=SUBS.find(x=>String(x.id)===String(more.dataset.more)); if(s) renderDetails(s); return; }
  const subLogs=e.target.closest('[data-subscription-logs]'); if(subLogs){ const s=SUBS.find(x=>String(x.id)===String(subLogs.dataset.subscriptionLogs)); if(s) await openSubscriptionLogs(s); return; }
  const refreshSubLogs=e.target.closest('[data-refresh-subscription-logs]'); if(refreshSubLogs){ const s=SUBS.find(x=>String(x.id)===String(refreshSubLogs.dataset.refreshSubscriptionLogs)); if(s) await openSubscriptionLogs(s,{preserveScroll:true}); return; }
  const closeSubLogs=e.target.closest('[data-close-subscription-logs]'); if(closeSubLogs){ closeSubscriptionLogs(); return; }
  const editLabel=e.target.closest('[data-edit-inbound-label]'); if(editLabel){ openLabelEditor(editLabel.dataset.editInboundLabel, editLabel.dataset.currentLabel || ''); return; }
  const inbounds=e.target.closest('[data-inbounds]'); if(inbounds){ const s=SUBS.find(x=>String(x.id)===String(inbounds.dataset.inbounds)); if(s) renderDetails(s); return; }
  const addInbound=e.target.closest('[data-add-inbound]');if(addInbound){await openEdit(addInbound.dataset.addInbound, {manageInbounds:true});return;}
  const template=e.target.closest('[data-template]'); if(template){ await openClientTemplateStudio(template.dataset.template); return; }
  const edit=e.target.closest('[data-edit]'); if(edit){ await openEdit(edit.dataset.edit); return; }
  const subEnable=e.target.closest('[data-sub-enable]'); if(subEnable){
    const id=subEnable.dataset.subEnable;
    const ok=await subConfirm({
      title:'Enable and reset subscription?',
      body:'This enables every attached config and starts a fresh subscription lifecycle. Used data, Active since, first-use state, and the timer will be reset.',
      yesText:'Enable & reset',
      noText:'Cancel'
    });
    if(!ok || document.getElementById('subx-action-loader')) return;
    subEnable.classList.add('is-busy');
    subEnable.disabled=true;
    showSubActionLoader(
      'Enabling subscription…',
      'Restoring attached configs, resetting data usage, and resetting the timer. This may take a moment on remote nodes.'
    );
    try{
      const r=await fetch(`/api/subscriptions/${id}/enable`,{method:'POST',headers:csrfHeaders(true),credentials:'same-origin'});
      const j=await r.json().catch(()=>({}));
      if(r.ok){
        if(j.partial || j.ok===false)subToast(j.message||'Some attached configs could not be enabled. Review their diagnosis.','warning',7000);
        else toastOk(j.message||'Subscription enabled. Data usage and timer were reset.');
        await loadSubs({force:true});
      }else{
        toastBad(j.detail||j.error||'Could not enable and reset subscription.');
      }
    }catch(error){
      console.error('Subscription enable failed:',error);
      toastBad('Could not enable the subscription. Check the panel and node connection.');
    }finally{
      hideSubActionLoader();
      subEnable.classList.remove('is-busy');
      subEnable.disabled=false;
    }
    return;
  }
  const subDisable=e.target.closest('[data-sub-disable]'); if(subDisable){
    const id=subDisable.dataset.subDisable;
    const ok=await subConfirm({
      title:'Disable subscription?',
      body:'This stops all attached configs without deleting them. Current data usage, Active since, and timer values will be preserved until the subscription is enabled again.',
      yesText:'Disable',
      noText:'Cancel',
      danger:true
    });
    if(!ok || document.getElementById('subx-action-loader')) return;
    subDisable.classList.add('is-busy');
    subDisable.disabled=true;
    showSubActionLoader(
      'Disabling subscription…',
      'Stopping all attached configs. Remote node operations can take a few seconds.'
    );
    try{
      const r=await fetch(`/api/subscriptions/${id}/disable`,{method:'POST',headers:csrfHeaders(true),credentials:'same-origin'});
      const j=await r.json().catch(()=>({}));
      if(r.ok){
        if(j.partial || j.ok===false)subToast(j.message||'Some attached configs could not be disabled.','warning',7000);else toastOk(j.message||'Subscription and attached configs were disabled.');
        await loadSubs({force:true});
      }else{
        toastBad(j.detail||j.error||'Could not disable subscription.');
      }
    }catch(error){
      console.error('Subscription disable failed:',error);
      toastBad('Could not disable the subscription. Check the panel and node connection.');
    }finally{
      hideSubActionLoader();
      subDisable.classList.remove('is-busy');
      subDisable.disabled=false;
    }
    return;
  }
  const del=e.target.closest('[data-del]');if(del){const ok = await subConfirm({title: 'Delete subscription?',body: 'This removes the subscription record. Attached peer/config deletion still depends on your backend delete behavior.',yesText: 'Delete',noText: 'Cancel',danger: true});if(!ok) return;
  del.disabled=true;del.classList.add('is-busy');try{const r=await fetch(`/api/subscriptions/${del.dataset.del}`,{method:'DELETE',headers:csrfHeaders(true),credentials:'same-origin'});if(r.ok){toastOk('Deleted.');await loadSubs({force:true});} else {const j=await r.json().catch(()=>({}));toastBad(j.detail||j.error||'Delete failed.');}}catch(_){toastBad('Deletion could not be confirmed. Refresh before retrying.');}finally{del.disabled=false;del.classList.remove('is-busy');}return;}
  const reset=e.target.closest('[data-reset-timer], [data-reset-data]');
  if(reset){
    if(reset.disabled||reset.classList.contains('is-busy'))return;
    const timer=reset.hasAttribute('data-reset-timer');
    const id=timer?reset.dataset.resetTimer:reset.dataset.resetData;
    const action=timer?'reset_timer':'reset_data';
    if(novaSubActive()){
      reset.disabled=true;
      const ok=await subConfirm({title:timer?'Reset validity timer?':'Reset accounted data?',body:timer?'Reset the shared subscription timer. The validity window may restart according to the existing policy.':'Clear the shared accounted usage for this client and its attached configurations.',yesText:timer?'Reset timer':'Reset data',noText:'Cancel',danger:true});
      reset.disabled=false;if(!ok)return;
    }
    const card=reset.closest('.subx-row, .subscription-card');
    reset.disabled=true;reset.classList.add('is-busy');card?.classList.add('is-updating');
    try{
      let r=await fetch(`/api/subscriptions/${id}/${action}`,{method:'POST',headers:csrfHeaders(true),credentials:'same-origin'});
      if(timer&&(r.status===404||r.status===405))r=await fetch(`/api/subscriptions/${id}`,{method:'PUT',headers:csrfHeaders(true),credentials:'same-origin',body:JSON.stringify({[action]:true})});
      const j=await r.json().catch(()=>({}));
      if(!r.ok){toastBad(j.detail||j.error||'Reset failed.');return;}
      if(j.still_blocked_reason)toastBad('Reset completed, but the client remains blocked. Check its data and timer limits.');
      else if((j.failed_peer_ids||[]).length)toastBad('Reset completed, but some configs could not be re-enabled.');
      else toastOk(timer?'Timer reset successfully.':'Data reset successfully.');
      await loadSubs({force:true});
    }catch(error){toastBad('Reset could not be confirmed. Refresh the client status before retrying.');}
    finally{reset.disabled=false;reset.classList.remove('is-busy');card?.classList.remove('is-updating');}
    return;
  }
  const rem=e.target.closest('[data-remove-inbound]');if(rem){const sid=SUBS.find(s=>(s.locations||[]).some(l=>String(l.link_id)===String(rem.dataset.removeInbound)))?.id;if(!sid) return;
  const ok = await subConfirm({title: 'Remove inbound?',body: 'This removes the inbound from this client. The underlying peer/config will not be deleted.',yesText: 'Remove inbound',noText: 'Cancel',danger: true});if(!ok) return;
  const r=await fetch(`/api/subscriptions/${sid}/inbounds/${rem.dataset.removeInbound}`,{method:'DELETE',headers:csrfHeaders(true),credentials:'same-origin'});if(r.ok){toastOk('Inbound removed.');await loadSubs({force:true});} else {const j=await r.json().catch(()=>({}));toastBad(j.detail||j.error||'Remove failed.');}return;}
  const save=e.target.closest('[data-save-inbound]'); if(save){ const lid=save.dataset.saveInbound; const sid=SUBS.find(s=>(s.locations||[]).some(l=>String(l.link_id)===String(lid)))?.id; const body={location_label:document.querySelector(`[data-label="${lid}"]`)?.value||''}; const r=await fetch(`/api/subscriptions/${sid}/inbounds/${lid}`,{method:'PATCH',headers:csrfHeaders(true),credentials:'same-origin',body:JSON.stringify(body)}); if(r.ok){toastOk('Inbound saved.'); closeDetails(); await loadSubs();} else toastBad('Save failed.'); return; }
});

const subPeerEndpointInput = document.getElementById('sub-peer-endpoint');
const subFixedClientInfo = document.getElementById('sub-fixed-client-info');
if(subPeerEndpointInput){
  subPeerEndpointInput.addEventListener('input', syncSubscriptionFixedClientInfo);
  subPeerEndpointInput.addEventListener('focus', () => {
    if(subFixedClientInfo && !subFixedClientInfo.open){
      subFixedClientInfo.classList.add('is-attention');
    }
  });
  subPeerEndpointInput.addEventListener('blur', () => {
    subFixedClientInfo?.classList.remove('is-attention');
  });
}
if(subFixedClientInfo){
  subFixedClientInfo.addEventListener('toggle', () => {
    if(subFixedClientInfo.open) subFixedClientInfo.classList.add('was-opened');
  });
}
syncSubscriptionFixedClientInfo();

async function scheduleSubscriptionRefresh(){
 clearTimeout(SUBS_LIVE_TIMER);
 await loadSubs({force:false});
 clearTimeout(SUBS_LIVE_TIMER);
 if(!document.hidden) SUBS_LIVE_TIMER = setTimeout(scheduleSubscriptionRefresh, SUBS_REFRESH_MS * Math.pow(2, SUBS_FAILURES));
}
SUBS_LIVE_TIMER = setTimeout(scheduleSubscriptionRefresh, SUBS_REFRESH_MS);
document.addEventListener('visibilitychange', ()=>{ if(!document.hidden) scheduleSubscriptionRefresh(); else clearTimeout(SUBS_LIVE_TIMER); });

function subxDisplayMode(){ return (SUB_SETTINGS && SUB_SETTINGS.display_mode) || localStorage.getItem('subx-display-mode') || 'hybrid'; }
function subxClampPct(v){ v=Number(v||0); return Math.max(0, Math.min(100, Math.round(v))); }
function subxIconForState(cls){ return cls === 'blocked' ? 'fa-ban' : cls === 'disabled' ? 'fa-pause' : cls === 'offline' ? 'fa-circle-dot' : 'fa-signal'; }
function subxRing(p, color){ p=subxClampPct(p); return `<div class="subx-ring" style="--p:${p};--c:${color||'#3b82f6'}"><span>${p}%</span></div>`; }
function applySettingsToForm(){
  const s=SUB_SETTINGS||{layout:'aurora',support:{},display_mode:'hybrid'};
  const layout=s.layout||'aurora';
  const radio=document.querySelector(`input[name="sub-layout"][value="${layout}"]`); if(radio) radio.checked=true;
  const mode=s.display_mode||'hybrid'; const mr=document.querySelector(`input[name="sub-display-mode"][value="${mode}"]`); if(mr) mr.checked=true;
  const sup=s.support||{};
  ['telegram','whatsapp','phone','email','website','instagram'].forEach(k=>{const el=document.getElementById('sup-'+k); if(el) el.value=sup[k]||'';});
  const set=(id,val)=>{const el=document.getElementById(id); if(el) el.value=val||'';};
  set('portal-label',s.portal_label||sup.portal_label||'Secure WireGuard portal');
  set('portal-title',s.portal_title||'');
  set('portal-subtitle',s.portal_subtitle||'Your access is ready. Install WireGuard, then scan QR or import a config.');
  set('portal-icon',s.portal_icon||'fas fa-bolt');
  set('portal-animation',s.animation||'rich');
  updateLayoutPreview(layout);
}
function collectSettingsForm(){
  const layout=document.querySelector('input[name="sub-layout"]:checked')?.value||'aurora';
  const display_mode=document.querySelector('input[name="sub-display-mode"]:checked')?.value||'hybrid';
  try{localStorage.setItem('subx-display-mode', display_mode)}catch(_){}
  return {
    layout,
    display_mode,
    animation:$('#portal-animation')?.value||'rich',
    portal_label:$('#portal-label')?.value||'',
    portal_title:$('#portal-title')?.value||'',
    portal_subtitle:$('#portal-subtitle')?.value||'',
    portal_icon:$('#portal-icon')?.value||'fas fa-bolt',
    support:{telegram:$('#sup-telegram')?.value||'',whatsapp:$('#sup-whatsapp')?.value||'',phone:$('#sup-phone')?.value||'',email:$('#sup-email')?.value||'',website:$('#sup-website')?.value||'',instagram:$('#sup-instagram')?.value||''}
  };
}
function updateLayoutPreview(layout){
  const p=$('#layout-preview'); if(!p) return;
  const mode=document.querySelector('input[name="sub-display-mode"]:checked')?.value || $('#portal-animation')?.value && (SUB_SETTINGS?.display_mode||'hybrid') || 'hybrid';
  p.className='preview-card layout-'+(layout||'aurora')+' mode-'+mode;
  const icon=$('#portal-icon')?.value||'fas fa-bolt';
  const pi=p.querySelector('.preview-icon i'); if(pi) pi.className=icon;
  const label=$('#preview-label'); if(label) label.textContent=$('#portal-label')?.value||'Secure WireGuard portal';
  const title=$('#preview-title'); if(title) title.textContent=$('#portal-title')?.value||'premium-user';
  const sub=$('#preview-subtitle'); if(sub) sub.textContent=$('#portal-subtitle')?.value||'Install WireGuard, then scan QR or import a config.';
}
['portal-label','portal-title','portal-subtitle','portal-icon','portal-animation'].forEach(id=>document.getElementById(id)?.addEventListener('input',()=>updateLayoutPreview(document.querySelector('input[name="sub-layout"]:checked')?.value||'aurora')));
document.querySelectorAll('input[name="sub-display-mode"]').forEach(r=>r.addEventListener('change',()=>updateLayoutPreview(document.querySelector('input[name="sub-layout"]:checked')?.value||'aurora')));
// Initial request starts once all page declarations have initialized.
setTimeout(() => loadSubs({force:true}), 0);

const SUBX_LIST = {
  q: '',
  status: 'all',
  scope: 'all',
  country: 'all',
  protocol: 'all',
  page: 1,
  perPage: Number(localStorage.getItem('subx-per-page') || 8)
};

function subxTtlText(sec){
  if(sec == null) return 'No time limit';
  sec = Math.max(0, Number(sec) || 0);
  if(sec <= 0) return 'Expired';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const parts = [];
  if(d) parts.push(`${d}d`);
  if(h || d) parts.push(`${h}h`);
  parts.push(`${m}m`);
  return `${parts.join(' ')} left`;
}

function subxSubscriptionState(s){
  const c = subscriptionPeerCounts(s);
  const reason=String(s?.access?.reason || s?.state_reason || '').toLowerCase();
  if(reason === 'disabled' || !s.enabled) return {label:'Disabled', cls:'disabled', sub:'Disabled by administrator'};
  if(reason === 'expired') return {label:'Blocked', cls:'blocked', sub:'Subscription expired'};
  if(reason === 'data_exhausted') return {label:'Blocked', cls:'blocked', sub:'Data limit reached'};
  if(c.blocked > 0) return {label:'Blocked', cls:'blocked', sub:'One or more configs are blocked'};
  if(c.offline > 0) {
    const allDisabled = c.offline === c.total;
    return {
      label: allDisabled ? 'Disabled' : 'Partly disabled',
      cls: 'disabled',
      sub: allDisabled ? 'All configs are disabled' : `${c.offline} config${c.offline===1?' is':'s are'} disabled`
    };
  }
  if(c.total > 0) return {label:'Ready', cls:'online', sub:'All configs are enabled'};
  return {label:'No configs', cls:'offline', sub:'Add at least one config'};
}

function subxTimeHint(s){
  const ttl = s.ttl_seconds == null ? null : Number(s.ttl_seconds || 0);
  if(s.start_on_first_use && !s.first_used_at && ttl !== 0) return 'Starts on first use';
  if(ttl !== null && ttl <= 0) return 'Time limit reached';
  if(s.expires_at) return `Expires ${subDate(s.expires_at,s.expires_at_display)}`;
  if(ttl === null) return 'No expiry limit';
  return 'Time remaining';
}

function subxUsagePct(s){
  if(!s.limit_bytes) return 0;
  return Math.max(0, Math.min(100, Math.round(Number(s.usage_pct || 0))));
}

function subxRemainingPct(s){
  return s.limit_bytes ? Math.max(0, 100 - subxUsagePct(s)) : 100;
}

function subxTimePct(s){
  if(s.ttl_seconds == null) return 100;
  return Number(s.ttl_seconds || 0) <= 0 ? 0 : 100;
}

function subxScopeOf(s){
  const locs = s.locations || [];
  const hasNode = locs.some(l => String(l.scope || '').toLowerCase() === 'node');
  const hasLocal = locs.some(l => String(l.scope || '').toLowerCase() !== 'node');
  if(hasNode && hasLocal) return 'mixed';
  if(hasNode) return 'node';
  if(hasLocal) return 'local';
  return 'none';
}

function subxStatusMatch(s, status){
  const st = subxSubscriptionState(s);
  const remPct = subxRemainingPct(s);
  const ttl = s.ttl_seconds == null ? null : Number(s.ttl_seconds || 0);
  if(status === 'all') return true;
  if(status === 'ready') return st.cls === 'online';
  if(status === 'blocked') return st.cls === 'blocked';
  if(status === 'disabled') return st.cls === 'disabled';
  if(status === 'empty') return !(s.locations || []).length;
  if(status === 'low-data') return !!s.limit_bytes && remPct <= 20;
  if(status === 'expiring') return ttl !== null && ttl > 0 && ttl <= 3 * 86400;
  return true;
}

function subxFilterSubs(){
  const q = (SUBX_LIST.q || '').trim().toLowerCase();
  return (SUBS || []).filter(s => {
    if(!subxStatusMatch(s, SUBX_LIST.status)) return false;
    if(novaSubActive() && SUBX_LIST.protocol !== 'all' && novaProtocolGroup(s)!==SUBX_LIST.protocol) return false;
    if(novaSubActive() && SUBX_LIST.country !== 'all' && !novaSubCountries(s).some(c=>c.code===SUBX_LIST.country)) return false;
    if(SUBX_LIST.scope !== 'all'){
      const scope = subxScopeOf(s);
      if(SUBX_LIST.scope === 'mixed'){
        if(scope !== 'mixed') return false;
      } else if(scope !== SUBX_LIST.scope && scope !== 'mixed') {
        return false;
      }
    }
    if(!q) return true;
    const blob = [
      s.name, s.note, s.phone_number, s.telegram_id, s.status,
      ...(s.locations || []).flatMap(l => [
        l.name, l.iface, l.address, l.endpoint, l.location_label,
        l.node_name, l.scope, l.status, l.public_host, ...(novaSubActive() ? [l.country_code,novaCountryName(novaCountryCode(l))] : [])
      ])
    ].map(v => String(v || '').toLowerCase()).join(' ');
    return blob.includes(q);
  });
}

function subxEnsureListTools(){
  if(document.getElementById('subx-list-tools')) return;
  const list = document.getElementById('subs-list');
  if(!list) return;

  const tools = document.createElement('section');
  tools.id = 'subx-list-tools';
  tools.className = 'subx-list-tools';
  tools.innerHTML = `
    <div class="subx-search-pill">
      <i class="fas fa-search"></i>
      <input id="subx-list-search" class="input" placeholder="Search clients, notes, phone, Telegram, IP, or location">
    </div>
    <div class="subx-filter-row" aria-label="Subscription filters">
      <button type="button" class="active" data-sub-filter="all">All</button>
      <button type="button" data-sub-filter="ready">Ready</button>
      <button type="button" data-sub-filter="blocked">Blocked</button>
      <button type="button" data-sub-filter="low-data">Low data</button>
      <button type="button" data-sub-filter="expiring">Expiring</button>
      <button type="button" data-sub-filter="empty">No configs</button>
      <button type="button" data-sub-filter="disabled">Disabled</button>
    </div>
    <div class="subx-filter-row subx-scope-row" aria-label="Location filters">
      <button type="button" class="active" data-sub-scope="all">All locations</button>
      <button type="button" data-sub-scope="local">Local</button>
      <button type="button" data-sub-scope="node">Nodes</button>
      <button type="button" data-sub-scope="mixed">Mixed</button>
    </div>
  `;
  list.parentNode.insertBefore(tools, list);

  const pager = document.createElement('section');
  pager.id = 'subx-pagination';
  pager.className = 'subx-pagination';
  list.parentNode.insertBefore(pager, list.nextSibling);

  document.getElementById('subx-list-search')?.addEventListener('input', e => {
    SUBX_LIST.q = e.target.value || '';
    SUBX_LIST.page = 1;
    renderSubscriptions();
  });

  tools.querySelectorAll('[data-sub-filter]').forEach(btn => {
    btn.addEventListener('click', () => {
      SUBX_LIST.status = btn.dataset.subFilter || 'all';
      SUBX_LIST.page = 1;
      btn.parentElement.querySelectorAll('[data-sub-filter]').forEach(b => b.classList.toggle('active', b === btn));
      renderSubscriptions();
    });
  });

  tools.querySelectorAll('[data-sub-scope]').forEach(btn => {
    btn.addEventListener('click', () => {
      SUBX_LIST.scope = btn.dataset.subScope || 'all';
      SUBX_LIST.page = 1;
      btn.parentElement.querySelectorAll('[data-sub-scope]').forEach(b => b.classList.toggle('active', b === btn));
      renderSubscriptions();
    });
  });
}

function subxActionButtons(s){
  const state = subxSubscriptionState(s);
  const isBlocked = state.cls === 'blocked';
  const isDisabled = !s.enabled || state.cls === 'disabled';
  let toggleButton;
  if(isBlocked){toggleButton = `<button class="subx-icon-btn subscription-power state-blocked" title="Blocked — enable and reset data and timer" aria-label="Blocked subscription. Enable and reset" data-sub-enable="${s.id}"><i class="fas fa-power-off"></i></button>`;}
  else if(isDisabled){toggleButton = `<button class="subx-icon-btn subscription-power state-disabled" title="Disabled — enable and reset data and timer" aria-label="Disabled subscription. Enable and reset" data-sub-enable="${s.id}"><i class="fas fa-power-off"></i></button>`;}
  else{toggleButton = `<button class="subx-icon-btn subscription-power state-ready" title="Ready — disable subscription and stop all configs" aria-label="Ready subscription. Disable" data-sub-disable="${s.id}"><i class="fas fa-power-off"></i></button>`;}
  const mobileOpen = String(SUBX_MOBILE_MANAGE_ID ?? '') === String(s.id);
  return `<button class="subx-mobile-manage-btn" type="button" data-sub-mobile-manage="${s.id}" aria-expanded="${mobileOpen ? 'true' : 'false'}"><span><i class="fas fa-sliders"></i><b>Manage client</b></span><i class="fas fa-chevron-down"></i></button><div class="subx-actions subx-actions-icons" aria-label="Subscription actions">
    <div class="subx-tool-row" aria-label="Subscription tools">
      ${window.RESELLER_PERMISSIONS?.includes('manage_content_protection') ? `<a class="subx-tool-btn" href="/r/adguard?kind=subscriptions&amp;customer=${esc(s.id)}"><i class="fas fa-shield-halved"></i><span>AdGuard</span></a>` : ''}
      <button class="subx-tool-btn subx-logs-box-btn" type="button" title="Open subscription activity history" data-subscription-logs="${s.id}"><i class="fas fa-clock-rotate-left"></i><span>Logs</span></button>
      <button class="subx-tool-btn subx-theme-box-btn" type="button" title="Open Theme Studio for this client's public portal" data-template="${s.id}"><span class="subx-theme-pulse"><i class="fas fa-wand-magic-sparkles"></i></span><span>Theme</span></button>
    </div>
    <div class="subx-action-icon-grid">
      <button class="subx-icon-btn" title="Copy public page link" data-recover-sub-link="${esc(s.id)}"><i class="fas fa-link"></i></button>${toggleButton}
      <button class="subx-icon-btn" title="Reset used data" data-reset-data="${s.id}"><i class="fas fa-gauge-high"></i></button>
      <button class="subx-icon-btn" title="Reset time limit" data-reset-timer="${s.id}"><i class="fas fa-clock-rotate-left"></i></button>
      <button class="subx-icon-btn" title="Manage inbounds" data-inbounds="${s.id}"><i class="fas fa-network-wired"></i></button>
      <button class="subx-icon-btn" title="Edit client" data-edit="${s.id}"><i class="fas fa-pen"></i></button>
      <button class="subx-icon-btn" title="Diagnose access" data-sub-diagnose="${s.id}"><i class="fas fa-stethoscope"></i></button><button class="subx-icon-btn" title="View details" data-more="${s.id}"><i class="fas fa-circle-info"></i></button>
      <button class="subx-icon-btn danger" title="Delete subscription" data-del="${s.id}"><i class="fas fa-trash"></i></button>
    </div>
  </div>`;
}

function rowHtml(s){
  const locs = s.locations || [];
  const state = subxSubscriptionState(s);
  const locCount = uniqueLocationCount(s);
  const inboundText = locs.length
    ? `${locs.length} config${locs.length > 1 ? 's' : ''}`
    : 'No config attached';

  const used = fmtBytes(s.used_bytes || 0);
  const unlimited = !!s.unlimited || (!window.RESELLER_PERMISSIONS && !s.limit_bytes);
  const dataHeadline = unlimited
    ? `${used} used`
    : `${fmtBytes(s.remaining_bytes || 0)} left`;

  const dataDetail = unlimited
    ? 'No data cap'
    : `${used} used · ${fmtBytes(s.limit_bytes)} limit`;

  const timeInfo = subscriptionTimePresentation(s);
  const timeHeadline = timeInfo.value;
  const timeDetail = timeInfo.hint;

  const dataPct = unlimited ? 100 : subxRemainingPct(s);
  const timePct = timeInfo.percent;
  const note = s.note || 'Multi-location client';
  const connection = subscriptionConnectionPresentation(s);
  const scope = subxScopeOf(s);
  const scopeText =
    scope === 'mixed' ? 'Local + nodes' :
    scope === 'node' ? 'Nodes only' :
    scope === 'local' ? 'Local only' :
    'No location yet';

  if(novaSubActive())return novaSubscriptionRow(s);
  if(document.documentElement.dataset.design === 'modern'){
    const network = locs.map(loc => subscriptionLogSourceName(loc));
    const contact = [s.phone_number, s.telegram_id ? `Telegram: ${s.telegram_id}` : ''].filter(Boolean).join(' · ');
    return `<article class="subscription-card subscription-bar state-${esc(state.cls)}" data-sub="${s.id}">
      <header class="subscription-bar-identity"><div class="subscription-avatar" aria-hidden="true">${esc((s.name || '?').slice(0,2).toUpperCase())}</div><div><h2>${esc(s.name)}</h2><p>${esc(note)}</p><small>${esc(contact || 'Client #'+s.id)}</small>${s.reseller_owner ? `<small class="iface-reseller-assignment">Reseller · ${esc(s.reseller_owner.username)}</small>` : ''}</div></header>
      <div class="subscription-bar-status"><span class="subscription-label">Access & connection</span><span class="subx-state-pill ${esc(state.cls)}"><i class="fas ${subxIconForState(state.cls)}"></i>${esc(state.label)}</span><span class="subscription-connection ${esc(connection.cls)}" title="${esc(connection.detail)}"><i class="fas fa-circle"></i>${esc(connection.label)}</span><small>${esc(state.sub)}</small></div>
      <div class="subscription-bar-meter"><span class="subscription-label">Data remaining</span><strong>${esc(dataHeadline)}</strong><meter min="0" max="100" value="${Math.max(0,Math.min(100,dataPct))}" aria-label="Data remaining"></meter><small>${esc(dataDetail)}</small></div>
      <div class="subscription-bar-meter"><span class="subscription-label">${esc(timeInfo.title)}</span><strong>${esc(timeHeadline)}</strong><meter min="0" max="100" value="${Math.max(0,Math.min(100,timePct))}" aria-label="Time remaining"></meter><small>${esc(timeDetail)}</small></div>
      <div class="subscription-bar-network"><span class="subscription-label">Network</span><strong>${esc(inboundText)}</strong><span>${locCount} location${locCount===1?'':'s'} · ${esc(scopeText)}</span><div class="subscription-locations">${network.length?network.map(n=>`<small>${esc(n)}</small>`).join(''):'<small>No configuration attached</small>'}</div></div>
      <footer class="subscription-bar-actions"><button type="button" data-edit="${s.id}" class="subscription-edit"><i class="fas fa-pen"></i><span>Edit</span></button><button type="button" data-recover-sub-link="${esc(s.id)}" title="Copy public portal link"><i class="fas fa-link"></i><span>Portal</span></button><button type="button" data-inbounds="${s.id}" title="Manage attached configurations"><i class="fas fa-network-wired"></i><span>Configs</span></button><details class="subscription-menu"><summary aria-label="More client actions"><i class="fas fa-ellipsis"></i><span>More</span></summary>${modernSubscriptionActions(s)}</details></footer>
    </article>`;
  }

  const mobileActionsOpen = String(SUBX_MOBILE_MANAGE_ID ?? '') === String(s.id);
  return `<article class="subx-row subx-row-line state-${state.cls}${mobileActionsOpen ? ' subx-mobile-actions-open' : ''}" data-sub="${s.id}">
    <div class="subx-line-id">
      <div class="subx-name"><i class="fas fa-user-shield"></i><span>${esc(s.name)}</span></div>
      <div class="subx-note">${esc(note)}</div>${s.reseller_owner ? `<small class="iface-reseller-assignment">Reseller · ${esc(s.reseller_owner.username)}</small>` : ''}
      <div class="subx-client-connection ${esc(connection.cls)}" title="${esc(connection.title || '')}">
        <span class="subx-conn-dot" aria-hidden="true"></span>
        <span class="subx-conn-copy"><b>${esc(connection.label)}</b><small>${esc(connection.detail)}</small></span>
      </div>
    </div>

    <div class="subx-line-body">
      <div class="subx-line-top">
        <span><i class="fas fa-location-dot"></i> ${locCount} location${locCount === 1 ? '' : 's'} · ${esc(inboundText)}</span>
        <span><i class="fas fa-layer-group"></i> ${esc(scopeText)}</span>
        <span><i class="fas fa-database"></i> ${used} used · ${unlimited ? 'No data cap' : esc(fmtBytes(s.limit_bytes)) + ' limit'}</span>
        <span><i class="fas ${unlimited ? 'fa-play-circle' : 'fa-hourglass-half'}"></i> ${esc(timeInfo.top)}</span>
      </div>

      <div class="subx-bars">
        <div class="subx-hbar data" title="${esc(dataHeadline + ' · ' + dataDetail)}">
          <span class="subx-hbar-label">
            <b>Data</b>
            <span class="subx-hbar-copy">
              <strong>${esc(dataHeadline)}</strong>
              <em>${esc(dataDetail)}</em>
            </span>
          </span>
          <i style="width:${Math.max(3, dataPct)}%"></i>
        </div>

        <div class="subx-hbar time" title="${esc(timeHeadline + ' · ' + timeDetail)}">
          <span class="subx-hbar-label">
            <b>${esc(timeInfo.title)}</b>
            <span class="subx-hbar-copy">
              <strong>${esc(timeHeadline)}</strong>
              <em>${esc(timeDetail)}</em>
            </span>
          </span>
          <i style="width:${Math.max(3, timePct)}%"></i>
        </div>
      </div>
    </div>

    <div class="subx-line-state">
      <span class="subx-state-pill ${state.cls}">
        <i class="fas ${subxIconForState(state.cls)}"></i>${esc(state.label)}
      </span>
      <small class="subx-policy-note">${esc(state.sub)}</small>
    </div>

    ${subxActionButtons(s)}
  </article>`;
}


function subxPatchNode(oldNode,newNode){
  if(oldNode.nodeType!==newNode.nodeType || oldNode.nodeName!==newNode.nodeName){oldNode.replaceWith(newNode);return;}
  if(oldNode.nodeType!==1){if(oldNode.nodeValue!==newNode.nodeValue)oldNode.nodeValue=newNode.nodeValue;return;}
  for(const attr of [...oldNode.attributes])if(!newNode.hasAttribute(attr.name))oldNode.removeAttribute(attr.name);
  for(const attr of [...newNode.attributes])if(oldNode.getAttribute(attr.name)!==attr.value)oldNode.setAttribute(attr.name,attr.value);
  const before=[...oldNode.childNodes],after=[...newNode.childNodes];
  for(let i=0;i<Math.max(before.length,after.length);i++){
    if(!after[i])before[i].remove();else if(!before[i])oldNode.append(after[i]);else subxPatchNode(before[i],after[i]);
  }
}
function subxUpdateRows(list,html){
  if(window.WGWorkspace)return window.WGWorkspace.rows(list,html,el=>el.dataset.sub,window.applyResellerPermissions);
  const template=document.createElement('template');template.innerHTML=html;
  if(window.applyResellerPermissions)window.applyResellerPermissions(template.content);
  const existing=new Map([...list.children].filter(el=>el.dataset.sub).map(el=>[el.dataset.sub,el]));
  const wanted=new Set();
  [...template.content.children].forEach((next,index)=>{
    const id=next.dataset.sub;let node=id&&existing.get(id);
    if(node){wanted.add(node);subxPatchNode(node,next);}else{node=next;wanted.add(node);}
    if(list.children[index]!==node)list.insertBefore(node,list.children[index]||null);
  });
  for(const node of [...list.children])if(!wanted.has(node))node.remove();
}

// Nova presentation only: derived from the same authorized, owner-filtered response.
function novaSubscriptionInsights(filteredCount){
  const el=$('#nova-sub-filtered');if(el)el.textContent=`${filteredCount} of ${SUBS.length}`;
  const used=$('#nova-sub-total-usage');if(used)used.textContent=fmtBytes(SUBS.reduce((a,s)=>a+Math.max(0,Number(s.used_bytes)||0),0));
  if(!novaSubActive())return;
  $$('#nova-sub-filter-host [data-sub-filter]').forEach(btn=>{
    let count=btn.querySelector('.nova-sub-filter-count');if(!count){count=document.createElement('span');count.className='nova-sub-filter-count';btn.append(count);}
    count.textContent=String(SUBS.filter(s=>subxStatusMatch(s,btn.dataset.subFilter)).length);
    btn.setAttribute('aria-pressed',String(btn.dataset.subFilter===SUBX_LIST.status));
  });
  $$('#nova-sub-scope-host [data-sub-scope]').forEach(btn=>btn.setAttribute('aria-pressed',String(btn.dataset.subScope===SUBX_LIST.scope)));
  novaCountryFilters();
  novaLifeInsights();
}
function renderSubscriptions(){
  subxEnsureListTools();
  const list = document.getElementById('subs-list');
  const empty = document.getElementById('subs-empty');
  const pager = document.getElementById('subx-pagination');
  if(!list) return;

  if(novaSubActive() && SUBX_LIST.country!=='all' && !SUBS.some(s=>novaSubCountries(s).some(c=>c.code===SUBX_LIST.country)))SUBX_LIST.country='all';
  if(novaSubActive() && NOVA_HAVE_DATA && SUBX_LIST.protocol==='unknown' && !SUBS.some(s=>novaProtocolGroup(s)==='unknown'))SUBX_LIST.protocol='all';
  const filtered = subxFilterSubs();
  if(novaSubActive() && NOVA_SORT==='name')filtered.sort((a,b)=>String(a.name||'').localeCompare(String(b.name||'')));
  if(novaSubActive() && NOVA_SORT==='usage')filtered.sort((a,b)=>(Number(b.used_bytes)||0)-(Number(a.used_bytes)||0));
  if(novaSubActive() && NOVA_SORT==='expiry')filtered.sort((a,b)=>novaExpirySort(a)-novaExpirySort(b));
  if(novaSubActive() && NOVA_SORT==='created')filtered.sort((a,b)=>(Date.parse(b.created_at)||0)-(Date.parse(a.created_at)||0));
  const total = filtered.length;
  novaArrangeDirectory();
  novaSubscriptionInsights(total);
  const perPage = Math.max(1, Number(SUBX_LIST.perPage || 8));
  const pages = Math.max(1, Math.ceil(total / perPage));
  SUBX_LIST.page = Math.max(1, Math.min(Number(SUBX_LIST.page || 1), pages));
  const start = (SUBX_LIST.page - 1) * perPage;
  const rows = filtered.slice(start, start + perPage);

  if(novaSubActive()&&!rows.some(s=>String(s.id)===NOVA_SELECTED))NOVA_SELECTED=rows.length?String(rows[0].id):null;
  subxUpdateRows(list,rows.map(rowHtml).join(''));
  novaRefreshViews();

  if(empty){
    empty.hidden = true;
    empty.style.display = 'none';
  }

  if(novaSubActive() && !NOVA_HAVE_DATA){
    list.innerHTML=novaInitialState();
  } else if(total <= 0 && novaSubActive()){
    list.innerHTML=`<div class="nova-life-empty"><i class="fas ${SUBS.length?'fa-filter-circle-xmark':'fa-users'}" aria-hidden="true"></i><strong>${SUBS.length?'No matching clients':'No subscriptions yet'}</strong><p>${SUBS.length?'Adjust the filters or clear your search.':'Create a client to manage access and configurations.'}</p>${SUBS.length?'<button type="button" data-nova-clear>Clear filters</button>':''}</div>`;
  } else if(total <= 0){
    list.innerHTML = `<div class="subx-empty subx-filter-empty">
      <i class="fas fa-filter-circle-xmark"></i>
      <b>No matching subscriptions</b>
      <span>Try clearing search or choosing a different filter.</span>
    </div>`;
  }

  if(pager){
    const from = total ? start + 1 : 0;
    const to = Math.min(start + perPage, total);
    const markup = `
      <div class="subx-page-info">${from}-${to} of ${total} clients</div>
      <div class="subx-page-controls">
        <button type="button" data-page-first aria-label="First page" ${SUBX_LIST.page<=1?'disabled':''}><i class="fas fa-angles-left"></i></button>
        <button type="button" data-page-prev aria-label="Previous page" ${SUBX_LIST.page<=1?'disabled':''}><i class="fas fa-chevron-left"></i></button>
        <span>Page <b aria-current="page">${SUBX_LIST.page}</b> of <b>${pages}</b></span>
        <button type="button" data-page-next aria-label="Next page" ${SUBX_LIST.page>=pages?'disabled':''}><i class="fas fa-chevron-right"></i></button>
        <button type="button" data-page-last aria-label="Last page" ${SUBX_LIST.page>=pages?'disabled':''}><i class="fas fa-angles-right"></i></button>
        <select id="subx-per-page" class="input" aria-label="Clients per page">
          ${[5,8,12,20,50].map(n=>`<option value="${n}" ${n===perPage?'selected':''}>${n} / page</option>`).join('')}
        </select>
      </div>
    `;
    if(window.WGWorkspace){if(!window.WGWorkspace.html(pager,markup))return;}else pager.innerHTML=markup;
    pager.querySelector('[data-page-first]')?.addEventListener('click',()=>{SUBX_LIST.page=1;renderSubscriptions();});
    pager.querySelector('[data-page-prev]')?.addEventListener('click',()=>{SUBX_LIST.page--;renderSubscriptions();});
    pager.querySelector('[data-page-next]')?.addEventListener('click',()=>{SUBX_LIST.page++;renderSubscriptions();});
    pager.querySelector('[data-page-last]')?.addEventListener('click',()=>{SUBX_LIST.page=pages;renderSubscriptions();});
    pager.querySelector('#subx-per-page')?.addEventListener('change',e=>{
      SUBX_LIST.perPage = Number(e.target.value || 8);
      try{localStorage.setItem('subx-per-page', String(SUBX_LIST.perPage));}catch(_){}
      SUBX_LIST.page = 1;
      renderSubscriptions();
    });
  }
}

let SUBS_FORCE_WAITERS = [];
function subscriptionRefreshPaused(){
  return document.hidden || modalIsOpen() || detailsIsOpen() || window.WGSubscriptionPaused ||
    !!document.querySelector('#subs-list .is-busy, #subs-list .is-updating, #nova-client-workspace .is-busy, #nova-client-workspace .is-updating, .nova-sub-menu[open]') ||
    !!document.activeElement?.matches('#subs-list input, #subs-list select, #subs-list textarea, #subx-pagination select');
}
function subscriptionRefreshError(code){
  return Object.assign(new Error(code), {refreshCode:code});
}
function subscriptionRefreshStatus(code){
  const labels={auth:'Sign in again to refresh',forbidden:'Refresh not permitted',timeout:'Refresh timed out',network:'Connection unavailable',server:'Server unavailable',rate:'Refresh rate limited',response:'Unexpected server response',render:'Display update failed'};
  const label=labels[code]||labels.network;
  const status=document.getElementById('subx-live-state');
  setLiveState(label+(SUBS_LAST_SUCCESS?(code==='render'?' · refresh incomplete':' · stale data'):''), 'error');
  if(status)status.title=label+' · '+(SUBS_LAST_SUCCESS?'Last successful refresh: '+nowClock(SUBS_LAST_SUCCESS):'No successful refresh yet');
}

async function loadSubs(opts={}){

  if(SUBS_LOADING){
    if(opts.force)return new Promise(resolve=>SUBS_FORCE_WAITERS.push(resolve));
    return;
  }
  if(!opts.force && subscriptionRefreshPaused()) return;
  SUBS_LOADING = true;
  let phase='request';
  let timeoutId;
  let controller;
  try {
    if(!SUBS_LAST_SUCCESS) {
      setLiveState('Loading…', 'loading');
      if(novaSubActive()&&!NOVA_HAVE_DATA){phase='render';NOVA_INITIAL_ERROR=false;renderSubscriptions();phase='request';}
    }
    controller = new AbortController();
    timeoutId = setTimeout(()=>controller.abort(), 15000);
    const sync = window.WGInventorySync?.prepare('/api/subscriptions','subscriptions',{fresh:!!opts.force,signal:controller.signal});
    const r = await fetch('/api/subscriptions', {credentials:'same-origin', cache:'no-store', signal:controller.signal, headers:sync?.headers});
    if(!r.ok)sync?.invalidate();
    if(r.status===401 || (r.redirected && /\/(?:login|register)\/?$/.test(new URL(r.url,location.href).pathname))) throw subscriptionRefreshError('auth');
    if(r.status===403) throw subscriptionRefreshError('forbidden');
    if(r.status===429) throw subscriptionRefreshError('rate');
    if(!r.ok) throw subscriptionRefreshError(r.status>=500?'server':'response');
    let j;
    try { j=sync?await sync.read(r):await r.json(); } catch(err) { if(controller.signal.aborted)throw err;throw subscriptionRefreshError('response'); }
    if(!Array.isArray(j?.subscriptions) || j.subscriptions.some(s=>!s || typeof s!=='object' || s.id==null))throw subscriptionRefreshError('response');
    clearTimeout(timeoutId);
    if(!opts.force && subscriptionRefreshPaused())return;
    phase='render';
    const next = j.subscriptions;
    if(next[0]?.display_timezone && typeof window.wgPanelApplyTimezone === 'function') window.wgPanelApplyTimezone(next[0].display_timezone, false);
    const nextJson = JSON.stringify(next);
    SUBS = next;
    NOVA_HAVE_DATA=true;
    if(novaSubActive())novaReadLocation();
    const repairClient=new URLSearchParams(location.search).get('diagnosis_client');
    if(repairClient&&!window.__diagnosisClientOpened){
      window.__diagnosisClientOpened=true;
      const cleanURL=new URL(location.href);cleanURL.searchParams.delete('diagnosis_client');history.replaceState(history.state,'',cleanURL);
      if(SUBS.some(s=>String(s.id)===repairClient))setTimeout(()=>openDiagnosisClient(repairClient),0);
      else toastBad('The requested client is unavailable. It may have been removed.');
    }
    if(SUBX_MOBILE_MANAGE_ID != null && !SUBS.some(x => String(x.id) === String(SUBX_MOBILE_MANAGE_ID))){
      SUBX_MOBILE_MANAGE_ID = null;
    }

    if(opts.force&&novaSubActive()){novaClearNetwork();novaClearActivity();NOVA_WORKSPACE_KEY='';}
    if(opts.force || nextJson !== SUBS_LAST_JSON){
      renderSubscriptions();
      SUBS_LAST_JSON = nextJson;
    }

    const totalEl = $('#st-total');
    const inboundEl = $('#st-inbounds');
    const blockedEl = $('#st-blocked');
    if(totalEl) totalEl.textContent = SUBS.length;
    if(inboundEl) inboundEl.textContent = SUBS.reduce((a,s)=>a+(s.locations||[]).length,0);
    if(blockedEl) blockedEl.textContent = SUBS.reduce((a,s)=> a + (subxSubscriptionState(s).cls === 'blocked' ? 1 : 0), 0);
    const updateSummary=(selector,value)=>{const el=$(selector);if(el)el.textContent=value;};
    updateSummary('#st-enabled',SUBS.filter(s=>s.enabled && s.access?.allowed===true).length);
    updateSummary('#st-disabled',SUBS.filter(s=>!s.enabled).length);
    updateSummary('#st-unassigned',SUBS.filter(s=>!(s.locations||[]).length).length);
    updateSummary('#st-used',fmtBytes(SUBS.reduce((sum,s)=>sum+Math.max(0,Number(s.used_bytes)||0),0)));
    updateSummary('#st-modern-total',SUBS.length);
    updateSummary('#st-modern-inbounds',SUBS.reduce((sum,s)=>sum+(s.locations||[]).length,0));
    updateSummary('#st-modern-blocked',SUBS.filter(s=>s.access?.allowed===false || !s.enabled).length);
    updateSummary('#st-expired',SUBS.filter(s=>s.access?.reason==='expired').length);
    updateSummary('#st-exhausted',SUBS.filter(s=>s.access?.reason==='data_exhausted').length);

    if(detailsIsOpen()){
      const openId = $('#details-modal')?.dataset?.sid;
      const current = SUBS.find(x=>String(x.id)===String(openId));
      if(current) renderDetails(current, {keepOpen:true});
    }
    SUBS_FAILURES = 0;
    SUBS_LAST_SUCCESS = new Date();
    setLiveState('Up to date');
    const status = document.getElementById('subx-live-state');
    if(status) status.title = `Last successful refresh: ${nowClock(SUBS_LAST_SUCCESS)}`;
  } catch(err) {
    SUBS_FAILURES = Math.min(SUBS_FAILURES + 1, 3);
    const code=err?.refreshCode || (phase==='render'?'render':controller?.signal.aborted?'timeout':'network');
    if(code==='render') SUBS_LAST_JSON=''; // retry a failed render even if the payload is unchanged
    subscriptionRefreshStatus(code);
    if(novaSubActive()&&!NOVA_HAVE_DATA){NOVA_INITIAL_ERROR=true;try{renderSubscriptions();}catch(_){/* retain error indicator */}}
  } finally {
    clearTimeout(timeoutId);
    SUBS_LOADING = false;
    if(SUBS_FORCE_WAITERS.length){
      const waiting=SUBS_FORCE_WAITERS.splice(0);
      loadSubs({force:true}).finally(()=>waiting.forEach(resolve=>resolve()));
    }
  }
}

setTimeout(()=>renderSubscriptions(), 0);

window.addEventListener('wgpanel:timezone-change',()=>{
  SUBS_LAST_JSON='';
  loadSubs({force:true}).catch(()=>{});
});





document.addEventListener('keydown', e=>{ if(e.key==='Escape' && OPEN_SUBSCRIPTION_LOGS_SID){ closeSubscriptionLogs(); } });


(() => {
  'use strict';
  const q=(s,r=document)=>r.querySelector(s), qa=(s,r=document)=>[...r.querySelectorAll(s)];
  const DEFAULT_ROUTES=['0.0.0.0/0','::/0'];
  const excludedDetected=new Set();

  function uniqueRoutes(value){
    const raw=Array.isArray(value)?value:String(value||'').split(',');
    const out=[];
    for(const part of raw){const route=String(part||'').trim();if(route&&!out.includes(route))out.push(route)}
    return out;
  }
  function normalizeRoute(route){
    route=String(route||'').trim().replace(/^\[|\]$/g,'');
    if(!route)return'';
    if(!route.includes('/')) route += route.includes(':') ? '/128' : '/32';
    const slash=route.lastIndexOf('/');
    const address=route.slice(0,slash), prefix=Number(route.slice(slash+1));
    if(!Number.isInteger(prefix))return'';
    if(address.includes(':')) return prefix>=0&&prefix<=128&&/^[0-9a-fA-F:.]+$/.test(address)?`${address}/${prefix}`:'';
    const octets=address.split('.');
    return prefix>=0&&prefix<=32&&octets.length===4&&octets.every(v=>/^\d{1,3}$/.test(v)&&Number(v)>=0&&Number(v)<=255)?`${octets.map(Number).join('.')}/${prefix}`:'';
  }
  function validRoute(route){return !!normalizeRoute(route)}
  function allowedInput(){return q('#sub-allowed-ips-value')||q('#sub-form [name="allowed_ips"]')}
  function routes(){return uniqueRoutes(allowedInput()?.value)}
  function detected(){return uniqueRoutes(q('#sub-internal-networks')?.value)}
  function setRoutes(next,{silent=false}={}){
    const input=allowedInput(); if(!input)return;
    input.value=uniqueRoutes(next).join(', ');
    if(!silent){input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}))}
    render(); updateSummary();
  }
  function addRoute(route,{detectedRoute=false}={}){
    route=normalizeRoute(route);
    if(!route){showError('Enter a valid IPv4 or IPv6 CIDR route, for example 192.168.1.0/24 or fd00::/8.');return false}
    if(detectedRoute)excludedDetected.delete(route);
    setRoutes([...routes(),route]);showError('');return true;
  }
  function addRoutes(value){
    const parts=String(value||'').split(/[\n,]+/).map(v=>v.trim()).filter(Boolean);
    if(!parts.length)return false;
    let ok=true;
    for(const part of parts)if(!addRoute(part))ok=false;
    return ok;
  }
  function removeRoute(route){
    if(detected().includes(route)&&q('#sub-include-internal-network')?.checked)excludedDetected.add(route);
    setRoutes(routes().filter(v=>v!==route));
  }
  function showError(text){const el=q('#sub-route-error');if(!el)return;el.textContent=text||'';el.hidden=!text}
  function routeChip(route){
    const isDetected=detected().includes(route);
    return `<span class="adv8-route-chip ${isDetected?'detected':''}" data-route="${escapeHtml(route)}"><span>${escapeHtml(route)}</span>${isDetected?'<small class="route-origin">detected</small>':''}<button type="button" aria-label="Remove ${escapeHtml(route)}" title="Remove route"><i class="fas fa-times"></i></button></span>`;
  }
  function escapeHtml(v){return String(v??'').replace(/[&<>"]/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[ch]))}
  function renderChips(){
    const mount=q('#sub-route-chips');if(!mount)return;
    const all=routes();
    mount.innerHTML=all.length?all.map(routeChip).join(''):'<span class="adv8-route-chip empty"><span>No routes added</span></span>';
    qa('.adv8-route-chip[data-route] button',mount).forEach(btn=>btn.addEventListener('click',()=>removeRoute(btn.closest('[data-route]').dataset.route)));
  }
  function renderDetected(){
    const count=q('#sub-auto-network-count'),note=q('#sub-auto-network-note'),tray=q('#sub-detected-network-tray');
    const found=detected(), current=routes(), enabled=!!q('#sub-include-internal-network')?.checked;
    if(count)count.textContent=`${found.length} found`;
    if(note)note.textContent=found.length
      ? (enabled ? `${found.filter(route=>current.includes(route)).length} detected route${found.length===1?'':'s'} currently included. Remove any chip above or use the quick chips below to exclude them.` : 'Turn this on to append detected local and selected-node networks as removable chips.')
      : 'Select interfaces below to detect their local and node networks.';
    if(tray){
      if(!found.length){tray.innerHTML='<span class="advanced-guide-empty-detected"><i class="fas fa-circle-info"></i><span>Select interfaces to reveal local or node private networks here.</span></span>';}
      else {
        const available=found.filter(route=>!current.includes(route));
        if(!available.length){ tray.innerHTML=''; tray.hidden=true; }
        else {
          tray.hidden=false;
          tray.innerHTML = available.map(route=>`<button type="button" class="advanced-guide-detected-chip" data-route="${escapeHtml(route)}"><i class="fas fa-plus"></i><span>${escapeHtml(route)}</span><small>Add</small></button>`).join('');
          qa('.advanced-guide-detected-chip',tray).forEach(btn=>btn.addEventListener('click',()=>{addRoute(btn.dataset.route,{detectedRoute:true});render();updateSummary()}));
        }
      }
    }
  }
  function render(){renderChips();renderDetected()}
  function applyDetected(){
    const toggle=q('#sub-include-internal-network');if(!toggle)return;
    const found=detected();
    if(toggle.checked){setRoutes([...routes(),...found.filter(route=>!excludedDetected.has(route))],{silent:true})}
    else{setRoutes(routes().filter(route=>!found.includes(route)),{silent:true});excludedDetected.clear()}
    const input=allowedInput();input?.dispatchEvent(new Event('change',{bubbles:true}));render();updateSummary();
  }
  function refreshNetworks(){
    const input=q('#sub-internal-networks');if(!input)return;
    let found=[];
    try{found=typeof detectSelectedSubscriptionNetworks==='function'?detectSelectedSubscriptionNetworks():[]}catch(_){found=[]}
    input.value=uniqueRoutes(found).join(', ');
    for(const route of [...excludedDetected])if(!found.includes(route))excludedDetected.delete(route);
    if(q('#sub-include-internal-network')?.checked)applyDetected();else render();
  }
  function updateSummary(){
    const summary=q('#adv8-summary');if(!summary)return;
    const parts=[];
    const current=routes();
    if(current.join(', ')!==DEFAULT_ROUTES.join(', '))parts.push(`${current.length} route${current.length===1?'':'s'}`);
    const endpoint=q('#sub-form [name="endpoint"]')?.value?.trim();const fixed=q('#sub-peer-endpoint')?.value?.trim();
    if(endpoint||fixed)parts.push('endpoint override');
    const dns=q('#sub-form [name="dns"]')?.value?.trim(),mtu=q('#sub-form [name="mtu"]')?.value?.trim(),keep=q('#sub-form [name="persistent_keepalive"]')?.value?.trim();
    if(dns||mtu||keep)parts.push('client override');
    summary.textContent=parts.length?parts.join(' · '):'Using interface defaults';
  }
  function state(){return {routes:routes(),include_internal_network:!!q('#sub-include-internal-network')?.checked,excluded_detected:[...excludedDetected],peer_name_prefix:q('#sub-form [name="peer_name_prefix"]')?.value||'',endpoint:q('#sub-form [name="endpoint"]')?.value||'',peer_endpoint:q('#sub-peer-endpoint')?.value||'',persistent_keepalive:q('#sub-form [name="persistent_keepalive"]')?.value||'',mtu:q('#sub-form [name="mtu"]')?.value||'',dns:q('#sub-form [name="dns"]')?.value||''}}
  function applyState(data={}){
    const set=(sel,val)=>{const el=q(sel);if(el)el.value=val??''};
    setRoutes(Array.isArray(data.routes)?data.routes:uniqueRoutes(data.allowed_ips||DEFAULT_ROUTES),{silent:true});
    set('#sub-form [name="peer_name_prefix"]',data.peer_name_prefix);set('#sub-form [name="endpoint"]',data.endpoint);set('#sub-peer-endpoint',data.peer_endpoint);set('#sub-form [name="persistent_keepalive"]',data.persistent_keepalive);set('#sub-form [name="mtu"]',data.mtu);set('#sub-form [name="dns"]',data.dns);
    excludedDetected.clear();for(const r of data.excluded_detected||[])excludedDetected.add(r);
    const toggle=q('#sub-include-internal-network');if(toggle)toggle.checked=!!data.include_internal_network;
    refreshNetworks();render();updateSummary();
  }

  try{window.getSelectedInternalNetworks=()=>q('#sub-include-internal-network')?.checked?detected().filter(route=>routes().includes(route)):[];window.setSelectedInternalNetworks=value=>{const wanted=uniqueRoutes(value);setRoutes([...routes().filter(route=>!detected().includes(route)),...wanted],{silent:true});render()};window.renderAutoNetworkChooser=renderDetected;window.updateAutoNetworkPreview=renderDetected;window.subApplyInternalNetworksToAllowed=applyDetected;window.refreshSubscriptionInternalNetworks=refreshNetworks}catch(_){ }

  function wire(){
    const editor=q('#sub-route-editor');if(!editor||editor.dataset.wired==='1')return;editor.dataset.wired='1';const autoToggle=q('#sub-include-internal-network');if(autoToggle)autoToggle.dataset.autoNetworkWired='1';
    q('#sub-route-add')?.addEventListener('click',()=>{const entry=q('#sub-route-entry');if(addRoutes(entry?.value)){entry.value='';entry.focus()}});
    q('#sub-route-entry')?.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===','){e.preventDefault();if(addRoutes(e.currentTarget.value)){e.currentTarget.value=''}}});
    q('#sub-route-reset')?.addEventListener('click',()=>{excludedDetected.clear();const toggle=q('#sub-include-internal-network');if(toggle)toggle.checked=false;setRoutes(DEFAULT_ROUTES)});
    q('#sub-include-internal-network')?.addEventListener('change',()=>{if(q('#sub-include-internal-network').checked)excludedDetected.clear();applyDetected()});
    q('#new-defaults')?.addEventListener('toggle',updateSummary);
    qa('#new-defaults input').forEach(el=>el.addEventListener('input',updateSummary));
    const modal=q('#sub-modal');if(modal)new MutationObserver(()=>{if(modal.getAttribute('aria-hidden')==='false'){setTimeout(()=>{const input=allowedInput();if(input&&!input.value)input.value=DEFAULT_ROUTES.join(', ');refreshNetworks();render();updateSummary()},0)}}).observe(modal,{attributes:true,attributeFilter:['aria-hidden']});
    render();refreshNetworks();updateSummary();
  }
  wire();
  window.SubscriptionAdvancedV9={getState:state,applyState,refresh:refreshNetworks,getRoutes:routes,setRoutes,getSelectedInternalNetworks:()=>q('#sub-include-internal-network')?.checked?detected().filter(route=>routes().includes(route)):[]};
})();


(() => {
  'use strict';
  const q=(s,r=document)=>r.querySelector(s), qa=(s,r=document)=>[...r.querySelectorAll(s)];
  const defaults={nova_room:true,font_family:'rounded',background_pattern:'none',layout:'ps5',background:'orbits',display_mode:'hybrid',animation:'cinematic',entrance_animation:'stagger',hover_animation:'lift',toast_style:'pill',toast_position:'bottom_center',toast_motion:'slide',toast_duration:2200,accent:'violet',primary_color:'#7661ed',secondary_color:'#63a5ff',online_color:'#568eff',offline_color:'#94a3b8',warning_color:'#f59e0b',danger_color:'#ef4444',pill_color:'#64748b',action_color:'#7661ed',custom_primary:'#7661ed',custom_secondary:'#63a5ff',surface:'glass',radius:'rounded',shadow:'deep',density:'comfortable',page_width:'wide',config_style:'cards',config_columns:'two',section_order:'usage_first',module_order:['configs','usage','install','support'],module_enabled:{configs:true,usage:true,install:true,support:true},module_sizes:{configs:'auto',usage:'auto',install:'auto',support:'auto'},module_mobile:{configs:'auto',usage:'auto',install:'auto',support:'auto'},module_surface:{configs:'auto',usage:'auto',install:'auto',support:'auto'},module_spacing:{configs:'auto',usage:'auto',install:'auto',support:'auto'},module_radius:{configs:'auto',usage:'auto',install:'auto',support:'auto'},module_heading:{configs:'auto',usage:'auto',install:'auto',support:'auto'},module_mobile_position:{configs:'auto',usage:'auto',install:'auto',support:'auto'},module_gap:'standard',support_style:'buttons',theme_default:'auto',hero_style:'banner',button_style:'solid',font_scale:'standard',background_intensity:86,card_opacity:82,motion_speed:125,motion_intensity:150,particle_density:90,stat_size:'standard',show_quick_stats:true,show_percentage:true,show_used_detail:true,show_install:true,show_wg_apps:true,show_awg_desktop:true,show_awg_mobile:true,show_amnezia_vpn:true,show_support:true,show_live_badge:true,show_status_badge:true,show_location_country:true,show_download_action:true,show_copy_action:true,show_theme_action:true,show_section_descriptions:true,show_admin_notice:false,notice_title:'Service notice',notice_text:'',notice_tone:'info',notice_style:'banner',notice_position:'after_summary',title_align:'left',logo_size:'medium',portal_label:'Secure WireGuard portal',portal_title:'',portal_subtitle:'Your account is ready. Install WireGuard, then scan QR or import a config.',portal_icon:'fas fa-bolt',usage_title:'Usage overview',configs_title:'Configs',install_title:'Install WireGuard',support_title:'Support',support:{telegram:'',whatsapp:'',phone:'',email:'',website:'',instagram:''}};
  const labels={layout:{ps5:'PS5',mac:'macOS',app:'Desktop app',compact:'Compact',minimal:'Minimal',showcase:'Showcase',aurora:'PS5',cards:'macOS',console:'Desktop app',split:'Showcase',profile:'Showcase',executive:'macOS',flow:'Minimal'},background:{aurora:'Aurora',waves:'Waves',network:'Network',orbits:'Orbits',mesh:'Mesh',nebula:'Nebula',lines:'Lines',constellation:'Constellation',prism:'Prism',circuit:'Circuit',pulse:'Pulse',nova_room:'Nova room',none:'None'},display_mode:{bars:'Progress bars',rings:'Circles',hybrid:'Hybrid',focus:'Large values',minimal:'Compact rows',segments:'Segments'},animation:{cinematic:'Cinematic',immersive:'Immersive',rich:'Rich',balanced:'Balanced',soft:'Soft',drift:'Drift',minimal:'Minimal',off:'Off'},accent:{mint:'Mint',blue:'Blue',violet:'Violet',coral:'Coral',amber:'Amber',mono:'Monochrome',custom:'Custom'}};
  let previewTheme='auto',previewDevice='desktop',previewFit='width',previewPaused=false,previewTimer=0,frameToken=0;
  function radio(name,fallback){return q(`input[name="${name}"]:checked`)?.value||fallback}
  function setRadio(name,value){const el=q(`input[name="${name}"][value="${CSS.escape(String(value))}"]`);if(el)el.checked=true}
  function setValue(id,value){const el=q('#'+id);if(el)el.value=value??''}
  function setCheck(id,value){const el=q('#'+id);if(el)el.checked=!!value}
  function checked(id,fallback=true){const el=q('#'+id);return el?!!el.checked:fallback}
  function number(id,fallback){const n=Number(q('#'+id)?.value);return Number.isFinite(n)?n:fallback}
  function supportValues(){const out={};for(const key of ['telegram','whatsapp','phone','email','website','instagram'])out[key]=q('#sup-'+key)?.value||'';return out}
  function currentSettings(){
    return {nova_room:checked('portal-nova-room'),font_family:q('#portal-font-family')?.value||'rounded',background_pattern:q('#portal-background-pattern')?.value||'none',layout:radio('sub-layout',defaults.layout),background:radio('sub-background',defaults.background),display_mode:radio('sub-display-mode',defaults.display_mode),animation:radio('portal-animation-choice',q('#portal-animation')?.value||defaults.animation),entrance_animation:radio('sub-entrance-animation',defaults.entrance_animation),hover_animation:radio('sub-hover-animation',defaults.hover_animation),toast_style:radio('sub-toast-style',defaults.toast_style),toast_position:q('#portal-toast-position')?.value||defaults.toast_position,toast_motion:radio('sub-toast-motion',defaults.toast_motion),toast_duration:number('portal-toast-duration',defaults.toast_duration),accent:radio('sub-accent',defaults.accent),primary_color:q('#portal-primary-color')?.value||defaults.primary_color,secondary_color:q('#portal-secondary-color')?.value||defaults.secondary_color,online_color:q('#portal-online-color')?.value||defaults.online_color,offline_color:q('#portal-offline-color')?.value||defaults.offline_color,warning_color:q('#portal-warning-color')?.value||defaults.warning_color,danger_color:q('#portal-danger-color')?.value||defaults.danger_color,pill_color:q('#portal-pill-color')?.value||defaults.pill_color,action_color:q('#portal-action-color')?.value||defaults.action_color,custom_primary:q('#portal-primary-color')?.value||defaults.primary_color,custom_secondary:q('#portal-secondary-color')?.value||defaults.secondary_color,surface:radio('sub-surface',defaults.surface),radius:radio('sub-radius',defaults.radius),shadow:radio('sub-shadow',defaults.shadow),density:radio('sub-density',defaults.density),page_width:radio('sub-page-width',defaults.page_width),config_style:radio('sub-config-style',defaults.config_style),config_columns:radio('sub-config-columns',defaults.config_columns),section_order:radio('sub-section-order',defaults.section_order),module_order:moduleOrderFromComposer(),module_enabled:moduleEnabledFromComposer(),module_sizes:moduleSizesFromComposer(),module_mobile:moduleMobileFromComposer(),module_surface:moduleSurfaceFromComposer(),module_spacing:moduleSpacingFromComposer(),module_radius:moduleRadiusFromComposer(),module_heading:moduleHeadingFromComposer(),module_mobile_position:moduleMobilePositionFromComposer(),module_gap:q('#studio-module-gap')?.value||defaults.module_gap,support_style:radio('sub-support-style',defaults.support_style),theme_default:radio('sub-theme-default',defaults.theme_default),hero_style:radio('sub-hero-style',defaults.hero_style),button_style:radio('sub-button-style',defaults.button_style),font_scale:radio('sub-font-scale',defaults.font_scale),background_intensity:number('portal-background-intensity',defaults.background_intensity),card_opacity:number('portal-card-opacity',defaults.card_opacity),motion_speed:number('portal-motion-speed',defaults.motion_speed),motion_intensity:number('portal-motion-intensity',defaults.motion_intensity),particle_density:number('portal-particle-density',defaults.particle_density),stat_size:radio('sub-stat-size',defaults.stat_size),show_quick_stats:checked('show-quick-stats'),show_percentage:checked('show-percentage'),show_used_detail:checked('show-used-detail'),show_install:checked('show-install'),show_wg_apps:checked('portal-show-wg-apps'),show_awg_desktop:checked('portal-show-awg-desktop'),show_awg_mobile:checked('portal-show-awg-mobile'),show_amnezia_vpn:checked('portal-show-amnezia-vpn'),show_support:checked('show-support'),show_live_badge:checked('show-live-badge'),show_status_badge:checked('show-status-badge'),show_location_country:checked('show-location-country'),show_download_action:checked('show-download-action'),show_copy_action:checked('show-copy-action'),show_theme_action:checked('show-theme-action'),show_section_descriptions:checked('show-section-descriptions'),show_admin_notice:checked('show-admin-notice'),notice_title:q('#portal-notice-title')?.value||defaults.notice_title,notice_text:q('#portal-notice-text')?.value||'',notice_tone:q('#portal-notice-tone')?.value||defaults.notice_tone,notice_style:q('#portal-notice-style')?.value||defaults.notice_style,notice_position:q('#portal-notice-position')?.value||defaults.notice_position,title_align:radio('sub-title-align',defaults.title_align),logo_size:radio('sub-logo-size',defaults.logo_size),portal_label:q('#portal-label')?.value||'',portal_title:q('#portal-title')?.value||'',portal_subtitle:q('#portal-subtitle')?.value||'',portal_icon:q('#portal-icon')?.value||defaults.portal_icon,usage_title:q('#portal-usage-title')?.value||defaults.usage_title,configs_title:q('#portal-configs-title')?.value||defaults.configs_title,install_title:q('#portal-install-title')?.value||defaults.install_title,support_title:q('#portal-support-title')?.value||defaults.support_title,support:supportValues()};
  }
  function applySettings(settings={}){
    const legacyLayout={aurora:'ps5',cards:'mac',console:'app',split:'showcase',profile:'showcase',executive:'mac',flow:'minimal'};
    const normalized={...settings,layout:legacyLayout[settings.layout]||settings.layout};if(normalized.background==='nova_room')normalized.background='orbits';
    const s={...defaults,...normalized,support:{...defaults.support,...(settings.support||{})}};
    for(const key of ['font_family','background_pattern']){const el=q('#portal-'+key.replaceAll('_','-'));if(el)el.value=s[key]||defaults[key];}
    for(const [name,key] of [['sub-layout','layout'],['sub-background','background'],['sub-display-mode','display_mode'],['portal-animation-choice','animation'],['sub-entrance-animation','entrance_animation'],['sub-hover-animation','hover_animation'],['sub-toast-style','toast_style'],['sub-toast-motion','toast_motion'],['sub-accent','accent'],['sub-surface','surface'],['sub-radius','radius'],['sub-shadow','shadow'],['sub-density','density'],['sub-page-width','page_width'],['sub-config-style','config_style'],['sub-config-columns','config_columns'],['sub-section-order','section_order'],['sub-support-style','support_style'],['sub-theme-default','theme_default'],['sub-hero-style','hero_style'],['sub-button-style','button_style'],['sub-font-scale','font_scale'],['sub-stat-size','stat_size'],['sub-title-align','title_align'],['sub-logo-size','logo_size']])setRadio(name,s[key]);
    setCheck('portal-nova-room',s.nova_room!==false);setModuleComposer(s);syncModuleEditor(s.layout);setCheck('show-admin-notice',!!s.show_admin_notice);setValue('portal-notice-title',s.notice_title||defaults.notice_title);setValue('portal-notice-text',s.notice_text||'');setValue('portal-notice-tone',s.notice_tone||defaults.notice_tone);setValue('portal-notice-style',s.notice_style||defaults.notice_style);setValue('portal-notice-position',s.notice_position||defaults.notice_position);
    setValue('portal-animation',s.animation);setValue('portal-toast-position',s.toast_position);setValue('portal-toast-duration',s.toast_duration);const primary=s.primary_color||s.custom_primary||defaults.primary_color;const secondary=s.secondary_color||s.custom_secondary||defaults.secondary_color;setValue('portal-primary-color',primary);setValue('portal-primary-text',primary);setValue('portal-secondary-color',secondary);setValue('portal-secondary-text',secondary);for(const [id,key] of [['online','online_color'],['offline','offline_color'],['warning','warning_color'],['danger','danger_color'],['pill','pill_color'],['action','action_color']]){const value=s[key]||defaults[key];setValue(`portal-${id}-color`,value);setValue(`portal-${id}-text`,value)}setValue('portal-background-intensity',s.background_intensity);setValue('portal-card-opacity',s.card_opacity);setValue('portal-motion-speed',s.motion_speed);setValue('portal-motion-intensity',s.motion_intensity);setValue('portal-particle-density',s.particle_density);updateStudioTokenPreview(s);
    for(const [id,key] of [['show-quick-stats','show_quick_stats'],['show-percentage','show_percentage'],['show-used-detail','show_used_detail'],['show-install','show_install'],['portal-show-wg-apps','show_wg_apps'],['portal-show-awg-desktop','show_awg_desktop'],['portal-show-awg-mobile','show_awg_mobile'],['portal-show-amnezia-vpn','show_amnezia_vpn'],['show-support','show_support'],['show-live-badge','show_live_badge'],['show-status-badge','show_status_badge'],['show-location-country','show_location_country'],['show-download-action','show_download_action'],['show-copy-action','show_copy_action'],['show-theme-action','show_theme_action'],['show-section-descriptions','show_section_descriptions']])setCheck(id,s[key]);
    for(const [id,key] of [['portal-label','portal_label'],['portal-title','portal_title'],['portal-subtitle','portal_subtitle'],['portal-icon','portal_icon'],['portal-usage-title','usage_title'],['portal-configs-title','configs_title'],['portal-install-title','install_title'],['portal-support-title','support_title']])setValue(id,s[key]);
    for(const key of Object.keys(defaults.support))setValue('sup-'+key,s.support[key]);
    updateRangeLabels();schedulePreview(true);
  }
  try{applySettingsToForm=()=>applySettings(SUB_SETTINGS||{});collectSettingsForm=()=>currentSettings();updateLayoutPreview=()=>schedulePreview()}catch(_){window.applySettingsToForm=()=>applySettings(window.SUB_SETTINGS||{});window.collectSettingsForm=currentSettings}
  window.SubscriptionStudio={collect:currentSettings,apply:applySettings,refresh:()=>schedulePreview(true)};

  const MODULE_KEYS=['configs','usage','install','support'];
  function normalizeModuleOrder(order){
    const out=[];
    for(const v of (Array.isArray(order)?order:[])){if(MODULE_KEYS.includes(v)&&!out.includes(v))out.push(v)}
    for(const v of MODULE_KEYS)if(!out.includes(v))out.push(v);
    return out.slice(0,4);
  }
  function moduleList(){return q('#studio-module-list')}
  function moduleItems(){return qa('#studio-module-list [data-module-editor]')}
  function moduleItem(key){return q(`[data-module-editor="${key}"]`)}
  function moduleOrderFromComposer(){return moduleItems().map(el=>el.dataset.moduleEditor)}
  function moduleEnabledFromComposer(){const out={};MODULE_KEYS.forEach(k=>{out[k]=!moduleItem(k)?.classList.contains('is-hidden')});return out}
  function moduleSizesFromComposer(){const out={};MODULE_KEYS.forEach(k=>{out[k]=q(`[data-module-size="${k}"]`)?.value||'auto'});return out}
  function moduleMobileFromComposer(){const out={};MODULE_KEYS.forEach(k=>{out[k]=q(`[data-module-mobile="${k}"]`)?.value||'auto'});return out}
  function moduleSurfaceFromComposer(){const out={};MODULE_KEYS.forEach(k=>{out[k]=q(`[data-module-surface="${k}"]`)?.value||'auto'});return out}
  function moduleSpacingFromComposer(){const out={};MODULE_KEYS.forEach(k=>{out[k]=q(`[data-module-spacing="${k}"]`)?.value||'auto'});return out}
  function moduleRadiusFromComposer(){const out={};MODULE_KEYS.forEach(k=>{out[k]=q(`[data-module-radius="${k}"]`)?.value||'auto'});return out}
  function moduleHeadingFromComposer(){const out={};MODULE_KEYS.forEach(k=>{out[k]=q(`[data-module-heading="${k}"]`)?.value||'auto'});return out}
  function moduleMobilePositionFromComposer(){const out={};MODULE_KEYS.forEach(k=>{out[k]=q(`[data-module-mobile-position="${k}"]`)?.value||'auto'});return out}

  function normalizedModuleEnabled(value){
    const src=value&&typeof value==='object'?value:{},out={};
    MODULE_KEYS.forEach(k=>{out[k]=src[k]===undefined?true:!!src[k]});
    if(!MODULE_KEYS.some(k=>out[k]))out.configs=true;
    return out;
  }
  function normalizeModuleMap(value,allowed,defaultValue){
    const src=value&&typeof value==='object'?value:{},out={};
    MODULE_KEYS.forEach(k=>{out[k]=allowed.includes(src[k])?src[k]:defaultValue});
    return out;
  }
  function normalizedModuleSizes(value){return normalizeModuleMap(value,['auto','small','medium','large','full'],'auto')}
  function normalizedModuleMobile(value){return normalizeModuleMap(value,['auto','half','full'],'auto')}
  function normalizedModuleSurface(value){return normalizeModuleMap(value,['auto','panel','soft','outline','flat','accent'],'auto')}
  function normalizedModuleSpacing(value){return normalizeModuleMap(value,['auto','compact','comfortable','roomy'],'auto')}
  function normalizedModuleRadius(value){return normalizeModuleMap(value,['auto','square','soft','round'],'auto')}
  function normalizedModuleHeading(value){return normalizeModuleMap(value,['auto','standard','compact','accent','hidden'],'auto')}
  function normalizedModuleMobilePosition(value){return normalizeModuleMap(value,['auto','1','2','3','4'],'auto')}

  function updateModuleComposer(){
    const items=moduleItems(),visible=items.filter(el=>!el.classList.contains('is-hidden'));
    items.forEach((el,idx)=>{
      const key=el.dataset.moduleEditor,hidden=el.classList.contains('is-hidden');
      el.hidden=hidden;
      const restore=q(`[data-module-restore="${key}"]`);if(restore)restore.hidden=!hidden;
      q(`[data-module-up="${key}"]`)?.toggleAttribute('disabled',idx===0);
      q(`[data-module-down="${key}"]`)?.toggleAttribute('disabled',idx===items.length-1);
      q(`[data-module-remove="${key}"]`)?.toggleAttribute('disabled',!hidden&&visible.length<=1);
    });
    const summary=q('#studio-modules-summary');if(summary)summary.textContent=`${visible.length} visible`;
    q('#studio-hidden-modules')?.classList.toggle('is-empty',visible.length===items.length);
    updateMobilePositionLocks();
  }

  function updateMobilePositionLocks(){
    const selects=MODULE_KEYS.map(k=>q(`[data-module-mobile-position="${k}"]`)).filter(Boolean);
    const selected=selects.map(el=>el.value).filter(v=>v!=='auto');
    selects.forEach(select=>{
      [...select.options].forEach(option=>{
        if(option.value==='auto'){option.disabled=false;return}
        option.disabled=selected.includes(option.value)&&select.value!==option.value;
      });
    });
  }
  function setModuleComposer(s){
    const order=normalizeModuleOrder(s?.module_order||defaults.module_order);
    const enabled=normalizedModuleEnabled(s?.module_enabled||defaults.module_enabled);
    const sizes=normalizedModuleSizes(s?.module_sizes||defaults.module_sizes);
    const mobile=normalizedModuleMobile(s?.module_mobile||defaults.module_mobile);
    const surfaces=normalizedModuleSurface(s?.module_surface||defaults.module_surface);
    const spacing=normalizedModuleSpacing(s?.module_spacing||defaults.module_spacing);
    const radius=normalizedModuleRadius(s?.module_radius||defaults.module_radius);
    const heading=normalizedModuleHeading(s?.module_heading||defaults.module_heading);
    const mobilePosition=normalizedModuleMobilePosition(s?.module_mobile_position||defaults.module_mobile_position);
    const list=moduleList();
    if(list)order.forEach(k=>{const el=moduleItem(k);if(el)list.appendChild(el)});
    MODULE_KEYS.forEach(k=>{
      moduleItem(k)?.classList.toggle('is-hidden',!enabled[k]);
      const size=q(`[data-module-size="${k}"]`);if(size)size.value=sizes[k];
      const mob=q(`[data-module-mobile="${k}"]`);if(mob)mob.value=mobile[k];
      const surface=q(`[data-module-surface="${k}"]`);if(surface)surface.value=surfaces[k];
      const space=q(`[data-module-spacing="${k}"]`);if(space)space.value=spacing[k];
      const rad=q(`[data-module-radius="${k}"]`);if(rad)rad.value=radius[k];
      const head=q(`[data-module-heading="${k}"]`);if(head)head.value=heading[k];
      const pos=q(`[data-module-mobile-position="${k}"]`);if(pos)pos.value=mobilePosition[k];
    });
    const gap=q('#studio-module-gap');if(gap)gap.value=['auto','tight','standard','roomy'].includes(s?.module_gap)?s.module_gap:defaults.module_gap;
    updateModuleComposer();
    applyModuleStateToPreview();
  }

  function moduleState(){
    return {
      module_order:moduleOrderFromComposer(),
      module_enabled:moduleEnabledFromComposer(),
      module_sizes:moduleSizesFromComposer(),
      module_mobile:moduleMobileFromComposer(),
      module_surface:moduleSurfaceFromComposer(),
      module_spacing:moduleSpacingFromComposer(),
      module_radius:moduleRadiusFromComposer(),
      module_heading:moduleHeadingFromComposer(),
      module_mobile_position:moduleMobilePositionFromComposer(),
      module_gap:q('#studio-module-gap')?.value||defaults.module_gap
    };
  }

  function applyModuleStateToPreview(){
    const frame=q('#studio-preview-frame'),root=frame?.contentDocument?.documentElement;if(!root)return;
    const s=moduleState(),order=normalizeModuleOrder(s.module_order);
    order.forEach((v,i)=>root.dataset['module'+(i+1)]=v);
    root.dataset.moduleGap=s.module_gap;
    MODULE_KEYS.forEach(k=>{
      const cap=k[0].toUpperCase()+k.slice(1);
      root.dataset['module'+cap+'Enabled']=s.module_enabled[k]?'true':'false';
      root.dataset['module'+cap+'Size']=s.module_sizes[k];
      root.dataset['module'+cap+'Mobile']=s.module_mobile[k];
      root.dataset['module'+cap+'Surface']=s.module_surface[k];
      root.dataset['module'+cap+'Spacing']=s.module_spacing[k];
      root.dataset['module'+cap+'Radius']=s.module_radius[k];
      root.dataset['module'+cap+'Heading']=s.module_heading[k];
      root.dataset['module'+cap+'MobilePosition']=s.module_mobile_position[k];
    });
    requestAnimationFrame(()=>requestAnimationFrame(fitFrame));
  }

  function moduleChanged(){updateModuleComposer();applyModuleStateToPreview();schedulePreview(true)}
  function moveModule(key,delta){
    const list=moduleList(),el=moduleItem(key);if(!list||!el)return;
    const items=moduleItems(),idx=items.indexOf(el),target=items[idx+delta];if(!target)return;
    if(delta<0)list.insertBefore(el,target);else list.insertBefore(target,el);
    moduleChanged();
  }
  function removeModule(key){
    const visible=moduleItems().filter(el=>!el.classList.contains('is-hidden'));
    if(visible.length<=1)return;
    moduleItem(key)?.classList.add('is-hidden');moduleChanged();
  }
  function restoreModule(key){moduleItem(key)?.classList.remove('is-hidden');moduleChanged()}
  function applyModulePreset(name){
    const presets={
      balanced:{order:['configs','usage','install','support'],enabled:{configs:true,usage:true,install:true,support:true},sizes:{configs:'large',usage:'medium',install:'small',support:'small'},mobile:{configs:'full',usage:'full',install:'half',support:'half'},surface:{configs:'auto',usage:'auto',install:'auto',support:'auto'},spacing:{configs:'auto',usage:'auto',install:'auto',support:'auto'},radius:{configs:'auto',usage:'auto',install:'auto',support:'auto'},heading:{configs:'auto',usage:'auto',install:'auto',support:'auto'},mobilePosition:{configs:'auto',usage:'auto',install:'auto',support:'auto'},gap:'standard'},
      configs:{order:['configs','usage','install','support'],enabled:{configs:true,usage:true,install:true,support:true},sizes:{configs:'full',usage:'medium',install:'small',support:'small'},mobile:{configs:'full',usage:'full',install:'half',support:'half'},surface:{configs:'accent',usage:'auto',install:'soft',support:'soft'},spacing:{configs:'roomy',usage:'comfortable',install:'compact',support:'compact'},radius:{configs:'round',usage:'auto',install:'soft',support:'soft'},heading:{configs:'accent',usage:'standard',install:'compact',support:'compact'},mobilePosition:{configs:'1',usage:'2',install:'3',support:'4'},gap:'standard'},
      minimal:{order:['configs','usage','install','support'],enabled:{configs:true,usage:true,install:false,support:false},sizes:{configs:'full',usage:'full',install:'auto',support:'auto'},mobile:{configs:'full',usage:'full',install:'auto',support:'auto'},surface:{configs:'flat',usage:'flat',install:'auto',support:'auto'},spacing:{configs:'comfortable',usage:'comfortable',install:'auto',support:'auto'},radius:{configs:'square',usage:'square',install:'auto',support:'auto'},heading:{configs:'standard',usage:'standard',install:'auto',support:'auto'},mobilePosition:{configs:'1',usage:'2',install:'auto',support:'auto'},gap:'tight'},
      support:{order:['support','configs','usage','install'],enabled:{configs:true,usage:true,install:true,support:true},sizes:{support:'full',configs:'large',usage:'medium',install:'small'},mobile:{support:'full',configs:'full',usage:'full',install:'half'},surface:{support:'accent',configs:'auto',usage:'auto',install:'soft'},spacing:{support:'roomy',configs:'auto',usage:'auto',install:'compact'},radius:{support:'round',configs:'auto',usage:'auto',install:'soft'},heading:{support:'accent',configs:'auto',usage:'auto',install:'compact'},mobilePosition:{support:'1',configs:'2',usage:'3',install:'4'},gap:'standard'}
    };
    const p=presets[name]||presets.balanced;
    setModuleComposer({module_order:p.order,module_enabled:p.enabled,module_sizes:p.sizes,module_mobile:p.mobile,module_surface:p.surface,module_spacing:p.spacing,module_radius:p.radius,module_heading:p.heading,module_mobile_position:p.mobilePosition,module_gap:p.gap});
    schedulePreview(true);
  }
  function syncModuleEditor(){updateModuleComposer()}
  function activateTab(name){qa('[data-studio8-tab]').forEach(btn=>btn.classList.toggle('active',btn.dataset.studio8Tab===name));qa('[data-studio8-panel]').forEach(panel=>{const active=panel.dataset.studio8Panel===name;panel.classList.toggle('active',active);panel.hidden=!active});if(novaSubActive()){const panels=q('.studio8-panels');if(panels)panels.scrollTop=0;}}
  qa('[data-studio8-tab]').forEach(btn=>btn.addEventListener('click',()=>activateTab(btn.dataset.studio8Tab)));

  q('#studio-module-list')?.addEventListener('change',e=>{
    if(e.target.matches('[data-module-size],[data-module-mobile],[data-module-mobile-position],[data-module-surface],[data-module-spacing],[data-module-radius],[data-module-heading]'))moduleChanged();
  });
  q('#studio-module-list')?.addEventListener('click',e=>{
    const up=e.target.closest('[data-module-up]'),down=e.target.closest('[data-module-down]'),remove=e.target.closest('[data-module-remove]');
    if(up)moveModule(up.dataset.moduleUp,-1);
    if(down)moveModule(down.dataset.moduleDown,1);
    if(remove)removeModule(remove.dataset.moduleRemove);
  });
  q('#studio-hidden-modules')?.addEventListener('click',e=>{const btn=e.target.closest('[data-module-restore]');if(btn)restoreModule(btn.dataset.moduleRestore)});
  q('#studio-module-gap')?.addEventListener('change',moduleChanged);
  q('#studio-module-reset')?.addEventListener('click',()=>{setModuleComposer(defaults);schedulePreview(true)});
  qa('[data-module-preset]').forEach(btn=>btn.addEventListener('click',()=>applyModulePreset(btn.dataset.modulePreset)));
  const layoutPresets={
    ps5:{background:'orbits',animation:'cinematic',motion_speed:125,motion_intensity:150,particle_density:90,background_intensity:86,surface:'glass',radius:'rounded',shadow:'deep',density:'comfortable',page_width:'wide',hero_style:'banner',config_style:'cards',config_columns:'two',section_order:'usage_first',module_gap:'standard'},
    mac:{background:'mesh',animation:'balanced',motion_speed:92,motion_intensity:82,particle_density:42,background_intensity:62,surface:'glass',radius:'rounded',shadow:'soft',density:'comfortable',page_width:'wide',hero_style:'panel',config_style:'cards',config_columns:'two',section_order:'standard',module_gap:'comfortable'},
    app:{background:'network',animation:'rich',motion_speed:112,motion_intensity:112,particle_density:72,background_intensity:70,surface:'solid',radius:'medium',shadow:'soft',density:'compact',page_width:'wide',hero_style:'minimal',config_style:'list',config_columns:'one',section_order:'configs_first',module_gap:'tight'},
    compact:{background:'lines',animation:'soft',motion_speed:80,motion_intensity:65,particle_density:30,background_intensity:52,surface:'solid',radius:'medium',shadow:'none',density:'compact',page_width:'standard',hero_style:'minimal',config_style:'compact',config_columns:'two',section_order:'configs_first',module_gap:'tight'},
    minimal:{background:'none',animation:'drift',motion_speed:65,motion_intensity:50,particle_density:0,background_intensity:30,surface:'soft',radius:'square',shadow:'none',density:'comfortable',page_width:'narrow',hero_style:'minimal',config_style:'list',config_columns:'one',section_order:'standard',module_gap:'comfortable'},
    showcase:{background:'nebula',animation:'immersive',motion_speed:120,motion_intensity:138,particle_density:82,background_intensity:84,surface:'glass',radius:'rounded',shadow:'deep',density:'comfortable',page_width:'wide',hero_style:'banner',config_style:'cards',config_columns:'two',section_order:'configs_first',module_gap:'standard'}
  };
  function cleanModuleDefaults(){return {module_order:[...defaults.module_order],module_enabled:{...defaults.module_enabled},module_sizes:{...defaults.module_sizes},module_mobile:{...defaults.module_mobile},module_surface:{...defaults.module_surface},module_spacing:{...defaults.module_spacing},module_radius:{...defaults.module_radius},module_heading:{...defaults.module_heading},module_mobile_position:{...defaults.module_mobile_position}}}
  function applyLayoutPreset(layout,{preserveIdentity=true}={}){
    const base=preserveIdentity?currentSettings():defaults;
    const preset=layoutPresets[layout]||layoutPresets.ps5;
    applySettings({...base,...cleanModuleDefaults(),...preset,layout});
    applyPreviewSettingsToFrame(currentSettings(),{replay:true});
  }
  function resetOnLayoutChange(){const el=q('#studio-reset-on-layout-change');return el?!!el.checked:true}
  try{const saved=localStorage.getItem('sub-studio-reset-on-layout-change');if(saved!==null)setCheck('studio-reset-on-layout-change',saved!=='false')}catch(_){}
  q('#studio-reset-on-layout-change')?.addEventListener('change',e=>{try{localStorage.setItem('sub-studio-reset-on-layout-change',String(!!e.target.checked))}catch(_){}});
  qa('input[name="sub-layout"]').forEach(el=>el.addEventListener('change',()=>{if(resetOnLayoutChange())applyLayoutPreset(el.value);else{syncModuleEditor();applyPreviewSettingsToFrame(currentSettings(),{replay:true});schedulePreview(true)}}));
  q('#studio-reset-layout')?.addEventListener('click',()=>applyLayoutPreset(radio('sub-layout',defaults.layout)));
  q('#studio-reset-all')?.addEventListener('click',async()=>{let yes=true;try{if(window.subConfirm)yes=await window.subConfirm({title:'Factory reset template?',body:'This resets the unsaved Studio design, module sizing, colors, motion, content visibility and toast settings.',yesText:'Reset everything',noText:'Cancel',danger:true});else yes=await window.wgConfirm('Factory reset all unsaved template settings?')}catch(_){}if(yes)applySettings({...defaults,...cleanModuleDefaults(),support:{...defaults.support}})});
  q('#studio-reset-semantic')?.addEventListener('click',()=>{for(const key of ['online_color','offline_color','warning_color','danger_color','pill_color','action_color']){const short=key.replace('_color','');setValue(`portal-${short}-color`,defaults[key]);setValue(`portal-${short}-text`,defaults[key])}const s=currentSettings();updateStudioTokenPreview(s);applyPreviewSettingsToFrame(s);schedulePreview()});

  function updateRangeLabels(){
    const set=(id,text)=>{const el=q('#'+id);if(el)el.textContent=text};
    set('background-intensity-value',`${number('portal-background-intensity',70)}%`);
    set('card-opacity-value',`${number('portal-card-opacity',82)}%`);
    set('motion-speed-value',`${number('portal-motion-speed',100)}%`);
    set('motion-intensity-value',`${number('portal-motion-intensity',100)}%`);
    set('particle-density-value',`${number('portal-particle-density',60)}%`);
    set('toast-duration-value',`${number('portal-toast-duration',2200)} ms`);
  }

  for(const [color,text] of [
    ['portal-primary-color','portal-primary-text'],
    ['portal-secondary-color','portal-secondary-text']
  ]){
    q('#'+color)?.addEventListener('input',e=>{
      setValue(text,e.target.value);
      setRadio('sub-accent','custom');
    });
    q('#'+text)?.addEventListener('change',e=>{
      if(/^#[0-9a-fA-F]{6}$/.test(e.target.value)){
        setValue(color,e.target.value);
        setRadio('sub-accent','custom');
      }else{
        e.target.value=q('#'+color)?.value||'';
      }
    });
  }

  function updateStudioTokenPreview(s=currentSettings()){
    const modal=q('#sub-settings-modal');if(!modal)return;
    modal.style.setProperty('--studio-online',s.online_color||defaults.online_color);
    modal.style.setProperty('--studio-offline',s.offline_color||defaults.offline_color);
    modal.style.setProperty('--studio-warning',s.warning_color||defaults.warning_color);
    modal.style.setProperty('--studio-danger',s.danger_color||defaults.danger_color);
    modal.style.setProperty('--studio-pill',s.pill_color||defaults.pill_color);
  }
  for(const name of ['online','offline','warning','danger','pill','action']){
    const color=q(`#portal-${name}-color`),text=q(`#portal-${name}-text`);
    color?.addEventListener('input',e=>{if(text)text.value=e.target.value;updateStudioTokenPreview();applyPreviewSettingsToFrame(currentSettings())});
    text?.addEventListener('change',e=>{if(/^#[0-9a-fA-F]{6}$/.test(e.target.value)){if(color)color.value=e.target.value;updateStudioTokenPreview();applyPreviewSettingsToFrame(currentSettings())}else e.target.value=color?.value||''});
  }

  function esc(v){
    return String(v??'').replace(/[&<>"']/g,c=>({
      '&':'&amp;',
      '<':'&lt;',
      '>':'&gt;',
      '"':'&quot;',
      "'":'&#39;'
    }[c]));
  }

  function bool(v){
    return v?'true':'false';
  }

  function resolvedTheme(s={}){
    if(previewTheme==='light'||previewTheme==='dark')return previewTheme;
    if(s.theme_default==='light'||s.theme_default==='dark')return s.theme_default;
    return document.documentElement.dataset.theme==='light'?'light':'dark';
  }

  function supportMarkup(s){if(!s.show_support)return'';const icons={telegram:'fab fa-telegram',whatsapp:'fab fa-whatsapp',phone:'fas fa-phone',email:'fas fa-envelope',website:'fas fa-globe',instagram:'fab fa-instagram'};const active=Object.entries(s.support||{}).filter(([,v])=>String(v||'').trim());return `<section class="support surface" id="support-box" data-module-key="support"><div class="section-head simple"><div><h2><i class="fas fa-headset"></i>${esc(s.support_title)}</h2><p>Contact the service team.</p></div></div><div class="support-links">${active.length?active.map(([k])=>`<a href="#"><i class="${icons[k]}"></i><span>${esc(k[0].toUpperCase()+k.slice(1))}</span></a>`).join(''):'<span class="support-empty">No support channels configured.</span>'}</div></section>`}
  function previewDoc(s){
    const theme=resolvedTheme(s),title=esc(s.portal_title||'premium-user'),label=esc(s.portal_label||defaults.portal_label),subtitle=esc(s.portal_subtitle||defaults.portal_subtitle),css=new URL(document.querySelector('meta[name="wg-subscription-preview-css"]')?.content||'/static/css/subscription_public.css',location.origin).href,fa=`${location.origin}/static/vendor/fa/css/all.min.css`;
    const customStyle=`:root{--custom-accent:${esc(s.primary_color||s.custom_primary)};--custom-accent2:${esc(s.secondary_color||s.custom_secondary)};--background-intensity:${s.background_intensity/100};--card-opacity:${s.card_opacity/100};--motion-speed:${100/s.motion_speed};--motion-power:${s.motion_intensity/100};--particle-density:${s.particle_density/100};--engine-speed:${s.motion_speed/100};--engine-density:${s.particle_density/100};--status-online:${esc(s.online_color)};--status-offline:${esc(s.offline_color)};--status-warning:${esc(s.warning_color)};--status-danger:${esc(s.danger_color)};--pill-color:${esc(s.pill_color)};--action-color:${esc(s.action_color)}}`;
    return `<!doctype html><html lang="en" data-preview="true" data-preview-device="${previewDevice}" data-theme="${theme}" data-layout="${s.layout}" data-hero-style="${s.hero_style}" data-nova-room="${s.nova_room!==false}" data-background="${s.background}" data-stat-style="${s.display_mode}" data-motion="${s.animation}" data-motion-intensity="${s.motion_intensity}" data-accent="${s.accent}" data-surface="${s.surface}" data-radius="${s.radius}" data-shadow="${s.shadow}" data-density="${s.density}" data-page-width="${s.page_width}" data-config-style="${s.config_style}" data-config-columns="${s.config_columns}" data-section-order="${s.section_order}" data-module-1="${normalizeModuleOrder(s.module_order)[0]}" data-module-2="${normalizeModuleOrder(s.module_order)[1]}" data-module-3="${normalizeModuleOrder(s.module_order)[2]}" data-module-4="${normalizeModuleOrder(s.module_order)[3]}" data-module-configs-enabled="${bool(normalizedModuleEnabled(s.module_enabled).configs)}" data-module-usage-enabled="${bool(normalizedModuleEnabled(s.module_enabled).usage)}" data-module-install-enabled="${bool(normalizedModuleEnabled(s.module_enabled).install)}" data-module-support-enabled="${bool(normalizedModuleEnabled(s.module_enabled).support)}" data-module-configs-size="${normalizedModuleSizes(s.module_sizes).configs}" data-module-usage-size="${normalizedModuleSizes(s.module_sizes).usage}" data-module-install-size="${normalizedModuleSizes(s.module_sizes).install}" data-module-support-size="${normalizedModuleSizes(s.module_sizes).support}" data-module-configs-mobile="${normalizedModuleMobile(s.module_mobile).configs}" data-module-usage-mobile="${normalizedModuleMobile(s.module_mobile).usage}" data-module-install-mobile="${normalizedModuleMobile(s.module_mobile).install}" data-module-support-mobile="${normalizedModuleMobile(s.module_mobile).support}" data-module-configs-surface="${normalizedModuleSurface(s.module_surface).configs}" data-module-usage-surface="${normalizedModuleSurface(s.module_surface).usage}" data-module-install-surface="${normalizedModuleSurface(s.module_surface).install}" data-module-support-surface="${normalizedModuleSurface(s.module_surface).support}" data-module-configs-spacing="${normalizedModuleSpacing(s.module_spacing).configs}" data-module-usage-spacing="${normalizedModuleSpacing(s.module_spacing).usage}" data-module-install-spacing="${normalizedModuleSpacing(s.module_spacing).install}" data-module-support-spacing="${normalizedModuleSpacing(s.module_spacing).support}" data-module-configs-radius="${normalizedModuleRadius(s.module_radius).configs}" data-module-usage-radius="${normalizedModuleRadius(s.module_radius).usage}" data-module-install-radius="${normalizedModuleRadius(s.module_radius).install}" data-module-support-radius="${normalizedModuleRadius(s.module_radius).support}" data-module-configs-heading="${normalizedModuleHeading(s.module_heading).configs}" data-module-usage-heading="${normalizedModuleHeading(s.module_heading).usage}" data-module-install-heading="${normalizedModuleHeading(s.module_heading).install}" data-module-support-heading="${normalizedModuleHeading(s.module_heading).support}" data-module-configs-mobile-position="${normalizedModuleMobilePosition(s.module_mobile_position).configs}" data-module-usage-mobile-position="${normalizedModuleMobilePosition(s.module_mobile_position).usage}" data-module-install-mobile-position="${normalizedModuleMobilePosition(s.module_mobile_position).install}" data-module-support-mobile-position="${normalizedModuleMobilePosition(s.module_mobile_position).support}" data-module-gap="${s.module_gap||'auto'}" data-notice-tone="${esc(s.notice_tone||'info')}" data-notice-style="${esc(s.notice_style||'banner')}" data-notice-position="${esc(s.notice_position||'after_summary')}" data-support-style="${s.support_style}" data-button-style="${s.button_style}" data-font-scale="${s.font_scale}" data-stat-size="${s.stat_size}" data-title-align="${s.title_align}" data-logo-size="${s.logo_size}" data-show-quick="${bool(s.show_quick_stats)}" data-show-install="${bool(s.show_install)}" data-show-support="${bool(s.show_support)}" data-show-live="${bool(s.show_live_badge)}" data-show-percentage="${bool(s.show_percentage)}" data-show-used-detail="${bool(s.show_used_detail)}" data-show-status="${bool(s.show_status_badge)}" data-show-country="${bool(s.show_location_country)}" data-show-download="${bool(s.show_download_action)}" data-show-copy="${bool(s.show_copy_action)}" data-show-theme-action="${bool(s.show_theme_action)}" data-show-descriptions="${bool(s.show_section_descriptions)}" data-entrance="${s.entrance_animation}" data-hover="${s.hover_animation}" data-toast-style="${s.toast_style}" data-toast-position="${s.toast_position}" data-toast-motion="${s.toast_motion}" data-toast-duration="${s.toast_duration}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="${fa}"><link rel="stylesheet" href="${css}"><style>${customStyle}</style><link rel="stylesheet" href="${esc(window.WG_PUBLIC_CUSTOMIZATION_CSS || '/static/css/public-customization.css')}"><link rel="stylesheet" href="${location.origin}/static/css/public-nova-room.css?v=2"><link rel="stylesheet" href="${location.origin}/static/css/public-portal-art.css?v=3"><script defer src="${location.origin}/static/js/public-nova-room.js?v=2"><\/script><script defer src="${location.origin}/static/js/nova-panoramic.js?v=seasonal-weather-4"><\/script></head><body class="preview-body"><div class="live-bg"><span class="bg-orb one"></span><span class="bg-orb two"></span><span class="bg-orb three"></span><span class="bg-wave one"></span><span class="bg-wave two"></span><span class="bg-grid"></span><span class="bg-orbits"></span><span class="bg-lines"></span></div><canvas id="particles" aria-hidden="true"></canvas><div class="page"><main class="portal-shell"><div class="layout-chrome" aria-hidden="true"><span class="chrome-dot one"></span><span class="chrome-dot two"></span><span class="chrome-dot three"></span><span class="chrome-brand"><i class="fas fa-shield-halved"></i></span><span class="chrome-rail"><i></i><i></i><i></i><i></i></span></div><section class="portal-hero surface"><div class="portal-id"><div class="portal-icon"><i class="${esc(s.portal_icon)}"></i></div><div class="portal-copy"><div class="portal-meta"><span class="portal-label">${label}</span><span class="hero-live"><i class="fas fa-circle"></i> Live</span></div><h1>${title}</h1><p>${subtitle}</p></div></div><div class="portal-actions"><a class="icon-action primary"><i class="fas fa-download"></i></a><button class="icon-action copy-action"><i class="fas fa-link"></i></button><button class="icon-action theme-action"><i class="fas fa-moon"></i></button><span class="auto-chip"><i class="fas fa-circle"></i><b>Auto</b></span></div></section>${q('#studio-nova-room-fallback')?.innerHTML||''}<section class="quick-stats surface"><article><span>Status</span><b>Ready</b><small>2 configs</small></article><article><span>Data</span><b>8.4 GiB left</b><small>78% left</small></article><article><span>Time</span><b>12d 4h</b><small>Fixed expiry</small></article></section>${s.show_admin_notice&&String(s.notice_text||'').trim()?`<section class="portal-announcement surface" id="portal-announcement" data-tone="${esc(s.notice_tone||'info')}" data-style="${esc(s.notice_style||'banner')}"><span class="announcement-icon"><i class="fas fa-bullhorn"></i></span><div class="announcement-copy"><b>${esc(s.notice_title||'Service notice')}</b><p>${esc(s.notice_text||'')}</p></div></section>`:''}<div class="portal-content"><section class="usage-section" data-module-key="usage"><div class="section-head simple"><div><h2><i class="fas fa-chart-pie"></i>${esc(s.usage_title)}</h2><p>Live data and time remaining.</p></div></div><div class="stats-grid"><article class="stat-card surface data-stat"><div class="stat-head"><span><i class="fas fa-database"></i> Data remaining</span></div><div class="stat-body"><div class="ring" style="--p:78;--c:var(--accent)"><span>78%</span></div><div class="stat-copy"><div class="big">8.4 GiB</div><div class="subline">2.4 GiB used from 10.8 GiB</div><div class="meter"><span style="width:78%"></span></div><div class="segments"><i></i><i></i><i></i><i></i><i></i></div></div></div></article><article class="stat-card surface time-stat"><div class="stat-head"><span><i class="fas fa-clock"></i> Time remaining</span></div><div class="stat-body"><div class="ring" style="--p:42;--c:var(--accent2)"><span>42%</span></div><div class="stat-copy"><div class="big">12d 4h</div><div class="subline">Expires 18 Aug 2026</div><div class="meter"><span style="width:42%"></span></div><div class="segments"><i></i><i></i><i></i><i></i><i></i></div></div></div></article></div></section><section class="install-card surface" data-module-key="install"><div><h2><i class="fas fa-mobile-screen-button"></i>${esc(s.install_title)}</h2><p>Open the official app, then scan QR or import a config.</p></div><div class="client-links protocol-client-links">${s.show_wg_apps?'<div class="protocol-client-group"><b>WireGuard</b><div class="client-links"><a title="Desktop"><i class="fas fa-desktop"></i></a><a title="iPhone / iPad"><i class="fab fa-apple"></i></a><a title="Android"><i class="fab fa-android"></i></a><a title="All platforms"><i class="fas fa-arrow-up-right-from-square"></i></a></div></div>':''}${s.show_awg_desktop||s.show_awg_mobile||s.show_amnezia_vpn?'<div class="protocol-client-group"><b>AmneziaWG</b><div class="client-links">'+(s.show_awg_desktop?'<a title="AmneziaWG Windows"><i class="fas fa-desktop"></i></a>':'')+(s.show_awg_mobile?'<a title="AmneziaWG Android"><i class="fab fa-android"></i></a><a title="AmneziaWG iOS / macOS"><i class="fab fa-apple"></i></a>':'')+(s.show_amnezia_vpn?'<a title="AmneziaVPN"><i class="fas fa-shield-halved"></i></a>':'')+'</div></div>':''}</div></section><section class="configs surface" data-module-key="configs"><div class="section-head"><div><h2><i class="fas fa-location-dot"></i>${esc(s.configs_title)}</h2><p>Choose a location, download the config, or scan QR.</p></div><span>2 configs</span></div><div class="loc-grid">${['🇳🇱|Amsterdam|Netherlands','🇩🇪|Frankfurt|Germany'].map(row=>{const [flag,name,country]=row.split('|');return `<article class="loc"><div class="loc-top"><div class="loc-main"><div class="loc-name"><span class="loc-flag">${flag}</span><span class="loc-title">${name}</span></div><span class="loc-country">${country}</span></div><span class="status online">Online</span></div><div class="loc-actions"><a class="loc-btn loc-download" title="Download config" aria-label="Download config"><i class="fas fa-download"></i></a><button class="loc-btn"><i class="fas fa-qrcode"></i></button><button class="loc-btn copy-action"><i class="fas fa-copy"></i></button></div></article>`}).join('')}</div></section>${supportMarkup(s)}</div></main></div></body></html>`;
  }
  function updateSummaries(s){const set=(id,text)=>{const el=q('#'+id);if(el)el.textContent=text};set('studio-layout-summary',labels.layout[s.layout]||s.layout);set('studio-background-summary',labels.background[s.background]||s.background);set('studio-stats-summary',labels.display_mode[s.display_mode]||s.display_mode);set('studio-motion-summary',labels.animation[s.animation]||s.animation);set('preview-layout-name',labels.layout[s.layout]||s.layout);set('preview-accent-name',labels.accent[s.accent]||s.accent);set('preview-stats-name',labels.display_mode[s.display_mode]||s.display_mode);set('preview-motion-name',labels.animation[s.animation]||s.animation);set('studio-support-summary',`${Object.values(s.support||{}).filter(v=>String(v||'').trim()).length} active`)}
  let lastVisualSignature='';
  function applyPreviewSettingsToFrame(s=currentSettings(),{replay=false}={}){
    const frame=q('#studio-preview-frame'),doc=frame?.contentDocument,root=doc?.documentElement;if(!root)return;
    root.dataset.theme=resolvedTheme(s);root.style.colorScheme=root.dataset.theme;
    const data={preview:'true',novaRoom:String(s.nova_room!==false),previewDevice,layout:s.layout,heroStyle:s.hero_style,background:s.background,statStyle:s.display_mode,motion:s.animation,motionIntensity:s.motion_intensity,accent:s.accent,surface:s.surface,radius:s.radius,shadow:s.shadow,density:s.density,pageWidth:s.page_width,configStyle:s.config_style,configColumns:s.config_columns,sectionOrder:s.section_order,moduleGap:s.module_gap||'auto',supportStyle:s.support_style,buttonStyle:s.button_style,fontFamily:s.font_family,backgroundPattern:s.background_pattern,fontScale:s.font_scale,statSize:s.stat_size,titleAlign:s.title_align,logoSize:s.logo_size,entrance:s.entrance_animation,hover:s.hover_animation,toastStyle:s.toast_style,toastPosition:s.toast_position,toastMotion:s.toast_motion,toastDuration:s.toast_duration};
    Object.entries(data).forEach(([k,v])=>{if(v!==undefined&&v!==null)root.dataset[k]=String(v)});
    const order=normalizeModuleOrder(s.module_order),enabled=normalizedModuleEnabled(s.module_enabled),sizes=normalizedModuleSizes(s.module_sizes),mobile=normalizedModuleMobile(s.module_mobile),surfaces=normalizedModuleSurface(s.module_surface),spacing=normalizedModuleSpacing(s.module_spacing),radii=normalizedModuleRadius(s.module_radius),headings=normalizedModuleHeading(s.module_heading),mobilePos=normalizedModuleMobilePosition(s.module_mobile_position);
    order.forEach((v,i)=>root.setAttribute(`data-module-${i+1}`,v));
    for(const key of MODULE_KEYS){const cap=key[0].toUpperCase()+key.slice(1);root.dataset[`module${cap}Enabled`]=String(!!enabled[key]);root.dataset[`module${cap}Size`]=sizes[key];root.dataset[`module${cap}Mobile`]=mobile[key];root.dataset[`module${cap}Surface`]=surfaces[key];root.dataset[`module${cap}Spacing`]=spacing[key];root.dataset[`module${cap}Radius`]=radii[key];root.dataset[`module${cap}Heading`]=headings[key];root.dataset[`module${cap}MobilePosition`]=mobilePos[key]}
    const visibility={showQuick:s.show_quick_stats,showInstall:s.show_install,showSupport:s.show_support,showLive:s.show_live_badge,showPercentage:s.show_percentage,showUsedDetail:s.show_used_detail,showStatus:s.show_status_badge,showCountry:s.show_location_country,showDownload:s.show_download_action,showCopy:s.show_copy_action,showThemeAction:s.show_theme_action,showDescriptions:s.show_section_descriptions};Object.entries(visibility).forEach(([k,v])=>root.dataset[k]=String(!!v));
    const primary=s.primary_color||s.custom_primary||defaults.primary_color,secondary=s.secondary_color||s.custom_secondary||defaults.secondary_color;
    const vars={'--custom-accent':primary,'--custom-accent2':secondary,'--background-intensity':Math.max(0,Math.min(1,Number(s.background_intensity||0)/100)),'--card-opacity':Math.max(.5,Math.min(1,Number(s.card_opacity||82)/100)),'--motion-speed':100/Math.max(1,Number(s.motion_speed||100)),'--motion-power':Math.max(.4,Math.min(2,Number(s.motion_intensity||100)/100)),'--particle-density':Math.max(0,Math.min(1.2,Number(s.particle_density||0)/100)),'--engine-speed':Math.max(.5,Math.min(1.8,Number(s.motion_speed||100)/100)),'--engine-density':Math.max(0,Math.min(1.2,Number(s.particle_density||0)/100)),'--status-online':s.online_color||defaults.online_color,'--status-offline':s.offline_color||defaults.offline_color,'--status-warning':s.warning_color||defaults.warning_color,'--status-danger':s.danger_color||defaults.danger_color,'--pill-color':s.pill_color||defaults.pill_color,'--action-color':s.action_color||primary};Object.entries(vars).forEach(([k,v])=>root.style.setProperty(k,String(v)));
    const setText=(sel,value)=>{const el=doc.querySelector(sel);if(el&&value!==undefined)el.textContent=value};setText('.portal-label',s.portal_label||defaults.portal_label);if(String(s.portal_title||'').trim())setText('.portal-copy h1',s.portal_title);setText('.portal-copy p',s.portal_subtitle||defaults.portal_subtitle);
    updateStudioTokenPreview(s);
    const sig=[s.background,s.animation,s.motion_speed,s.motion_intensity,s.particle_density,s.background_intensity,previewDevice,resolvedTheme(s)].join('|');
    const engine=frame.contentWindow?.SubscriptionBackgroundEngine;if(engine&&sig!==lastVisualSignature){lastVisualSignature=sig;try{engine.refresh()}catch(_){}}if(engine&&!previewPaused){try{engine.resume()}catch(_){}}
    if(replay){const entrance=s.entrance_animation||'stagger';root.dataset.entrance='none';void doc.body?.offsetWidth;requestAnimationFrame(()=>{root.dataset.entrance=entrance})}
    applyPreviewPlayback();
  }
  function replayPreviewEntrance(){applyPreviewSettingsToFrame(currentSettings(),{replay:true})}
  function pulsePreviewBackground(){const frame=q('#studio-preview-frame'),root=frame?.contentDocument?.documentElement;if(!root)return;const s=currentSettings(),normal=Math.max(.4,Math.min(2,Number(s.motion_intensity||100)/100));root.style.setProperty('--motion-power','2');try{frame.contentWindow?.SubscriptionBackgroundEngine?.refresh()}catch(_){}setTimeout(()=>{root.style.setProperty('--motion-power',String(normal));try{frame.contentWindow?.SubscriptionBackgroundEngine?.refresh()}catch(_){ }},1200)}
  function showPreviewToast(){const frame=q('#studio-preview-frame');if(!frame?.contentDocument)return;applyPreviewSettingsToFrame(currentSettings());try{if(typeof frame.contentWindow?.showToast==='function'){frame.contentWindow.showToast('Template preview · toast is live');return}}catch(_){}const el=frame.contentDocument.getElementById('toast');if(el){el.textContent='Template preview · toast is live';el.classList.remove('show');void el.offsetWidth;el.classList.add('show')}}
  q('#studio-replay-entrance')?.addEventListener('click',replayPreviewEntrance);
  q('#studio-pulse-background')?.addEventListener('click',pulsePreviewBackground);
  q('#studio-preview-toast')?.addEventListener('click',showPreviewToast);

  function applyPreviewPlayback(){
    const frame=q('#studio-preview-frame');
    if(!frame?.contentDocument)return;
    frame.contentDocument.documentElement.dataset.previewPaused=String(previewPaused);
    const engine=frame.contentWindow?.SubscriptionBackgroundEngine;
    if(engine){previewPaused?engine.pause():engine.resume();}
    const btn=q('#studio-preview-motion-toggle');
    if(btn){btn.classList.toggle('active',!previewPaused);btn.setAttribute('aria-pressed',String(!previewPaused));btn.querySelector('[data-studio-pause]').hidden=previewPaused;btn.querySelector('[data-studio-play]').hidden=!previewPaused;btn.querySelector('[data-studio-motion-text]').textContent=previewPaused?'Resume motion':'Pause motion';}
  }
  let previewSizeObserver=null;
  function fitFrame(){
    const frame=q('#studio-preview-frame'),stage=q('.studio8-frame-stage'),canvas=q('.studio8-frame-canvas');
    if(!frame||!stage||!canvas||!frame.contentDocument?.body||!stage.clientWidth)return;
    const baseWidth=previewDevice==='mobile'?390:1280;
    const doc=frame.contentDocument,root=doc.documentElement,body=doc.body;
    frame.setAttribute('scrolling','no');
    if(frame.style.width!==baseWidth+'px')frame.style.width=baseWidth+'px';
    const shell=doc.querySelector('.portal-shell');
    const bottom=shell?Math.ceil(shell.getBoundingClientRect().bottom+doc.defaultView.scrollY+(parseFloat(doc.defaultView.getComputedStyle(body).paddingBottom)||0)):Math.max(root.scrollHeight,body.scrollHeight);
    const fullHeight=Math.max(620,Math.min(20000,bottom));
    const cs=getComputedStyle(stage);
    const padX=(parseFloat(cs.paddingLeft)||0)+(parseFloat(cs.paddingRight)||0);
    const availableWidth=Math.max(1,stage.clientWidth-padX-4);
    const widthScale=Math.min(1,availableWidth/baseWidth);
    const scale=previewFit==='actual'?1:previewFit==='page'?widthScale*.78:widthScale;
    frame.style.height=fullHeight+'px';
    frame.style.transformOrigin='top left';
    frame.style.transform=`scale(${scale})`;
    canvas.style.width=Math.ceil(baseWidth*scale)+'px';
    canvas.style.height=Math.ceil(fullHeight*scale)+'px';
    stage.dataset.previewFit=previewFit;
    stage.dataset.previewDevice=previewDevice;
    stage.style.overflow='auto';
    qa('[data-preview-fit]').forEach(b=>{const active=b.dataset.previewFit===previewFit;b.classList.toggle('active',active);b.setAttribute('aria-pressed',String(active))});
    qa('[data-preview-device]').forEach(b=>{const active=b.dataset.previewDevice===previewDevice;b.classList.toggle('active',active);b.setAttribute('aria-pressed',String(active))});
  }
  async function refreshPreview(){
    clearTimeout(previewTimer);
    const s=currentSettings();updateRangeLabels();updateSummaries(s);
    const frame=q('#studio-preview-frame');if(!frame)return;
    const token=++frameToken;
    const applyFrame=()=>{if(token!==frameToken)return;previewSizeObserver?.disconnect();const shell=frame.contentDocument?.querySelector('.portal-shell');if(shell&&'ResizeObserver' in window){previewSizeObserver=new ResizeObserver(()=>requestAnimationFrame(fitFrame));previewSizeObserver.observe(shell);}frame.style.display='block';frame.style.visibility='visible';frame.style.opacity='1';applyPreviewSettingsToFrame(s,{replay:true});requestAnimationFrame(()=>requestAnimationFrame(fitFrame));setTimeout(()=>{if(token===frameToken){applyPreviewSettingsToFrame(currentSettings());fitFrame()}},160);setTimeout(()=>{if(token===frameToken)fitFrame()},480);setTimeout(()=>{if(token===frameToken)fitFrame()},900)};
    frame.onload=applyFrame;
    try{
      const r=await fetch('/api/subscriptions/template-preview',{method:'POST',headers:csrfHeaders(true),credentials:'same-origin',cache:'no-store',body:JSON.stringify({settings:{...s,theme_default:resolvedTheme(s)},subscription_id:SUB_STUDIO_TARGET_ID||null})});
      if(!r.ok)throw new Error(`Preview HTTP ${r.status}`);
      const html=await r.text();
      if(token!==frameToken)return;
      frame.srcdoc=html;
    }catch(err){
      console.warn('Server-rendered template preview unavailable; using local preview fallback.',err);
      if(token!==frameToken)return;
      frame.srcdoc=previewDoc(s);
    }
  }

  function schedulePreview(now=false){clearTimeout(previewTimer);previewTimer=setTimeout(refreshPreview,now?0:90)}
  q('#sub-settings-modal')?.addEventListener('input',()=>{const s=currentSettings();updateRangeLabels();updateSummaries(s);applyPreviewSettingsToFrame(s);schedulePreview()});q('#sub-settings-modal')?.addEventListener('change',e=>{if(e.target.name==='portal-animation-choice')setValue('portal-animation',e.target.value);const s=currentSettings();updateStudioTokenPreview(s);applyPreviewSettingsToFrame(s,{replay:e.target.name==='sub-entrance-animation'});schedulePreview()});
  qa('[data-preview-theme]').forEach(btn=>btn.addEventListener('click',()=>{previewTheme=btn.dataset.previewTheme;qa('[data-preview-theme]').forEach(b=>{b.classList.toggle('active',b===btn);b.setAttribute('aria-pressed',String(b===btn))});applyPreviewSettingsToFrame(currentSettings());schedulePreview(true)}));
  qa('[data-preview-device]').forEach(btn=>btn.addEventListener('click',()=>{previewDevice=btn.dataset.previewDevice==='mobile'?'mobile':'desktop';q('.studio8-frame-stage')?.setAttribute('data-preview-device',previewDevice);qa('[data-preview-device]').forEach(b=>b.classList.toggle('active',b===btn));fitFrame();applyPreviewSettingsToFrame(currentSettings(),{replay:true});schedulePreview(true)}));
  qa('[data-preview-fit]').forEach(btn=>btn.addEventListener('click',()=>{previewFit=['page','width','actual'].includes(btn.dataset.previewFit)?btn.dataset.previewFit:'page';q('.studio8-frame-stage')?.setAttribute('data-preview-fit',previewFit);qa('[data-preview-fit]').forEach(b=>b.classList.toggle('active',b===btn));fitFrame()}));
  q('#studio-preview-motion-toggle')?.addEventListener('click',()=>{previewPaused=!previewPaused;applyPreviewPlayback()});
  new ResizeObserver(()=>fitFrame()).observe(q('.studio8-frame-stage'));
  new MutationObserver(()=>{if(previewTheme==='auto')schedulePreview()}).observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});
  const settingsModal=q('#sub-settings-modal');if(settingsModal)new MutationObserver(()=>{if(settingsModal.getAttribute('aria-hidden')==='false'){activateTab('layout');const stage=q('.studio8-frame-stage');if(stage){stage.scrollTop=0;stage.scrollLeft=0;}setTimeout(()=>{applySettings(SUB_SETTINGS||{});schedulePreview(true);setTimeout(fitFrame,220)},0)}}).observe(settingsModal,{attributes:true,attributeFilter:['aria-hidden']});
  activateTab('layout');updateRangeLabels();updateStudioTokenPreview();schedulePreview(true);
})();


(() => {
  'use strict';
  const q=(s,r=document)=>r.querySelector(s),qa=(s,r=document)=>[...r.querySelectorAll(s)];
  let profiles=[],activeProfile='',pendingScope='create',updatingName='';
  const notify=(ok,msg)=>{try{(ok?toastOk:toastBad)(msg)}catch(_){console[ok?'log':'error'](msg)}};
  async function request(url, opts = {}) {
    const method = String(opts.method || 'GET').toUpperCase();
    const headers = Object.assign({}, opts.headers || {});

    if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      Object.assign(headers, window.csrfHeaders?.(true) || {'Content-Type': 'application/json'});
      if (!headers['Content-Type']) headers['Content-Type'] = 'application/json';
    }

    const r = await fetch(url, {
      credentials: 'same-origin',
      cache: 'no-store',
      ...opts,
      method,
      headers,
    });

    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      throw new Error(j.detail || j.message || j.error || `HTTP ${r.status}`);
    }
    return j;
  }
  function profileSelects(){return [q('#sub-profile-select'),q('#studio-profile-select')].filter(Boolean)}
  function selectedName(scope){return (scope==='studio'?q('#studio-profile-select'):q('#sub-profile-select'))?.value||''}
  function syncSelects(selected=''){for(const select of profileSelects()){const current=selected||select.value;select.innerHTML='<option value="">Choose profile…</option>'+profiles.map(p=>`<option value="${escapeHtml(p.name)}">${escapeHtml(p.name)}${p.name===activeProfile?' · default':''}</option>`).join('');if(profiles.some(p=>p.name===current))select.value=current}}
  function escapeHtml(v){return String(v??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
  async function loadProfiles(selected=''){if(window.RESELLER_PERMISSIONS&&!window.RESELLER_PERMISSIONS.includes('profiles'))return;try{const j=await request('/api/subscription_profiles');profiles=j.profiles||[];activeProfile=j.active||'';syncSelects(selected||activeProfile||'')}catch(err){notify(false,'Could not load subscription profiles: '+err.message)}}
  function clientState(){
    const form=q('#sub-form');if(!form)return{};const get=name=>form.elements[name]?.value??'';const yes=name=>!!form.elements[name]?.checked;
    return {name:get('name'),note:get('note'),data_limit_value:get('data_limit_value'),data_limit_unit:get('data_limit_unit'),time_limit_days:get('time_limit_days'),time_limit_hours:get('time_limit_hours'),time_limit_minutes:get('time_limit_minutes'),phone_number:get('phone_number'),telegram_id:get('telegram_id'),start_on_first_use:yes('start_on_first_use'),unlimited:yes('unlimited'),mode:typeof MODE==='string'?MODE:'new'};
  }
  function interfaceDescriptor(item){return {scope:item?.scope||'',node_id:item?.node_id??null,node_name:item?.node_name||item?.location||'',iface:item?.iface||'',name:item?.name||'',address:item?.address||item?.interface_address||'',peer_id:item?.peer_id??null,id:item?.id??null}}
  function interfaceState(){let items=[];try{items=selectedItems()}catch(_){}return items.map(interfaceDescriptor)}
  async function ensureTemplateLoaded(){
    if(q('input[name="sub-layout"]:checked'))return;
    try{const settings=await request('/api/subscriptions/settings');try{SUB_SETTINGS=settings}catch(_){window.SUB_SETTINGS=settings}window.SubscriptionStudio?.apply?.(settings||{})}catch(_){}
  }
  function profilePayload(){
    const include={client:checked('profile-include-client'),advanced:checked('profile-include-advanced'),interfaces:checked('profile-include-interfaces'),template:checked('profile-include-template')};
    const profile={include};
    if(include.client)profile.client=clientState();
    if(include.advanced)profile.advanced=window.SubscriptionAdvancedV9?.getState?.()||{};
    if(include.interfaces)profile.interfaces=interfaceState();
    if(include.template)profile.template=window.SubscriptionStudio?.collect?.()||{};
    return profile;
  }
  function checked(id){return !!q('#'+id)?.checked}
  function openSave(scope, {update = false} = {}) {
    pendingScope = scope;
    updatingName = update ? selectedName(scope) : '';

    const modal = q('#subscription-profile-modal');
    if (!modal) return;

    modal.classList.add('open');
    modal.setAttribute('aria-hidden', 'false');
    document.body.classList.add('subx-modal-open');

    const nameInput = q('#subscription-profile-name');
    if (nameInput) nameInput.value = updatingName || '';

    const title = q('#subscription-profile-title');
    if (title) title.textContent = update ? 'Update subscription profile' : 'Save subscription profile';

    const confirmButton = q('#subscription-profile-confirm');
    if (confirmButton) {
      confirmButton.innerHTML = update
        ? '<i class="fas fa-rotate"></i> Update profile'
        : '<i class="fas fa-save"></i> Save profile';
    }

    const studio = scope === 'studio';
    for (const [id, value] of [
      ['profile-include-client', !studio],
      ['profile-include-advanced', !studio],
      ['profile-include-interfaces', !studio],
      ['profile-include-template', true],
    ]) {
      const control = q('#' + id);
      if (control) control.checked = value;
    }

    setTimeout(() => nameInput?.focus(), 30);
  }

  function closeSave() {
    const modal = q('#subscription-profile-modal');
    modal?.classList.remove('open');
    modal?.setAttribute('aria-hidden', 'true');
    updatingName = '';

    if (!q('#sub-modal.open, #sub-settings-modal.open, #details-modal.open, #label-edit-modal.open')) {
      document.body.classList.remove('subx-modal-open');
    }
  }

  async function saveProfile() {
    const name = String(q('#subscription-profile-name')?.value || '').trim();
    if (!name) {
      notify(false, 'Enter a profile name.');
      q('#subscription-profile-name')?.focus();
      return;
    }

    if (checked('profile-include-template')) await ensureTemplateLoaded();

    const profile = profilePayload();
    if (!Object.values(profile.include).some(Boolean)) {
      notify(false, 'Select at least one profile section.');
      return;
    }

    const saveButton = q('#subscription-profile-confirm');
    if (saveButton) saveButton.disabled = true;

    try {
      const wasUpdate = !!updatingName;
      const j = await request('/api/subscription_profiles', {
        method: 'POST',
        body: JSON.stringify({name, profile, activate: true}),
      });

      await loadProfiles(j.saved_name || j.name || name);
      closeSave();
      notify(true, wasUpdate ? 'Profile updated.' : 'Profile saved.');
    } catch (err) {
      notify(false, 'Profile save failed: ' + err.message);
    } finally {
      if (saveButton) saveButton.disabled = false;
    }
  }
  function applyClient(data={}){const form=q('#sub-form');if(!form)return;for(const [name,value] of Object.entries(data)){const el=form.elements[name];if(!el||name==='mode')continue;if(el.type==='checkbox')el.checked=!!value;else el.value=value??'';el.dispatchEvent(new Event('input',{bubbles:true}));el.dispatchEvent(new Event('change',{bubbles:true}))}}
  function matches(item,d){if(!item||!d)return false;if(d.peer_id!=null&&item.peer_id!=null)return String(d.peer_id)===String(item.peer_id);if(d.id!=null&&item.id!=null&&String(d.scope)===String(item.scope))return String(d.id)===String(item.id);return String(item.scope||'')===String(d.scope||'')&&String(item.iface||'')===String(d.iface||'')&&(d.node_id==null||item.node_id==null||String(item.node_id)===String(d.node_id))}
  async function applyInterfaces(descriptors=[],mode='new'){
    if(!Array.isArray(descriptors)||!descriptors.length)return;
    const modeButton=q(`.subx-mode button[data-mode="${mode==='current'?'current':'new'}"]`);if(modeButton&&typeof MODE==='string'&&MODE!==mode){modeButton.click();await new Promise(resolve=>setTimeout(resolve,350))}
    try{if((mode==='new'&&!NEW_ITEMS.length)||(mode==='current'&&!CURRENT_ITEMS.length))await loadPickers()}catch(_){}
    if(mode==='current'){
      CURRENT_SELECTED.clear();CURRENT_ITEMS.forEach((item,index)=>{if(descriptors.some(d=>matches(item,d)))CURRENT_SELECTED.add(String(item.peer_id))});renderPicker();updateSelected();return;
    }
    SCOPE='all'; SEARCH=''; if(q('#inbound-search')) q('#inbound-search').value='';
    newInterfaceSelection.clear();
    NEW_ITEMS.filter(item => descriptors.some(d => matches(item,d))).forEach(item => newInterfaceSelection.add(interfaceKey(item)));
    renderPicker();
  }
  async function applyProfile(scope){const name=selectedName(scope);if(!name){notify(false,'Choose a subscription profile first.');return}try{const j=await request(`/api/subscription_profiles/${encodeURIComponent(name)}`),p=j.profile||{};if(p.client)applyClient(p.client);if(p.advanced)window.SubscriptionAdvancedV9?.applyState?.(p.advanced);if(p.template)window.SubscriptionStudio?.apply?.(p.template);if(p.interfaces)await applyInterfaces(p.interfaces,p.client?.mode||'new');notify(true,`Applied profile “${name}”.`)}catch(err){notify(false,'Profile apply failed: '+err.message)}}

  async function setDefaultProfile(scope){const name=selectedName(scope);if(!name){notify(false,'Choose a profile first.');return}try{await request(`/api/subscription_profiles/${encodeURIComponent(name)}/activate`,{method:'POST',body:'{}'});await loadProfiles(name);notify(true,`“${name}” is now the default profile.`)}catch(err){notify(false,'Could not set default profile: '+err.message)}}
  function profileTextPrompt(title, initialValue = '') {
    return new Promise(resolve => {
      document.querySelectorAll('.profile8-text-dialog-shell').forEach(node => node.remove());

      const shell = document.createElement('div');
      shell.className = 'profile8-text-dialog-shell open';
      shell.innerHTML = `
        <button type="button" class="profile8-text-dialog-backdrop" aria-label="Cancel"></button>
        <section class="profile8-text-dialog" role="dialog" aria-modal="true" aria-label="${escapeHtml(title)}">
          <header>
            <span><i class="fas fa-pen"></i></span>
            <div><b>${escapeHtml(title)}</b><small>Use a short, recognizable profile name.</small></div>
          </header>
          <label><span>Profile name</span><input class="input" maxlength="80"></label>
          <footer>
            <button type="button" class="btn secondary" data-profile-prompt-cancel>Cancel</button>
            <button type="button" class="btn" data-profile-prompt-ok><i class="fas fa-check"></i> Continue</button>
          </footer>
        </section>`;

      document.body.appendChild(shell);
      const input = shell.querySelector('input');
      input.value = String(initialValue || '');
      input.select();

      const finish = value => {
        shell.classList.remove('open');
        setTimeout(() => shell.remove(), 140);
        resolve(value);
      };

      shell.querySelector('[data-profile-prompt-ok]').onclick = () => finish(input.value.trim());
      shell.querySelector('[data-profile-prompt-cancel]').onclick = () => finish(null);
      shell.querySelector('.profile8-text-dialog-backdrop').onclick = () => finish(null);
      shell.addEventListener('keydown', event => {
        if (event.key === 'Escape') finish(null);
        if (event.key === 'Enter') {
          event.preventDefault();
          finish(input.value.trim());
        }
      });

      setTimeout(() => input.focus(), 20);
    });
  }

  async function renameProfile(scope) {
    const old = selectedName(scope);
    if (!old) {
      notify(false, 'Choose a profile first.');
      return;
    }

    const next = String(await profileTextPrompt('Rename subscription profile', old) || '').trim();
    if (!next || next === old) return;

    try {
      await request(`/api/subscription_profiles/${encodeURIComponent(old)}/rename`, {
        method: 'POST',
        body: JSON.stringify({name: next}),
      });
      await loadProfiles(next);
      notify(true, 'Profile renamed.');
    } catch (err) {
      notify(false, 'Profile rename failed: ' + err.message);
    }
  }

  async function deleteProfile(scope) {
    const name = selectedName(scope);
    if (!name) {
      notify(false, 'Choose a profile to delete.');
      return;
    }

    const accepted = typeof subConfirm === 'function'
      ? await subConfirm({
          title: 'Delete subscription profile?',
          body: `Delete “${name}”? This does not delete clients or WireGuard configs.`,
          yesText: 'Delete profile',
          noText: 'Cancel',
          danger: true,
        })
      : await window.wgConfirm(`Delete subscription profile “${name}”?`);

    if (!accepted) return;

    try {
      await request(`/api/subscription_profiles/${encodeURIComponent(name)}`, {method: 'DELETE'});
      await loadProfiles();
      notify(true, 'Profile deleted.');
    } catch (err) {
      notify(false, 'Profile delete failed: ' + err.message);
    }
  }
  function wire(){
    q('#sub-profile-apply')?.addEventListener('click',()=>applyProfile('create'));q('#studio-profile-apply')?.addEventListener('click',()=>applyProfile('studio'));
    q('#sub-profile-save')?.addEventListener('click',()=>openSave('create'));q('#studio-profile-save')?.addEventListener('click',()=>openSave('studio'));
    q('#sub-profile-update')?.addEventListener('click',()=>{if(selectedName('create'))openSave('create',{update:true});else notify(false,'Choose a profile to update.')});q('#studio-profile-update')?.addEventListener('click',()=>{if(selectedName('studio'))openSave('studio',{update:true});else notify(false,'Choose a profile to update.')});
    q('#sub-profile-default')?.addEventListener('click',()=>setDefaultProfile('create'));q('#studio-profile-default')?.addEventListener('click',()=>setDefaultProfile('studio'));q('#sub-profile-rename')?.addEventListener('click',()=>renameProfile('create'));q('#studio-profile-rename')?.addEventListener('click',()=>renameProfile('studio'));q('#sub-profile-delete')?.addEventListener('click',()=>deleteProfile('create'));q('#studio-profile-delete')?.addEventListener('click',()=>deleteProfile('studio'));
    q('#subscription-profile-confirm')?.addEventListener('click', saveProfile);
    q('#subscription-profile-close')?.addEventListener('click', closeSave);
    q('#subscription-profile-cancel')?.addEventListener('click', closeSave);
    q('#subscription-profile-modal')?.addEventListener('click', e => {
      if (e.target.dataset.closeSubProfile) closeSave();
    });
    q('#subscription-profile-modal')?.addEventListener('keydown', e => {
      if (e.key === 'Escape') closeSave();
    });
    profileSelects().forEach(select=>select.addEventListener('change',()=>{for(const other of profileSelects())if(other!==select)other.value=select.value}));
    loadProfiles();
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',wire,{once:true});else wire();
  window.SubscriptionProfilesV9={reload:loadProfiles,apply:applyProfile,openSave};
})();


(() => {
  'use strict';
  const q=(s,p=document)=>p.querySelector(s);
  const qa=(s,p=document)=>[...p.querySelectorAll(s)];
  const emit=(el,type='input')=>el&&el.dispatchEvent(new Event(type,{bubbles:true}));

  function fixedClientUI(){
    const input=q('#sub-peer-endpoint');
    const guide=q('#sub-fixed-client-info');
    const state=q('#sub-fixed-client-state');
    const summary=q('#sub-fixed-client-summary');
    const clear=q('#sub-fixed-client-clear');
    if(!input||!guide) return;
    const sync=()=>{
      const active=!!input.value.trim();
      guide.classList.toggle('has-value',active);
      if(state) state.textContent=active?'Override active':'Important guide';
      if(summary) summary.textContent=active?'A fixed server-side destination is currently configured.':'Most clients should leave this field empty.';
      if(clear) clear.disabled=!active;
    };
    input.addEventListener('input',sync);
    input.addEventListener('focus',()=>{ if(!guide.open) guide.classList.add('is-attention'); });
    input.addEventListener('blur',()=>guide.classList.remove('is-attention'));
    guide.addEventListener('toggle',()=>{ if(guide.open) guide.classList.add('was-opened'); });
    clear?.addEventListener('click',()=>{ input.value='';emit(input);emit(input,'change');input.focus();sync(); });
    sync();
  }

  const identityFields={
    label:q('#portal-label'),title:q('#portal-title'),subtitle:q('#portal-subtitle'),icon:q('#portal-icon')
  };
  function count(el,id,max){const out=q(id);if(out)out.textContent=`${(el?.value||'').length}/${max}`}
  function checked(name,fallback){return q(`input[name="${name}"]:checked`)?.value||fallback}
  function syncIdentity(){
    const {label,title,subtitle,icon}=identityFields;
    count(label,'#studio92-label-count',40);count(title,'#studio92-title-count',48);count(subtitle,'#studio92-subtitle-count',150);
    const mini=q('#studio92-mini-hero');
    if(mini){mini.dataset.align=checked('sub-title-align','left');mini.dataset.logo=checked('sub-logo-size','medium')}
    const set=(id,val)=>{const el=q(id);if(el)el.textContent=val};
    set('#studio92-mini-label',(label?.value||'Secure WireGuard portal').trim()||'Secure WireGuard portal');
    set('#studio92-mini-title',(title?.value||'premium-user').trim()||'premium-user');
    set('#studio92-mini-subtitle',(subtitle?.value||'Your account is ready.').trim()||'Your account is ready.');
    const miniIcon=q('#studio92-mini-icon');if(miniIcon)miniIcon.className=icon?.value||'fas fa-bolt';
    qa('[data-studio-icon]').forEach(btn=>btn.classList.toggle('active',btn.dataset.studioIcon===(icon?.value||'fas fa-bolt')));
  }
  for(const el of Object.values(identityFields))el?.addEventListener('input',syncIdentity);
  qa('input[name="sub-title-align"],input[name="sub-logo-size"]').forEach(el=>el.addEventListener('change',syncIdentity));
  qa('[data-studio-icon]').forEach(btn=>btn.addEventListener('click',()=>{
    if(!identityFields.icon)return;
    identityFields.icon.value=btn.dataset.studioIcon;
    emit(identityFields.icon);emit(identityFields.icon,'change');syncIdentity();
  }));
  q('#studio92-copy-default')?.addEventListener('click',()=>{
    if(identityFields.label)identityFields.label.value='Secure WireGuard portal';
    if(identityFields.subtitle)identityFields.subtitle.value='Your account is ready. Install WireGuard, then scan QR or import a config.';
    emit(identityFields.label);emit(identityFields.subtitle);syncIdentity();
  });
  q('#studio92-title-client')?.addEventListener('click',()=>{
    if(identityFields.title){identityFields.title.value='';emit(identityFields.title);identityFields.title.focus()}syncIdentity();
  });

  const supportMeta={
    telegram:['fab fa-telegram','Telegram'],whatsapp:['fab fa-whatsapp','WhatsApp'],phone:['fas fa-phone','Phone'],email:['fas fa-envelope','Email'],website:['fas fa-globe','Website'],instagram:['fab fa-instagram','Instagram']
  };
  function syncSupport(){
    const preview=q('#studio92-support-preview-list');
    const active=[];
    for(const [key,[icon,label]] of Object.entries(supportMeta)){
      const input=q('#sup-'+key);const card=q(`[data-support-channel="${key}"]`);const value=(input?.value||'').trim();
      card?.classList.toggle('has-value',!!value);
      const state=card?.querySelector('.studio92-channel-state');if(state)state.textContent=value?'Active':'Empty';
      if(value)active.push({key,icon,label,value});
    }
    const sum=q('#studio-support-summary');if(sum)sum.textContent=`${active.length} active`;
    if(preview){
      preview.innerHTML=active.length?active.map(x=>`<span class="studio92-support-preview-item"><i class="${x.icon}"></i><span><b>${x.label}</b><small>${String(x.value).replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]))}</small></span></span>`).join(''):'<span class="studio92-support-empty"><i class="fas fa-eye-slash"></i>No support channels configured</span>';
    }
  }
  for(const key of Object.keys(supportMeta))q('#sup-'+key)?.addEventListener('input',syncSupport);
  qa('[data-clear-support]').forEach(btn=>btn.addEventListener('click',()=>{const el=q('#sup-'+btn.dataset.clearSupport);if(el){el.value='';emit(el);emit(el,'change');el.focus()}syncSupport()}));

  const modal=q('#sub-settings-modal');
  if(modal){
    new MutationObserver(()=>{syncIdentity();syncSupport()}).observe(modal,{attributes:true,attributeFilter:['class','aria-hidden']});
  }
  document.addEventListener('change',e=>{
    if(e.target.matches('input[name="sub-title-align"],input[name="sub-logo-size"],#portal-icon'))syncIdentity();
  });
  setTimeout(()=>{fixedClientUI();syncIdentity();syncSupport()},0);
})();


(() => {
  'use strict';
  const q=(s,r=document)=>r.querySelector(s), qa=(s,r=document)=>[...r.querySelectorAll(s)];
  function updateFixedClientState(){
    const input=q('#sub-peer-endpoint'); const summary=q('#sub-fixed-client-summary'); const state=q('#sub-fixed-client-state'); const info=q('#sub-fixed-client-info'); const reset=q('#sub-fixed-client-clear');
    if(!input) return; const has=!!input.value.trim();
    if(summary) summary.textContent = has ? 'A fixed destination is configured. Make sure this client always comes from that exact public endpoint.' : 'Most clients should leave this field empty and use automatic endpoint behavior.';
    if(state) state.textContent = has ? 'Override set' : 'Info';
    if(info) info.classList.toggle('has-value', has);
    if(reset) reset.disabled = !has;
  }
  function wireFixed(){
    const input=q('#sub-peer-endpoint'), reset=q('#sub-fixed-client-clear');
    if(!input || input.dataset.fixedInputWired==='1') return; input.dataset.fixedInputWired='1';
    input.addEventListener('input', updateFixedClientState);
    if(reset) reset.addEventListener('click', ()=>{ input.value=''; input.dispatchEvent(new Event('input',{bubbles:true})); input.focus(); });
    const modal=q('#sub-modal'); if(modal) new MutationObserver(()=>{ if(modal.getAttribute('aria-hidden')==='false') setTimeout(updateFixedClientState,0); }).observe(modal,{attributes:true,attributeFilter:['aria-hidden']});
    updateFixedClientState();
  }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', wireFixed); else wireFixed();
})();

(() => {
  'use strict';
  const q=(s,r=document)=>r.querySelector(s), qa=(s,r=document)=>[...r.querySelectorAll(s)];
  function syncFixedGuide(){
    const input=q('#sub-peer-endpoint'), summary=q('#sub-fixed-client-summary'), card=q('.advanced-guide-fixed-guide'), clear=q('#sub-fixed-client-clear');
    if(!input) return;
    const has=!!input.value.trim();
    if(summary) summary.textContent = has ? 'A fixed destination is set. Confirm that this client always keeps the same reachable public host and UDP port.' : 'Most clients should leave this field empty and use automatic endpoint behavior.';
    if(card) card.classList.toggle('has-value', has);
    if(clear) clear.disabled=!has;
  }
  function bindFixed(){
    const input=q('#sub-peer-endpoint');
    if(!input || input.dataset.fixedControlBound==='1') return;
    input.dataset.fixedControlBound='1';
    input.addEventListener('input', syncFixedGuide);
    q('#sub-fixed-client-clear')?.addEventListener('click', ()=>{input.value=''; input.dispatchEvent(new Event('input',{bubbles:true})); input.focus();});
    syncFixedGuide();
  }
  function onOpenWatch(modalSel, cb){
    const el=q(modalSel); if(!el) return;
    new MutationObserver(()=>{ if(el.getAttribute('aria-hidden')==='false') setTimeout(cb,20); }).observe(el,{attributes:true,attributeFilter:['aria-hidden']});
  }
  function init(){ bindFixed(); }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', init); else init();
  onOpenWatch('#sub-modal', ()=>{bindFixed(); syncFixedGuide();});
})();



(() => {
  'use strict';
  const q=(s,r=document)=>r.querySelector(s);
  const qa=(s,r=document)=>[...r.querySelectorAll(s)];
  const root=document.documentElement;

  function validTheme(v){ return v==='light'||v==='dark'; }
  function currentTheme(){
    if(validTheme(root.dataset.theme)) return root.dataset.theme;
    return matchMedia('(prefers-color-scheme: light)').matches?'light':'dark';
  }
  function persistTheme(theme){
    try{
      localStorage.setItem('wg-panel-theme',theme);
      localStorage.setItem('panel-theme',theme);
      ['theme','app-theme','color-theme'].forEach(key=>{
        if(localStorage.getItem(key)!==null) localStorage.setItem(key,theme);
      });
    }catch(_){}
  }
  function renderPanelThemeButton(){
    const btn=q('#subx-panel-theme-toggle'); if(!btn) return;
    const theme=currentTheme(), toLight=theme==='dark';
    btn.classList.toggle('is-dark',theme==='dark');
    btn.classList.toggle('is-light',theme==='light');
    btn.innerHTML=`<i class="fas fa-${toLight?'sun':'moon'}"></i><span>${toLight?'Light':'Dark'}</span>`;
    btn.title=toLight?'Switch panel to light mode':'Switch panel to dark mode';
    btn.setAttribute('aria-label',btn.title);
  }
  function applyPanelTheme(theme){
    if(!validTheme(theme)) return;
    root.dataset.theme=theme;
    root.style.colorScheme=theme;
    persistTheme(theme);
    renderPanelThemeButton();
    window.dispatchEvent(new CustomEvent('wgpanel:themechange',{detail:{theme}}));
  }
  function bindPanelTheme(){
    const btn=q('#subx-panel-theme-toggle');
    if(!btn || btn.dataset.advancedButtonsBound==='1') return;
    btn.dataset.advancedButtonsBound='1';
    btn.addEventListener('click',()=>applyPanelTheme(currentTheme()==='dark'?'light':'dark'));
    renderPanelThemeButton();
    new MutationObserver(renderPanelThemeButton).observe(root,{attributes:true,attributeFilter:['data-theme']});
  }

  function init(){bindPanelTheme();}
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',init); else init();
})();

(() => {
  'use strict';
  const q=(s,r=document)=>r.querySelector(s),qa=(s,r=document)=>[...r.querySelectorAll(s)];
  function fixedState(){
    const input=q('#sub-peer-endpoint'),clear=q('#sub-fixed-client-clear');
    if(clear) clear.disabled=!(input&&input.value.trim());
  }
  function bindFixed(){
    const input=q('#sub-peer-endpoint'),trigger=q('#sub-fixed-client-info-trigger'),guide=q('#sub-fixed-client-info'),clear=q('#sub-fixed-client-clear');
    if(input&&input.dataset.fixedGuideBound!=='1'){
      input.dataset.fixedGuideBound='1'; input.addEventListener('input',fixedState);
    }
    if(trigger&&trigger.dataset.fixedGuideBound!=='1'){
      trigger.dataset.fixedGuideBound='1'; trigger.addEventListener('click',()=>{if(!guide)return;guide.open=!guide.open;trigger.setAttribute('aria-expanded',String(guide.open));if(guide.open)guide.scrollIntoView({block:'nearest',behavior:'smooth'});});
    }
    if(clear&&clear.dataset.fixedGuideBound!=='1'){
      clear.dataset.fixedGuideBound='1'; clear.addEventListener('click',()=>{if(!input)return;input.value='';input.dispatchEvent(new Event('input',{bubbles:true}));input.focus();});
    }
    fixedState();
  }
  function watch(sel,cb){const el=q(sel);if(!el)return;new MutationObserver(()=>{if(el.getAttribute('aria-hidden')==='false')setTimeout(cb,30)}).observe(el,{attributes:true,attributeFilter:['aria-hidden']});}
  function init(){bindFixed();}
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
  watch('#sub-modal',bindFixed);
})();

(() => {
  'use strict';
  const q=(s,r=document)=>r.querySelector(s);
  function markCompactSupport(){
    const panel=q('#sub-settings-modal [data-studio8-panel="support"]');
    if(panel) panel.classList.add('studio124-compact-support');
  }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',markCompactSupport); else markCompactSupport();
})();

(() => {
  'use strict';
  const q=(s,r=document)=>r.querySelector(s);
  function tidyDetectedTray(){
    const tray=q('#sub-detected-network-tray');
    if(tray) tray.hidden=!tray.children.length;
  }
  const observerTarget=q('#sub-detected-network-tray');
  if(observerTarget){new MutationObserver(tidyDetectedTray).observe(observerTarget,{childList:true,subtree:true});tidyDetectedTray();}
})();

window.addEventListener('wg-design-change', () => { NOVA_WORKSPACE_KEY=''; NOVA_INSPECTOR_KEY=''; if(novaSubActive())novaReadLocation(); renderSubscriptions(); });

document.addEventListener('keydown', e => { if(e.key === 'Escape') document.querySelectorAll('.subscription-menu[open]').forEach(menu => {menu.open=false;menu.querySelector('summary')?.focus();}); });
document.addEventListener('click', e => {document.querySelectorAll('.subscription-menu[open]').forEach(menu => {if(!menu.contains(e.target))menu.open=false;});});

async function openDiagnosisClient(id){
 await openEdit(id);
 const modal=document.getElementById('sub-modal');
 if(!modal)return;
 const client=SUBS.find(s=>String(s.id)===String(id));
 const field=client?.access?.reason==='expired'?'time_limit_days':'data_limit_value';
 modal.querySelectorAll('.diagnosis-highlight').forEach(e=>e.classList.remove('diagnosis-highlight'));
 const input=modal.querySelector('[name="'+field+'"]');
 input?.closest('label')?.classList.add('diagnosis-highlight');
 modal.querySelector('.diagnosis-help')?.remove();
 const note=document.createElement('p');note.className='diagnosis-help';note.textContent='Review data and time limits here. Save changes, then use the client’s Enable or reset actions if needed. Resetting usage or time is a separate action.';
 input?.closest('label')?.parentElement?.prepend(note);
 input?.scrollIntoView({block:'center'});input?.focus({preventScroll:true});
}

window.wgOpenSubscriptionDiagnosisEditor=(id)=>{if(!SUBS.some(s=>String(s.id)===String(id)))return false;openDiagnosisClient(id);return true;};
window.addEventListener('wgpanel:diagnosis-changed',()=>loadSubs({force:true}));
window.addEventListener('rp-operation-completed',()=>{if(!modalIsOpen()&&!detailsIsOpen())void loadSubs({force:true});});

// Read-only draft summary; never changes submitted values.


/* Nova client directory and addressable client workspace. Uses the same authorized
   subscription inventory, scoped API wrapper and existing mutation handlers. */
function novaSubActive(){return document.documentElement.dataset.layout==='nova';}
function novaSubFind(id){return SUBS.find(s=>String(s.id)===String(id));}
function novaSubAllowed(permission){return (!window.WGTeamActionAllowed || window.WGTeamActionAllowed(permission,'sub')) && (!window.RESELLER_PERMISSIONS || window.RESELLER_PERMISSIONS.includes(permission));}
function novaApplyPermissions(root){
  window.applyResellerPermissions?.(root);
  if(!novaSubAllowed('manage_inbounds'))root.querySelectorAll('[data-add-inbound],[data-edit-inbound-label],[data-up],[data-down]').forEach(el=>{el.hidden=true;el.disabled=true;el.style.setProperty('display','none','important');});
}
function novaArrangeDirectory(){
  const tools=$('#subx-list-tools'), search=tools?.querySelector('.subx-search-pill')||$('#nova-sub-search-host .subx-search-pill');
  const filters=tools?.querySelectorAll('.subx-filter-row')||[];
  const filterHost=$('#nova-sub-filter-host'), scopeHost=$('#nova-sub-scope-host'), searchHost=$('#nova-sub-search-host');
  if(!tools||!filterHost||!scopeHost||!searchHost)return;
  if(novaSubActive()){
    if(search&&search.parentNode!==searchHost)searchHost.append(search);
    for(const filter of filters)(filter.classList.contains('subx-scope-row')?scopeHost:filterHost).append(filter);
  }else{
    if(search&&search.parentNode!==tools)tools.prepend(search);
    [filterHost,scopeHost].forEach(host=>host.querySelectorAll('.subx-filter-row').forEach(el=>tools.append(el)));
    tools.querySelectorAll('.nova-sub-filter-count,.nova-life-filter-icon').forEach(el=>el.remove());
  }
}

const NOVA_COUNTRY_CODES=new Set('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET EU FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM UN US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW'.split(' '));
function novaCountryCode(l){
  const code=String(l?.country_code||'').trim().toUpperCase();
  if(NOVA_COUNTRY_CODES.has(code))return code;
  const chars=Array.from(String(l?.flag||'')).map(c=>c.codePointAt(0));
  if(chars.length===2&&chars.every(n=>n>=0x1f1e6&&n<=0x1f1ff)){
    const cc=chars.map(n=>String.fromCharCode(65+n-0x1f1e6)).join('');if(NOVA_COUNTRY_CODES.has(cc))return cc;
  }
  return '';
}
function novaCountryName(code){if(!code)return 'No country assigned';try{return new Intl.DisplayNames(['en'],{type:'region'}).of(code)||code;}catch(_){return code;}}
function novaCountryFlag(code){return code&&NOVA_COUNTRY_CODES.has(code)?`<span class="nova-country-flag flag-${code.toLowerCase()}" aria-hidden="true"></span>`:'<i class="fas fa-location-dot nova-country-unknown" aria-hidden="true"></i>';}
function novaSubCountries(s){const out=new Map();for(const l of s.locations||[]){const code=novaCountryCode(l);out.set(code,{code,name:novaCountryName(code)});}return [...out.values()];}
function novaCountryChips(s){const cs=novaSubCountries(s);if(!cs.length)return '<small class="nova-location-empty">No configs</small>';return `<span class="nova-country-chips">${cs.slice(0,3).map(c=>`<span class="nova-country-chip" title="${esc(c.name)}">${novaCountryFlag(c.code)}<span>${esc(c.code||'No country')}</span></span>`).join('')}${cs.length>3?`<small title="${esc(cs.slice(3).map(c=>c.name).join(', '))}">+${cs.length-3}</small>`:''}</span>`;}
function novaCountryFilters(){
  const host=$('#nova-country-filter');if(!host||!novaSubActive())return;
  const counts=new Map();for(const s of SUBS)for(const c of novaSubCountries(s))counts.set(c.code,(counts.get(c.code)||0)+1);
  const items=[...counts].sort((a,b)=>a[0]?b[0]?novaCountryName(a[0]).localeCompare(novaCountryName(b[0])):-1:1);
  const markup=`<h3><i class="fas fa-location-dot" aria-hidden="true"></i> Server locations</h3><div class="nova-country-options"><button type="button" data-nova-country="all" aria-pressed="${SUBX_LIST.country==='all'}"><span><i class="fas fa-globe" aria-hidden="true"></i> All countries</span><b>${SUBS.length}</b></button>${items.map(([cc,n])=>`<button type="button" data-nova-country="${esc(cc)}" title="${cc?esc(novaCountryName(cc)): 'No recognized server-country metadata is assigned to this configuration.'}" aria-pressed="${SUBX_LIST.country===cc}"><span>${novaCountryFlag(cc)} ${esc(novaCountryName(cc))}</span><b>${n}</b></button>`).join('')}</div>`;
  if(host.dataset.markup!==markup){host.innerHTML=markup;host.dataset.markup=markup;}
}

function novaSubBadge(s){const state=subxSubscriptionState(s);return `<span class="nova-sub-state ${esc(state.cls)}"><i aria-hidden="true"></i>${esc(state.label)}</span>`;}
function novaSubUsage(s){
  const capped=Number(s.limit_bytes)>0;
  const used=fmtBytes(s.used_bytes||0),pct=subxUsagePct(s);
  return `<div class="nova-sub-data"><strong>${esc(used)}</strong><small>${capped?` / ${esc(fmtBytes(s.limit_bytes))}`:''}</small>${capped?`<div class="nova-sub-meterline"><progress max="100" value="${pct}" aria-label="Data used"></progress><span>${pct}%</span></div>`:'<small class="nova-sub-unlimited"><i class="fas fa-infinity" aria-hidden="true"></i> No data cap</small>'}</div>`;
}
function novaSubAvatar(s){return `<span class="nova-sub-avatar" aria-hidden="true">${esc(String(s.name||'?').slice(0,2).toUpperCase())}</span>`;}
function novaSubscriptionRow(s){
  const id=esc(s.id),selected=String(s.id)===NOVA_SELECTED;
  return `<article data-sub="${id}" class="nova-client-row${selected?' is-selected':''}"><button type="button" class="nova-client-select" data-nova-select="${id}" aria-pressed="${selected}" aria-label="Select ${esc(s.name)}">${novaSubAvatar(s)}<span><strong>${esc(s.name||'Client')}</strong><small>#${id} · ${(s.locations||[]).length} config${(s.locations||[]).length===1?'':'s'}</small>${novaProtocolChips(s)}${s.reseller_owner?`<small>Reseller · ${esc(s.reseller_owner.username)}</small>`:''}</span></button><div class="nova-client-access">${novaSubBadge(s)}<small>${esc(subscriptionConnectionPresentation(s).label)}</small></div>${novaSubUsage(s)}<div class="nova-client-countries">${novaCountryChips(s)}</div><div class="nova-client-row-actions"><button type="button" data-nova-open="${id}" title="Open client workspace" aria-label="Open ${esc(s.name)}"><i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i></button>${novaClientMenu(s)}</div></article>`;
}
function novaClientMenu(s){
  const state=subxSubscriptionState(s),enable=!s.enabled||['blocked','disabled'].includes(state.cls);
  const action=(permission,key,label,icon,extra='')=>novaSubAllowed(permission)?novaSubAction(s,key,label,icon,extra):'';
  const copy=(kind,label,icon)=>novaSubAllowed('download')?`<button type="button" class="nova-client-action" data-recover-sub-link="${esc(s.id)}" data-link-kind="${kind}"><i class="fas ${icon}" aria-hidden="true"></i><span>${esc(label)}</span></button>`:'';
  const groups=[['Protection',window.RESELLER_PERMISSIONS?.includes('manage_content_protection')?`<a class="nova-client-action" href="/r/adguard?kind=subscriptions&amp;customer=${esc(s.id)}"><i class="fas fa-shield-halved"></i><span>AdGuard protection</span></a>`:''],['Management',action('edit','edit','Edit client','fa-pen')+action('control_access',enable?'sub-enable':'sub-disable',enable?(window.RESELLER_PERMISSIONS?'Enable client':'Enable & reset'):'Disable access','fa-power-off')],['Configuration & portal',action('manage_inbounds','add-inbound','Add configuration','fa-plus')+(novaSubAllowed('network_options')?action('edit','nova-advanced','Edit advanced settings','fa-sliders'):'')+copy('public','Copy public portal','fa-link')+copy('config','Copy configuration URL','fa-copy')+action('portal_design','template','Portal Studio','fa-palette')],['Activity & maintenance',action('logs','subscription-logs','View activity logs','fa-clock-rotate-left')+novaSubAction(s,'sub-diagnose','Diagnose access','fa-stethoscope')+action('reset_data','reset-data','Reset used data','fa-gauge-high','caution')+action('reset_timer','reset-timer','Reset validity timer','fa-clock','caution')],['Danger zone',action('delete','del','Delete client','fa-trash','danger')]];
  return `<details class="subscription-menu nova-sub-menu"><summary aria-label="Client actions" title="Client actions"><i class="fas fa-ellipsis" aria-hidden="true"></i></summary><div class="subscription-menu-items nova-sub-menu-items">${groups.filter(([,body])=>body).map(([label,body])=>`<div class="nova-sub-menu-group"><small>${esc(label)}</small>${body}</div>`).join('')}</div></details>`;
}
function novaSubFacts(rows){return `<dl class="nova-client-facts">${rows.map(([label,val])=>`<div><dt>${esc(label)}</dt><dd>${esc(val==null||val===''?'—':val)}</dd></div>`).join('')}</dl>`;}
function novaSubPanel(title,icon,body){return `<section class="nova-client-panel"><h2><i class="fas ${icon}" aria-hidden="true"></i>${esc(title)}</h2>${body}</section>`;}
function novaSubAction(s,action,label,icon,extra=''){return `<button type="button" class="nova-client-action ${extra}" data-${action}="${esc(s.id)}"><i class="fas ${icon}" aria-hidden="true"></i><span>${esc(label)}</span></button>`;}
function novaSubAccess(s){const state=subxSubscriptionState(s);return `${novaSubBadge(s)}<p class="nova-client-note">${esc(state.sub||'Access policy status. Connection is shown separately.')}</p>`;}
function novaSubTime(s){return novaSubFacts([['Timer starts',s.start_on_first_use?'On first use':'When activated'],['Active since',s.first_used_at?subDate(s.first_used_at,s.first_used_at_display):'Not started'],['Expires',s.expires_at?subDate(s.expires_at,s.expires_at_display):'No expiry recorded'],[s.ttl_seconds==null?'Time allowance':'Time remaining',s.ttl_seconds==null?'No active countdown':subxTtlText(s.ttl_seconds)]]);}
function novaSubInspector(s){
  const el=$('#nova-sub-inspector');if(!el)return;
  const key=s?JSON.stringify(s):'empty';if(key===NOVA_INSPECTOR_KEY)return;NOVA_INSPECTOR_KEY=key;
  if(!s){el.innerHTML='<div class="nova-sub-placeholder"><i class="fas fa-user" aria-hidden="true"></i><strong>Select a client</strong><p>Review access, allowance and configurations.</p></div>';return;}
  const access=subxSubscriptionState(s), conn=subscriptionConnectionPresentation(s), enable=!s.enabled||['blocked','disabled'].includes(access.cls);
  const quick=(permission,key,label,icon,extra='')=>novaSubAllowed(permission)?novaSubAction(s,key,label,icon,extra):'';
  el.innerHTML=`<div class="nova-inspector-head">${novaSubAvatar(s)}<div><strong>${esc(s.name||'Client')}</strong><small>Client #${esc(s.id)} · Subscription</small></div>${novaClientMenu(s)}</div><div class="nova-inspector-content nova-life-inspector"><section class="nova-inspector-status"><div class="nova-life-statusline">${novaSubBadge(s)}<small><i class="fas fa-wifi" aria-hidden="true"></i> ${esc(conn.label)}</small></div><p class="nova-client-note">${esc(access.sub)}</p>${novaCountryChips(s)} ${novaProtocolChips(s)}</section><section class="nova-life-usage"><h3><i class="fas fa-database" aria-hidden="true"></i> Accounted data</h3>${novaSubUsage(s)}</section><div class="nova-life-facttiles"><div><i class="fas fa-layer-group"></i><small>Configurations</small><strong>${(s.locations||[]).length}</strong></div><div><i class="fas fa-location-dot"></i><small>Locations</small><strong>${uniqueLocationCount(s)}</strong></div></div><div class="nova-life-expiry"><i class="fas fa-calendar-days" aria-hidden="true"></i><div><small>Validity</small><strong>${esc(s.expires_at?subDate(s.expires_at,s.expires_at_display):subxTimeHint(s))}</strong></div></div><div class="nova-life-quick"><small>QUICK ACTIONS</small><div class="nova-life-quickgrid">${novaPortalLink(s)}${novaSubAllowed('download')?`<button type="button" class="nova-client-action" data-recover-sub-link="${esc(s.id)}"><i class="fas fa-copy"></i><span>Copy link</span></button>`:''}${quick('edit','edit','Edit','fa-pen')}${quick('edit','nova-advanced','Advanced','fa-sliders') && novaSubAllowed('network_options')?quick('edit','nova-advanced','Advanced','fa-sliders'):''}${quick('control_access',enable?'sub-enable':'sub-disable',enable?'Enable':'Disable','fa-power-off',enable?'':'danger')}${quick('logs','subscription-logs','Activity','fa-clock-rotate-left')}</div></div><div class="nova-inspector-actions">${novaSubAction(s,'nova-open','Open client workspace','fa-arrow-right','primary')}</div></div>`;
  novaApplyPermissions(el);
}
const NOVA_CLIENT_TABS=[['overview','Overview','fa-house'],['configurations','Configurations','fa-layer-group'],['limits','Access & limits','fa-shield-halved'],['advanced','Advanced','fa-sliders'],['portal','Portal','fa-link'],['activity','Activity & diagnostics','fa-clock-rotate-left']];
let novaNetworkCache=null,novaNetworkPending=null,novaNetworkGeneration=0;
function novaNetworkKey(s){return String(s.id)+'|'+JSON.stringify((s.locations||[]).map(l=>[l.link_id,l.peer_id,l.iface,l.endpoint,l.dns,l.allowed_ips]));}
function novaClearNetwork(){novaNetworkGeneration++;novaNetworkCache=null;novaNetworkPending=null;}
function novaNetworkState(s){return novaNetworkCache?.key===novaNetworkKey(s)?novaNetworkCache:null;}
function novaNetworkRows(s){const state=novaNetworkState(s);return (s.locations||[]).map(l=>({...l,network:state?.rows?.find(n=>String(n.link_id)===String(l.link_id))||null}));}
function novaLoadNetwork(s){
  const inEditor = () => $('#sub-modal.open') && editAttachedConfigs() && String(EDIT_ID) === String(s.id);
  if (!novaSubActive() || (!inEditor() && !['advanced','configurations'].includes(NOVA_TAB))) return;
  const key=novaNetworkKey(s);if(novaNetworkCache?.key===key||novaNetworkPending===key)return;
  novaNetworkPending=key;const generation=++novaNetworkGeneration;
  fetch(`/api/subscriptions/${encodeURIComponent(s.id)}?network_details=1`,{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(15000)})
    .then(async r=>{const j=await r.json();if(!r.ok||!Array.isArray(j.network_details))throw Error('Network details unavailable');return j.network_details;})
    .then(rows=>{if(generation===novaNetworkGeneration)novaNetworkCache={key,rows};})
    .catch(()=>{if(generation===novaNetworkGeneration)novaNetworkCache={key,rows:[],error:true};})
    .finally(()=>{if(generation!==novaNetworkGeneration)return;novaNetworkPending=null;if(inEditor())refreshAwgSubscriptionFields([]);if(novaSubActive()&&NOVA_CLIENT===String(s.id)&&['advanced','configurations'].includes(NOVA_TAB)){NOVA_WORKSPACE_KEY='';novaRefreshViews();}});
}
function novaSubPolicyDecision(s){return s.access?.allowed===true?'Allowed':s.access?.allowed===false?'Blocked':'Not reported';}
function novaSubScopeLabel(s){return ({mixed:'Local and nodes',node:'Nodes only',local:'Local only'})[subxScopeOf(s)]||'None';}
function novaSubLimitRow(title,icon,desc,body){return `<section class="nova-limit-row"><div class="nova-limit-label"><i class="fas ${icon}" aria-hidden="true"></i><div><h2>${esc(title)}</h2><p>${esc(desc)}</p></div></div><div class="nova-limit-values">${body}</div></section>`;}
let novaConfigSearch='', novaConfigClient='', novaConfigScroll=0, novaConfigExpanded=new Set();
function novaConfigIcon(name) {
  const paths={
    qr:'<rect x="3" y="3" width="6" height="6" rx="1"/><rect x="15" y="3" width="6" height="6" rx="1"/><rect x="3" y="15" width="6" height="6" rx="1"/><path d="M15 15h3v3h3v3h-6v-3m6-6v3m-9-3v-3"/>',
    download:'<path d="M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4"/>',
    edit:'<path d="m15 4 5 5M4 20l5-1 12-12-5-5L4 14z"/>',
    trash:'<path d="M4 6h16M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7"/>',
    sliders:'<path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="2" fill="currentColor"/><circle cx="15" cy="17" r="2" fill="currentColor"/>',
    close:'<path d="m6 6 12 12M18 6 6 18"/>',
    search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 4 4"/>',
    arrow:'<path d="m9 6 6 6-6 6"/>',
    layers:'<path d="m12 3 9 5-9 5-9-5 9-5zm-9 9 9 5 9-5m-18 4 9 5 9-5"/>'
  };
  return '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">'+(paths[name]||paths.layers)+'</svg>';
}
function novaConfigLabel(item){return item.location_label||item.name||item.iface||'Configuration';}
function novaConfigHost(item){return item.scope==='node'?(item.node_name||'Node '+item.node_id):'Local server';}
function novaConfigConnection(item){return item.connected?'Connected':item.runtime_available===false?'Awaiting runtime':'Disconnected';}
function novaConfigDirectory(s,items,current){
  const search=items.length>5;
  return '<aside class="nova-config-directory" aria-label="Configuration directory">'+
    (search?'<label class="nova-config-search">'+novaConfigIcon('search')+'<input type="search" data-nova-config-search aria-label="Find configuration" placeholder="Find configuration…" value="'+esc(novaConfigSearch)+'"></label>':'')+
    '<div class="nova-config-directory-list" role="group" aria-label="Select configuration">'+items.map(item=>{
      const key=configKey(item),label=novaConfigLabel(item),host=novaConfigHost(item),protocol=configProtocol(item);
      const hay=[label,host,protocol,item.iface,item.name,item.address].join(' ').toLowerCase();
      return '<button type="button" class="nova-config-choice" data-client-config="'+esc(key)+'" data-config-filter="'+esc(hay)+'" aria-pressed="'+(item===current)+'"><span class="nova-config-choice-symbol">'+novaConfigIcon('layers')+'</span><span class="nova-config-choice-copy"><strong>'+esc(label)+'</strong><small>'+esc(protocol)+' · '+esc(item.iface||'Interface')+'</small><small>'+esc(host)+'</small></span><span class="nova-config-choice-arrow">'+novaConfigIcon('arrow')+'</span></button>';
    }).join('')+'</div><p class="nova-config-empty" hidden>No matching configurations.</p><small class="nova-config-count" aria-live="polite"></small></aside>';
}
function novaFilterConfigs(root){
  const input=root.querySelector('[data-nova-config-search]'),q=(input?.value||'').trim().toLowerCase();
  const buttons=[...root.querySelectorAll('[data-config-filter]')];let visible=0;
  buttons.forEach(b=>{b.hidden=!b.dataset.configFilter.includes(q);if(!b.hidden)visible++;});
  const empty=root.querySelector('.nova-config-empty');if(empty)empty.hidden=visible!==0;
  const count=root.querySelector('.nova-config-count');if(count)count.textContent=visible===buttons.length?buttons.length+' configurations':visible+' of '+buttons.length+' configurations';
}
function novaAttachedPanel(s, tab) {
  const items=novaNetworkRows(s);
  if(novaConfigClient!==String(s.id)){novaConfigClient=String(s.id);novaConfigSearch='';novaConfigScroll=0;novaConfigExpanded.clear();}
  const current=items.find(item=>configKey(item)===activeClientConfig)||items[0];
  const canManage=novaSubAllowed('manage_inbounds');
  const add=tab==='configurations'&&canManage?novaSubAction(s,'add-inbound','Add configuration','fa-plus'):'';
  const edit=tab==='advanced'&&novaSubAllowed('edit')&&novaSubAllowed('network_options')?novaSubAction(s,'nova-advanced','Edit shared settings','fa-sliders'):'';
  const header='<header><div><h3>Attached configurations <span class="nova-config-total">'+items.length+'</span></h3><p>Choose a configuration to view its settings and sharing options.</p></div>'+add+edit+'</header>';
  if(!current)return '<section class="nova-config-sheet nova-config-workbench">'+header+'<p>No configurations are attached to this client.</p></section>';
  const note=novaNetworkState(s),status=!note?'<p class="nova-config-status" role="status">Loading interface settings…</p>':note.error?'<p class="nova-config-status" role="status">Effective settings unavailable. Refresh to retry.</p>':'';
  const label=novaConfigLabel(current),connection=novaConfigConnection(current);
  const management=tab==='configurations'&&canManage?'<div class="nova-config-management"><button type="button" data-edit-inbound-label="'+esc(current.link_id)+'" data-current-label="'+esc(current.location_label)+'">'+novaConfigIcon('edit')+' Edit label</button><button type="button" class="nova-config-danger" data-remove-inbound="'+esc(current.link_id)+'">'+novaConfigIcon('trash')+' Remove</button></div>':'';
  const protocol=configProtocol(current),fields={...(current.network?.awg_parameters||current.awg_parameters),...(current.network?.awg_client_options||current.awg_client_options)};
  const parameters=protocol==='AmneziaWG'?'<details class="nova-config-parameters" data-nova-parameter-key="'+esc(configKey(current))+'" '+(novaConfigExpanded.has(configKey(current))?'open':'')+'><summary>'+novaConfigIcon('sliders')+' AmneziaWG parameters <span>'+Object.keys(fields).length+' fields</span></summary>'+(Object.keys(fields).length?novaSubFacts(Object.entries(fields)):'<p>Interface parameters are unavailable.</p>')+'</details>':'';
  return '<section class="nova-config-sheet nova-config-workbench" data-sub="'+esc(s.id)+'">'+header+'<div class="nova-config-workbench-grid">'+novaConfigDirectory(s,items,current)+
    '<article class="nova-config-panel nova-config-inspector" data-link="'+esc(current.link_id)+'"><div class="nova-config-inspector-head"><div class="nova-config-inspector-identity"><h3>'+esc(label)+'</h3><p>'+esc(novaConfigHost(current))+' · '+esc(current.iface||'Interface')+'</p><div>'+novaProtocolChips({locations:[current]})+'<span class="nova-config-connection '+(current.connected?'is-connected':'')+'">'+esc(connection)+'</span></div></div>'+configActions(s,current)+'</div><h4>Network settings</h4>'+configFacts(current)+status+parameters+management+'</article></div></section>';
}
function novaSubTabBody(s,tab){
  const locs=s.locations||[],conn=subscriptionConnectionPresentation(s),state=subxSubscriptionState(s),enable=!s.enabled||['blocked','disabled'].includes(state.cls);
  if (tab === 'configurations' || tab === 'advanced') return novaAttachedPanel(s, tab);
  if(tab==='limits'){
    const access=novaSubAllowed('control_access')?`<button type="button" class="nova-access-switch" role="switch" aria-checked="${!!s.enabled}" aria-label="${esc(enable?'Enable client access':'Disable client access')}" data-${enable?'sub-enable':'sub-disable'}="${esc(s.id)}"><span aria-hidden="true"></span></button>`:'';
    // A blocked-but-admin-enabled client cannot be represented by an off toggle. Keep recovery in menu.
    const switchMarkup=s.enabled&&enable?'':access;
    const capped=Number(s.limit_bytes)>0;
    const validity=s.expires_at?subDate(s.expires_at,s.expires_at_display):s.ttl_seconds==null?'No expiry recorded':subxTtlText(s.ttl_seconds);
    return `<div class="nova-limit-compact"><section class="nova-limit-card nova-limit-policy"><header><span class="nova-limit-symbol"><i class="fas fa-shield-halved" aria-hidden="true"></i></span><div><h3>Network access</h3><span>${s.enabled?'Access enabled':'Access disabled'} · Policy: ${esc(novaSubPolicyDecision(s))}</span></div>${novaSubBadge(s)}${switchMarkup}</header><p class="nova-client-note">${esc(state.sub||'Access policy status. Connection is shown separately.')}</p></section><div class="nova-limit-compact-grid"><section class="nova-limit-card"><header><span class="nova-limit-symbol"><i class="fas fa-database" aria-hidden="true"></i></span><div><h3>Shared data allowance</h3><span>Across all configurations</span></div></header><dl class="nova-limit-metrics"><div><dt>Used</dt><dd>${esc(fmtBytes(s.used_bytes||0))}</dd></div><div><dt>Allowance</dt><dd>${capped?esc(fmtBytes(s.limit_bytes)):'Unlimited'}</dd></div><div><dt>Remaining</dt><dd>${s.remaining_bytes==null?'No cap':esc(fmtBytes(s.remaining_bytes))}</dd></div></dl>${capped?`<div class="nova-sub-meterline"><progress max="100" value="${subxUsagePct(s)}" aria-label="Data used"></progress><span>${subxUsagePct(s)}%</span></div>`:''}</section><section class="nova-limit-card"><header><span class="nova-limit-symbol"><i class="fas fa-calendar-days" aria-hidden="true"></i></span><div><h3>Validity period</h3><span>${esc(validity)}</span></div></header>${novaSubTime(s)}</section></div></div>`;

  }
  if(tab==='portal')return `<div class="nova-client-grid nova-portal-compact">${novaSubPanel('Customer portal','fa-link',`<div class="nova-portal-sharing"><div><strong>Public profile</strong><small>${s.public_url?'Ready to share':'Link will be restored when requested'}</small></div><div class="nova-life-portal-actions">${novaPortalLink(s)}${novaSubAllowed('download')?`<button type="button" class="nova-client-action" data-recover-sub-link="${esc(s.id)}"><i class="fas fa-copy"></i><span>Copy portal link</span></button>`:''}</div></div><div class="nova-portal-sharing"><div><strong>Configuration URL</strong><small>${s.config_url?'Ready to share':'Link will be restored when requested'}</small></div>${novaSubAllowed('download')?`<button type="button" class="nova-client-action" data-recover-sub-link="${esc(s.id)}" data-link-kind="config"><i class="fas fa-file-code"></i><span>Copy configuration URL</span></button>`:''}</div><p class="nova-client-note">Share these private links only with the intended client.</p>`)}${novaSubPanel('Portal appearance','fa-wand-magic-sparkles','<p class="nova-client-note">Customize the customer page and preview it on desktop or mobile.</p>'+(novaSubAllowed('portal_design')?novaSubAction(s,'template','Open Portal Studio','fa-palette'):''))}</div>`;
  if(tab==='activity')return `<div class="nova-client-grid">${novaSubPanel('Activity history','fa-clock-rotate-left','<p class="nova-client-note">Recorded events across the attached configurations.</p><div id="nova-inline-activity" aria-live="polite">'+(novaSubAllowed('logs')?'Loading recent events…':'Activity log permission required.')+'</div>')}${novaSubPanel('Connection diagnostics','fa-stethoscope',novaSubFacts([['Connection',conn.label],['Details',conn.detail],['Attached configurations',locs.length]])+'<p class="nova-client-note">Use Diagnose access in the client actions menu to run the existing diagnostic tools.</p>')}</div>`;
  const validity=s.expires_at?subDate(s.expires_at,s.expires_at_display):s.ttl_seconds==null?'No expiry limit':subxTtlText(s.ttl_seconds);
  return `<section class="nova-overview-primary"><header><div><h2>Subscription overview</h2></div>${novaSubBadge(s)}</header><div class="nova-overview-key"><div><small><i class="fas fa-database"></i> Accounted usage</small>${novaSubUsage(s)}</div><div><small><i class="fas fa-wifi"></i> Connection</small><strong>${esc(conn.label)}</strong><span>${esc(conn.detail||'')}</span></div><div><small><i class="fas fa-calendar-days"></i> Validity</small><strong>${esc(validity)}</strong><span>${esc(subscriptionTimePresentation(s).hint===validity?'':subscriptionTimePresentation(s).hint||'')}</span></div></div><footer><span><i class="fas fa-shield-halved"></i> Policy: ${esc(novaSubPolicyDecision(s))}</span><span>${esc(state.sub||'')}</span></footer></section>${novaLifecycle(s)}<div class="nova-overview-pair">${novaSubPanel('Assigned configurations','fa-layer-group',`<div class="nova-config-summary-line"><strong>${locs.length} configuration${locs.length===1?'':'s'}</strong><span>${uniqueLocationCount(s)} server location${uniqueLocationCount(s)===1?'':'s'}</span></div><div class="nova-overview-config-list nova-overview-config-preview">${locs.slice(0,4).map(l=>`<button type="button" data-nova-config-open="${esc(configKey(l))}" class="nova-overview-config-row">${novaCountryFlag(novaCountryCode(l))}<span><b>${esc(novaConfigLabel(l))}</b><small>${esc(novaConfigHost(l))} · ${esc(l.iface||'Interface')} · ${esc(configProtocol(l))}</small></span>${novaConfigIcon('arrow')}</button>`).join('')||'<p class="nova-client-note">No attached configurations.</p>'}${locs.length>4?`<small class="nova-config-more">+${locs.length-4} more configurations</small>`:''}</div><button type="button" class="nova-client-action" data-nova-tab="configurations"><i class="fas fa-arrow-right"></i> View configurations</button>`)}${novaSubPanel('Client information','fa-id-card',novaSubFacts([['Name',s.name],['Client ID',`#${s.id}`],['Note',s.note],['Phone',s.phone_number],['Telegram',s.telegram_id],['Created',s.created_at?subDate(s.created_at,s.created_at_display):'Not reported']]))}</div>`;
}
let novaActivityCache=null,novaActivityPending=null,novaActivityGeneration=0;
function novaClearActivity(){novaActivityGeneration++;novaActivityCache=null;novaActivityPending=null;}
function novaInlineActivity(s){
  if(NOVA_TAB!=='activity'||!novaSubAllowed('logs'))return;
  const target=$('#nova-inline-activity');if(!target)return;
  const key=String(s.id)+'|'+(s.locations||[]).map(l=>l.peer_id).join(',');
  if(novaActivityCache?.key===key){target.innerHTML=novaActivityCache.error?'<p class="nova-client-note">Activity unavailable. Refresh to retry.</p>':renderSubscriptionLogRows(novaActivityCache.rows);return;}
  if(novaActivityPending===key)return;
  const generation=++novaActivityGeneration;novaActivityPending=key;
  Promise.all((s.locations||[]).filter(l=>l.peer_id).map(async l=>{const r=await fetch(`/api/peer/${encodeURIComponent(l.peer_id)}/logs`,{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(15000)});const j=await r.json();if(!r.ok)throw Error('Activity unavailable');return (j.logs||[]).map(row=>({...row,source_name:subscriptionLogSourceName(l),peer_id:l.peer_id}));}))
  .then(rows=>{if(generation===novaActivityGeneration)novaActivityCache={key,rows:compactSubscriptionLogs(rows.flat()).slice(0,8)};})
  .catch(()=>{if(generation===novaActivityGeneration)novaActivityCache={key,error:true};})
  .finally(()=>{if(generation!==novaActivityGeneration)return;novaActivityPending=null;if(novaSubActive()&&NOVA_CLIENT===String(s.id)&&NOVA_TAB==='activity')novaInlineActivity(s);});
}
function novaRefreshViews(){
  const page=$('.subx-page'),el=$('#nova-client-workspace');if(!page||!el)return;
  if(!novaSubActive()){page.classList.remove('nova-client-open');el.hidden=true;el.replaceChildren();NOVA_WORKSPACE_KEY='';NOVA_INSPECTOR_KEY='';return;}
  novaSubInspector(novaSubFind(NOVA_SELECTED));
  const s=NOVA_CLIENT==null?null:novaSubFind(NOVA_CLIENT);
  if(!s){page.classList.remove('nova-client-open');el.hidden=true;el.replaceChildren();NOVA_WORKSPACE_KEY='';return;}
  page.classList.add('nova-client-open');el.hidden=false;
  const key=NOVA_TAB+'|'+JSON.stringify(s);
  if(key===NOVA_WORKSPACE_KEY)return;
  const focus=el.contains(document.activeElement)?document.activeElement:null;
  const focusAttrs=focus?[...focus.attributes].filter(a=>a.name.startsWith('data-')).map(a=>[a.name,a.value]):[];
  const tabInfo=NOVA_CLIENT_TABS.find(([id])=>id===NOVA_TAB)||NOVA_CLIENT_TABS[0];
  const tabDesc={overview:'Access, usage and assigned configurations',configurations:'Manage attached local and remote configurations',limits:'Shared access policy, data allowance and validity',advanced:'Effective network configuration for each attachment',portal:'Customer portal and configuration sharing',activity:'Recorded events and connection diagnostics'};
  const oldList=el.querySelector('.nova-config-directory-list');
  if(oldList&&novaConfigClient===String(s.id))novaConfigScroll=oldList.scrollTop;
  el.innerHTML=`<div class="nova-client-shell"><aside class="nova-client-rail"><button type="button" class="nova-client-back" data-nova-back><i class="fas fa-arrow-left" aria-hidden="true"></i> All clients</button><div class="nova-client-identity">${novaSubAvatar(s)}<div><h1>${esc(s.name||'Client')}</h1><p>Client #${esc(s.id)}</p></div></div><div class="nova-client-rail-state">${novaSubBadge(s)}${novaCountryChips(s)}</div><nav class="nova-client-tabs" aria-label="Client sections">${NOVA_CLIENT_TABS.map(([id,label,icon])=>`<button type="button" data-nova-tab="${id}" aria-current="${NOVA_TAB===id?'page':'false'}"><i class="fas ${icon}" aria-hidden="true"></i>${esc(label)}<i class="fas fa-chevron-right nova-tab-arrow" aria-hidden="true"></i></button>`).join('')}</nav><div class="nova-client-rail-caption"><i class="fas fa-layer-group"></i> ${(s.locations||[]).length} config${(s.locations||[]).length===1?'':'s'} · ${uniqueLocationCount(s)} location${uniqueLocationCount(s)===1?'':'s'}</div></aside><div class="nova-client-main"><header class="nova-client-pagehead"><div><span class="nova-client-path">Subscriptions <i class="fas fa-chevron-right" aria-hidden="true"></i> ${esc(s.name||'Client')}</span><h2>${esc(tabInfo[1])}</h2><p>${esc(tabDesc[NOVA_TAB]||'')}</p></div><div class="nova-client-actions">${novaSubAction(s,'nova-refresh','Refresh','fa-rotate')}${novaClientMenu(s)}</div></header><div class="nova-client-content" data-client-tab="${esc(NOVA_TAB)}">${novaSubTabBody(s,NOVA_TAB)}</div></div></div>`;
  NOVA_WORKSPACE_KEY=key;
  novaApplyPermissions(el);
  const directory=el.querySelector('.nova-config-directory');
  if(directory){novaFilterConfigs(directory);directory.querySelector('.nova-config-directory-list').scrollTop=novaConfigScroll;}
  if(focus?.matches('[data-nova-config-search]')){const input=el.querySelector('[data-nova-config-search]');input?.focus({preventScroll:true});}
  novaLoadNetwork(s);novaInlineActivity(s);
  const nav=el.querySelector('.nova-client-tabs'),activeTab=nav?.querySelector('[aria-current=page]');if(nav&&activeTab&&nav.scrollWidth>nav.clientWidth){nav.scrollLeft=Math.max(0,activeTab.getBoundingClientRect().left-nav.getBoundingClientRect().left+nav.scrollLeft-12);}
  el.querySelector('[data-nova-refresh]')?.setAttribute('aria-label','Refresh client');
  if(focusAttrs.length){const match=[...el.querySelectorAll('button')].find(b=>focusAttrs.every(([name,value])=>b.getAttribute(name)===value));match?.focus({preventScroll:true});}
}
function novaReadLocation(){
  if(!novaSubActive()||!NOVA_HAVE_DATA)return;
  const q=new URLSearchParams(location.search), id=q.get('nova_client'),tab=q.get('nova_tab');
  NOVA_CLIENT=id&&novaSubFind(id)?String(id):null;
  NOVA_TAB=NOVA_CLIENT_TABS.some(x=>x[0]===tab)?tab:'overview';
  if(id&&!NOVA_CLIENT){const url=new URL(location.href);url.searchParams.delete('nova_client');url.searchParams.delete('nova_tab');history.replaceState(history.state,'',url);}
}
function novaSetLocation(id,tab='overview'){
  const url=new URL(location.href);
  if(id){url.searchParams.set('nova_client',String(id));url.searchParams.set('nova_tab',tab);}else{url.searchParams.delete('nova_client');url.searchParams.delete('nova_tab');}
  if(url.href!==location.href)history.pushState(history.state,'',url);
}
function novaOpenClient(id,tab='overview'){
  if(!novaSubFind(id))return;if(NOVA_CLIENT!==String(id)){activeClientConfig='';novaClearNetwork();novaClearActivity();}$$('.subscription-menu[open]').forEach(menu=>menu.open=false);NOVA_CLIENT=String(id);NOVA_SELECTED=String(id);NOVA_TAB=tab;NOVA_WORKSPACE_KEY='';novaSetLocation(id,tab);novaRefreshViews();
  const page=$('#nova-client-workspace');page?.scrollIntoView({block:'start'});page?.querySelector('.nova-client-back')?.focus({preventScroll:true});
}
function novaBack(){novaClearNetwork();novaClearActivity();NOVA_CLIENT=null;NOVA_TAB='overview';NOVA_WORKSPACE_KEY='';novaSetLocation(null);renderSubscriptions();$('#subs-list [aria-pressed=true]')?.focus({preventScroll:true});}
window.addEventListener('popstate',()=>{if(novaSubActive()){novaReadLocation();renderSubscriptions();}});
$('#nova-sub-sort')?.addEventListener('change',e=>{NOVA_SORT=e.target.value;SUBX_LIST.page=1;renderSubscriptions();});
document.addEventListener('click',e=>{
  if(!novaSubActive())return;
  const direct=e.target.closest('[data-nova-config-open]');
  if(direct&&NOVA_CLIENT){activeClientConfig=direct.dataset.novaConfigOpen;NOVA_TAB='configurations';novaConfigSearch='';novaSetLocation(NOVA_CLIENT,NOVA_TAB);NOVA_WORKSPACE_KEY='';novaRefreshViews();return;}
  const choice = e.target.closest('[data-client-config]');
  if (choice && NOVA_CLIENT) {
    activeClientConfig = choice.dataset.clientConfig;
    NOVA_WORKSPACE_KEY = '';
    novaRefreshViews();
    $('#nova-client-workspace [data-client-config][aria-pressed=true]')?.focus({preventScroll:true});
    return;
  }
  const btn=e.target.closest('[data-nova-select],[data-nova-open],[data-nova-back],[data-nova-tab],[data-nova-advanced],[data-nova-refresh]');if(!btn||btn.disabled||btn.hidden)return;
  if(btn.hasAttribute('data-nova-select')){NOVA_SELECTED=btn.dataset.novaSelect;if(!$('#nova-sub-inspector')?.getClientRects().length)novaOpenClient(NOVA_SELECTED);else{ $$('#subs-list [data-nova-select]').forEach(b=>{const sel=b.dataset.novaSelect===NOVA_SELECTED;b.setAttribute('aria-pressed',String(sel));b.closest('.nova-client-row')?.classList.toggle('is-selected',sel);});novaRefreshViews();}}
  else if(btn.hasAttribute('data-nova-open'))novaOpenClient(btn.dataset.novaOpen);
  else if(btn.hasAttribute('data-nova-back'))novaBack();
  else if(btn.hasAttribute('data-nova-tab')&&NOVA_CLIENT){NOVA_TAB=btn.dataset.novaTab; novaSetLocation(NOVA_CLIENT,NOVA_TAB);novaRefreshViews();}
  else if(btn.hasAttribute('data-nova-advanced')&&novaSubAllowed('edit')&&novaSubAllowed('network_options'))void openEdit(btn.dataset.novaAdvanced,{advanced:true});
  else if(btn.hasAttribute('data-nova-refresh'))void loadSubs({force:true});
});

document.addEventListener('click',e=>{const btn=e.target.closest('[data-nova-country]');if(!novaSubActive()||!btn)return;SUBX_LIST.country=btn.dataset.novaCountry;SUBX_LIST.page=1;renderSubscriptions();[...document.querySelectorAll('[data-nova-country]')].find(b=>b.dataset.novaCountry===SUBX_LIST.country)?.focus({preventScroll:true});});

document.addEventListener('click',e=>{const menu=e.target.closest('.nova-sub-menu');if(menu&&e.target.closest('.nova-sub-menu-items button'))menu.open=false;});

/* Nova editor navigation: original inputs, form, submit handlers and authorization stay intact. */
(() => {
  const root=document.documentElement, modal=document.getElementById('sub-modal'), studio=document.getElementById('sub-settings-modal');
  const isNova=()=>root.dataset.layout==='nova';
  const nav=modal?.querySelector('.nova-sub-editor-nav');
  const buttons=Array.from(nav?.querySelectorAll('[data-nova-sub-jump]')||[]);
  const target = button => button.dataset.novaSubJump === 'nova-sub-configs' && editAttachedConfigs()
    ? document.getElementById('nova-config-view') : document.getElementById(button.dataset.novaSubJump);
  if (isNova()) $('#sub-inbound-section').append($('#new-defaults'));
  const visible=el=>!!el && !el.closest('[hidden]') && el.getClientRects().length>0 && getComputedStyle(el).visibility!=='hidden';
  function sync(prefer){
    if(!isNova() || !modal?.classList.contains('open'))return;
    buttons.forEach(b=>{b.hidden=!visible(target(b));});
    const active=prefer && !prefer.hidden ? prefer : buttons.find(b=>!b.hidden && b.getAttribute('aria-current')==='true') || buttons.find(b=>!b.hidden);
    buttons.forEach(b=>{if(b===active)b.setAttribute('aria-current','true');else b.removeAttribute('aria-current');});
  }
  buttons.forEach(b=>b.addEventListener('click',()=>{
    if(!isNova() || !visible(target(b)))return;
    const t=target(b);
    if (b.dataset.novaSubJump === 'nova-sub-configs') $('#new-defaults').open = false;
    if (t.tagName === 'DETAILS') t.open = true;
    sync(b);const scroller=modal.querySelector('.subx-modal-body');
    const inset=matchMedia('(max-width:760px)').matches&&getComputedStyle(nav).position==='sticky'?nav.offsetHeight+10:12;
    scroller.scrollTo({top:Math.max(0,t.getBoundingClientRect().top-scroller.getBoundingClientRect().top+scroller.scrollTop-inset),behavior:'instant'});
  }));
  if(modal){
    const obs=new MutationObserver(()=>requestAnimationFrame(()=>sync()));
    [modal,modal.querySelector('#sub-inbound-section'),modal.querySelector('#new-defaults'),root].filter(Boolean).forEach(el=>obs.observe(el,{attributes:true,attributeFilter:['class','hidden','style','data-layout','data-inbound-mode','aria-hidden']}));
  }
  const viewBtns=Array.from(studio?.querySelectorAll('[data-nova-studio-view]')||[]);
  function view(v){if(!studio)return;studio.dataset.novaView=v;viewBtns.forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.novaStudioView===v)));}
  viewBtns.forEach(b=>b.addEventListener('click',()=>{if(isNova())view(b.dataset.novaStudioView);}));
  if(studio){
    view('edit');
    new MutationObserver(()=>{if(studio.classList.contains('open'))view('edit');}).observe(studio,{attributes:true,attributeFilter:['aria-hidden']});
    studio.querySelector('.studio8-nav')?.addEventListener('click',e=>{const b=e.target.closest('[data-studio8-tab]');const label=studio.querySelector('#nova-studio-section-name');if(b&&label)label.textContent=b.querySelector('b')?.textContent||b.dataset.studio8Tab;});
  }
})();


/* Nova lifecycle presentation: no new mutation endpoints or policy changes. */
function novaExpirySort(s){if(s.expires_at){const n=Date.parse(s.expires_at);if(Number.isFinite(n))return n;}return Number.MAX_SAFE_INTEGER;}
function novaProtocolGroup(s){const list=s.locations||[];if(!list.length)return 'none';const types=new Set(list.map(configProtocol));if(types.has('Configuration'))return 'unknown';return types.size>1?'mixed':types.has('AmneziaWG')?'awg':'wg';}
function novaProtocolChips(s){const g=novaProtocolGroup(s);const labels={wg:'WG',awg:'AWG',mixed:'WG + AWG',unknown:'Unidentified protocol'};return labels[g]?`<span class="nova-life-protocol ${g}"><i class="fas ${g==='awg'?'fa-shield-halved':g==='mixed'?'fa-layer-group':'fa-network-wired'}" aria-hidden="true"></i> ${labels[g]}</span>`:'';}
function novaPortalLink(s){if(!s.public_url||!novaSubAllowed('download'))return '';try{const u=new URL(s.public_url,location.href);if(!['http:','https:'].includes(u.protocol))return '';return `<a class="nova-client-action" href="${esc(u.href)}" target="_blank" rel="noopener noreferrer"><i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i><span>Portal</span></a>`;}catch(_){return '';}}
function novaMetricArt(tone){const paths={violet:'<circle cx="11" cy="9" r="3"/><circle cx="23" cy="9" r="3"/><circle cx="17" cy="15" r="3"/><path d="M5 19v-2a6 6 0 0 1 9-5m15 7v-2a6 6 0 0 0-9-5M10 28v-2a7 7 0 0 1 14 0v2"/>',teal:'<path d="M17 3 28 8v9c0 6-7 11-11 13C13 28 6 23 6 17V8zM11 16l4 4 8-9"/>',red:'<path d="M17 3 28 8v9c0 6-7 11-11 13C13 28 6 23 6 17V8z"/><circle cx="17" cy="16" r="6"/><path d="m13 12 8 8"/>',amber:'<rect x="5" y="7" width="24" height="23" rx="4"/><path d="M5 14h24M11 4v6M23 4v6M17 18v6l4 2"/>',blue:'<ellipse cx="17" cy="7" rx="12" ry="4"/><path d="M5 7v20c0 5 24 5 24 0V7M5 13c0 5 24 5 24 0M5 20c0 5 24 5 24 0"/>'};const accents={violet:'<circle class="nco-beacon" cx="11" cy="9" r="1.6" fill="currentColor"/><circle class="nco-beacon" cx="23" cy="9" r="1.6" fill="currentColor" style="--nco-delay:-1s"/>',teal:'<path class="nco-scan" pathLength="100" stroke-dasharray="22 78" d="M17 3 28 8v9c0 6-7 11-11 13C13 28 6 23 6 17V8z" stroke-width="2.2"/>',red:'<circle cx="17" cy="16" r="8.5" class="nco-orbit" pathLength="100" stroke-dasharray="18 82"/>',amber:'<circle cx="17" cy="20" r="7" class="nco-orbit" pathLength="100" stroke-dasharray="18 82"/>',blue:'<path class="nco-scan" pathLength="100" stroke-dasharray="23 77" d="M5 13c0 5 24 5 24 0M5 20c0 5 24 5 24 0" stroke-width="2.1"/>'};return `<svg class="nco-summary-art" viewBox="0 0 34 34" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[tone]||paths.violet}${accents[tone]||''}</svg>`;}
function novaLifeInsights(){
  const page=$('.subx-page'),host=$('#nova-life-metrics'),protocols=$('#nova-life-protocols');if(!host||!page)return;
  page.dataset.novaDirectoryView=NOVA_VIEW;page.classList.toggle('nova-filters-closed',!NOVA_FILTERS_OPEN);
  $('#nova-life-filter-toggle')?.setAttribute('aria-expanded',String(NOVA_FILTERS_OPEN));
  $$('[data-nova-view]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.novaView===NOVA_VIEW)));
  const count=k=>NOVA_HAVE_DATA?String(SUBS.filter(s=>subxStatusMatch(s,k)).length):'—';
  const metrics=[['all','Total clients',count('all'),'fa-users','violet','Visible owner scope'],['ready','Ready',count('ready'),'fa-shield-halved','teal','Access enabled'],['blocked','Blocked',count('blocked'),'fa-shield-halved','red','Access restricted'],['expiring','Expiring soon',count('expiring'),'fa-calendar-days','amber','Within 3 days'],['','Accounted data',NOVA_HAVE_DATA?fmtBytes(SUBS.reduce((a,s)=>a+Math.max(0,Number(s.used_bytes)||0),0)):'—','fa-database','blue','Across visible clients']];
  const markup=metrics.map(([k,label,value,ico,tone,sub])=>{const tag=k?'button':'div';return `<${tag} class="nova-life-metric ${tone}" ${k?`type="button" data-nova-metric="${k}" aria-pressed="${SUBX_LIST.status===k}"`:''}><div><small>${label}</small><strong>${esc(value)}</strong><span>${sub}</span></div><span class="nova-life-metric-icon">${novaMetricArt(tone)}</span></${tag}>`;}).join('');
  if(host.dataset.markup!==markup){host.innerHTML=markup;host.dataset.markup=markup;}
  const opts=[['all','All protocols','fa-layer-group'],['wg','WireGuard','fa-network-wired'],['awg','AmneziaWG','fa-shield-halved'],['mixed','Mixed','fa-code-branch'],['unknown','Unidentified protocol','fa-circle-question']].filter(([k])=>k!=='unknown'||(NOVA_HAVE_DATA&&SUBS.some(s=>novaProtocolGroup(s)==='unknown')));
  const pm='<h3><i class="fas fa-network-wired" aria-hidden="true"></i> Protocols</h3><div class="nova-life-protocol-options">'+opts.map(([k,label,ico])=>`<button type="button" data-nova-protocol="${k}" ${k==='unknown'?'title="One or more configurations have missing or unrecognized protocol metadata."':''} aria-pressed="${SUBX_LIST.protocol===k}"><span><i class="fas ${ico}" aria-hidden="true"></i>${label}</span><b>${NOVA_HAVE_DATA?SUBS.filter(s=>k==='all'||novaProtocolGroup(s)===k).length:'—'}</b></button>`).join('')+'</div>';
  if(protocols.dataset.markup!==pm){protocols.innerHTML=pm;protocols.dataset.markup=pm;}
  const icons={all:'fa-layer-group',ready:'fa-shield-halved',blocked:'fa-ban','low-data':'fa-battery-quarter',expiring:'fa-calendar-days',empty:'fa-file-circle-xmark',disabled:'fa-power-off'};
  $$('#nova-sub-filter-host [data-sub-filter]').forEach(b=>{if(!b.querySelector('.nova-life-filter-icon')){const i=document.createElement('i');i.className='fas '+icons[b.dataset.subFilter]+' nova-life-filter-icon';i.setAttribute('aria-hidden','true');b.prepend(i);}});
  if(!NOVA_HAVE_DATA)$$('#nova-sub-filter-host .nova-sub-filter-count').forEach(el=>el.textContent='—');
}
function novaLifeReset(){Object.assign(SUBX_LIST,{q:'',status:'all',scope:'all',country:'all',protocol:'all',page:1});const q=$('#subx-list-search');if(q)q.value='';$$('[data-sub-filter]').forEach(b=>b.classList.toggle('active',b.dataset.subFilter==='all'));$$('[data-sub-scope]').forEach(b=>b.classList.toggle('active',b.dataset.subScope==='all'));renderSubscriptions();}
function novaInitialState(){return NOVA_INITIAL_ERROR?'<div class="nova-life-empty"><i class="fas fa-triangle-exclamation"></i><strong>Subscriptions unavailable</strong><p>Automatic retry is active.</p><button type="button" data-nova-retry>Retry now</button></div>':`<div class="nova-life-loading" role="status"><svg viewBox="0 0 300 112" aria-hidden="true"><g class="nova-life-flow" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M65 25H90L125 56H175L210 25H235 M65 87H90L125 56 M175 56L210 87H235" stroke-dasharray="5 5"/></g><g fill="none" stroke="currentColor" stroke-width="1.5"><rect x="12" y="10" width="53" height="30" rx="6"/><rect x="12" y="72" width="53" height="30" rx="6"/><rect x="235" y="10" width="53" height="30" rx="6"/><rect x="235" y="72" width="53" height="30" rx="6"/><path d="M22 20h30m-30 9h20M22 82h30m-30 9h20M245 20h30m-30 9h20M245 82h30m-30 9h20"/><circle class="nova-life-pulse" cx="150" cy="56" r="37"/><circle cx="150" cy="56" r="25" fill="var(--ops-surface)"/><path d="M133 48l17-9 17 9-17 9z M133 57l17 9 17-9M133 66l17 9 17-9"/></g></svg><strong>Synchronizing subscriptions</strong><p>Retrieving client access and configuration status</p></div>`;}
function novaLifecycle(s){const date=(v,d)=>v?subDate(v,d):'Not recorded';const state=subxSubscriptionState(s);const stages=[['Created',date(s.created_at,s.created_at_display),!!s.created_at,'fa-circle-plus'],['Access',state.label,state.cls==='online','fa-shield-halved'],['First use',date(s.first_used_at,s.first_used_at_display),!!s.first_used_at,'fa-wifi'],['Validity',s.expires_at?date(s.expires_at,s.expires_at_display):subxTimeHint(s),false,'fa-calendar-days']];return `<section class="nova-life-timeline"><header><i class="fas fa-code-branch" aria-hidden="true"></i><strong>Access lifecycle</strong><small>Recorded state and milestones</small></header><div>${stages.map(([label,val,done,ico])=>`<article class="${done?'recorded':''}"><i class="fas ${ico}" aria-hidden="true"></i><b>${label}</b><small>${esc(val)}</small></article>`).join('')}</div></section>`;}
function novaStudioSnapshot(){try{return JSON.stringify(window.SubscriptionStudio?.collect?.()||collectSettingsForm());}catch(_){return '';}}
async function requestStudioClose(){if(!novaSubActive()){closeSettings();return;}if(NOVA_STUDIO_CLOSING||$('#settings-save')?.disabled)return;NOVA_STUDIO_CLOSING=true;try{if(NOVA_STUDIO_BASELINE&&novaStudioSnapshot()!==NOVA_STUDIO_BASELINE){const yes=await subConfirm({title:'Discard unsaved portal design?',body:'Your unsaved design changes will be lost.',yesText:'Discard changes',noText:'Keep editing',danger:true});if(!yes)return;}closeSettings();}finally{NOVA_STUDIO_CLOSING=false;}}
document.addEventListener('click',e=>{if(!novaSubActive())return;const b=e.target.closest('[data-nova-metric],[data-nova-protocol],[data-nova-view],[data-nova-clear],[data-nova-retry],#nova-life-filter-toggle,#nova-life-reset,[data-nova-qr]');if(!b)return;
 if(b.hasAttribute('data-nova-metric')){$$('[data-sub-filter]').find(x=>x.dataset.subFilter===b.dataset.novaMetric)?.click();$(`[data-nova-metric="${b.dataset.novaMetric}"]`)?.focus({preventScroll:true});}
 else if(b.hasAttribute('data-nova-protocol')){SUBX_LIST.protocol=b.dataset.novaProtocol;SUBX_LIST.page=1;renderSubscriptions();$(`[data-nova-protocol="${SUBX_LIST.protocol}"]`)?.focus({preventScroll:true});}
 else if(b.hasAttribute('data-nova-view')){NOVA_VIEW=b.dataset.novaView==='cards'?'cards':'table';try{localStorage.setItem('nova-sub-directory-view',NOVA_VIEW);}catch(_){}renderSubscriptions();}
 else if(b.id==='nova-life-filter-toggle'){NOVA_FILTERS_OPEN=!NOVA_FILTERS_OPEN;novaLifeInsights();}
 else if(b.hasAttribute('data-nova-retry'))void loadSubs({force:true});
 else if(b.hasAttribute('data-nova-qr')){if(novaSubAllowed('download'))novaOpenConfigurationQr(b);}
 else novaLifeReset();
});
document.addEventListener('input',e=>{if(novaSubActive()&&e.target.matches('[data-nova-config-search]')){novaConfigSearch=e.target.value;novaFilterConfigs(e.target.closest('.nova-config-directory'));}},true);
document.addEventListener('toggle',e=>{if(e.target.matches?.('[data-nova-parameter-key]')){const key=e.target.dataset.novaParameterKey;if(e.target.open)novaConfigExpanded.add(key);else novaConfigExpanded.delete(key);}},true);
function novaOpenConfigurationQr(trigger) {
  if(document.querySelector('dialog.nova-life-qr[open]'))return;
  const d=document.createElement('dialog');d.className='nova-life-qr';d.setAttribute('aria-labelledby','nova-qr-title');
  d.innerHTML='<header><div><h3 id="nova-qr-title">Configuration QR code</h3><p class="nova-qr-context"></p></div><button type="button" class="nova-qr-dismiss" aria-label="Close QR code">'+novaConfigIcon('close')+'</button></header><div class="nova-qr-frame"><p role="status">Loading QR code…</p></div><p class="nova-qr-note">Contains private configuration information. Share only with the intended client.</p>';
  d.querySelector('.nova-qr-context').textContent=[trigger.dataset.novaQrLabel,trigger.dataset.novaQrContext].filter(Boolean).join(' · ');
  const frame=d.querySelector('.nova-qr-frame'),img=document.createElement('img');img.alt='VPN configuration QR code';
  img.onload=()=>frame.replaceChildren(img);
  img.onerror=()=>{frame.textContent='QR code unavailable. Try downloading the configuration instead.';frame.setAttribute('role','status');};
  d.querySelector('button').onclick=()=>d.close();
  d.addEventListener('click',ev=>{if(ev.target===d){const r=d.getBoundingClientRect();if(ev.clientX<r.left||ev.clientX>r.right||ev.clientY<r.top||ev.clientY>r.bottom)d.close();}});
  d.addEventListener('close',()=>{img.onload=null;img.onerror=null;img.removeAttribute('src');d.remove();if(trigger.isConnected)trigger.focus({preventScroll:true});else document.querySelector('#nova-client-workspace [data-nova-qr]')?.focus({preventScroll:true});},{once:true});
  document.body.append(d);d.showModal();img.src=trigger.dataset.novaQr;
}
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&novaSubActive()&&$('#sub-settings-modal.open')&&!NOVA_STUDIO_CLOSING&&!document.querySelector('dialog[open],.subx-confirm-overlay.show')){e.preventDefault();void requestStudioClose();}});


(() => {
 const root=document.documentElement;
 let active=null;
 function close(){if(!active)return;const {menu,items}=active;active=null;try{if(items.matches(':popover-open'))items.hidePopover()}catch(_){}items.removeAttribute('popover');items.removeAttribute('data-wg-floated');if(menu.open)menu.open=false;}
 function place(){if(!active)return;const {menu,items}=active;if(!menu.isConnected||!menu.open||root.dataset.layout!=='nova'){close();return;}const trigger=menu.querySelector('summary');if(!trigger)return;const r=trigger.getBoundingClientRect(),v=window.visualViewport,w=v?.width||innerWidth,h=v?.height||innerHeight,ox=v?.offsetLeft||0,oy=v?.offsetTop||0; if(r.bottom<oy||r.top>oy+h){close();return;}items.style.setProperty('--wg-menu-height',Math.max(80,h-16)+'px');const width=items.offsetWidth,height=items.offsetHeight;const below=oy+h-r.bottom-12,above=r.top-oy-12;const up=height>below&&above>below;const y=up?r.top-height-6:r.bottom+6;items.style.setProperty('--wg-menu-x',Math.max(ox+8,Math.min(ox+w-width-8,r.right-width))+'px');items.style.setProperty('--wg-menu-y',Math.max(oy+8,Math.min(oy+h-height-8,y))+'px');}
 document.addEventListener('toggle',e=>{const menu=e.target;if(!(menu instanceof HTMLDetailsElement)||!menu.matches('.nova-sub-menu'))return;if(!menu.open){if(active?.menu===menu)close();return;}if(root.dataset.layout!=='nova')return;if(active?.menu===menu)return;close();const items=menu.querySelector('.nova-sub-menu-items');if(!items)return;active={menu,items};items.setAttribute('data-wg-floated','');if(typeof items.showPopover==='function'){items.setAttribute('popover','manual');try{items.showPopover()}catch(_){items.removeAttribute('popover')}}place();},true);
 window.addEventListener('resize',place);document.addEventListener('scroll',place,true);window.visualViewport?.addEventListener('resize',place);
 document.addEventListener('keydown',e=>{if(e.key==='Escape'&&active){const trigger=active.menu.querySelector('summary');close();trigger?.focus({preventScroll:true})}});
 const modal=document.getElementById('sub-settings-modal');if(modal){const resetOuter=()=>{if(!modal.classList.contains('open'))return;modal.scrollTop=0;modal.scrollLeft=0;const card=modal.querySelector('.studio8-modal');if(card){card.scrollTop=0;card.scrollLeft=0}};modal.addEventListener('scroll',e=>{if(e.target===modal||e.target===modal.querySelector('.studio8-modal'))resetOuter()},true);modal.addEventListener('change',()=>{resetOuter();requestAnimationFrame(resetOuter)});}
})();
