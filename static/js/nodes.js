(() => {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const grid = $('#nodes-grid');
  const empty = $('#nodes-empty');
  const emptyCopy = $('#nodes-empty-copy');
  const search = $('#nodes-search');
  const refreshButton = $('#nodes-refresh');
  const openButton = $('#open-node-modal');
  const emptyAddButton = $('#empty-add-node');
  const modal = $('#node-mini-modal');
  const closeButton = $('#node-mini-close');
  const cancelButton = $('#node-mini-cancel');
  const form = $('#node-form');
  const nameInput = $('#n-name');
  const urlInput = $('#n-url');
  const keyInput = $('#n-key');
  const keyToggle = $('#node-key-toggle');
  const keyHelp = $('#node-key-help');
  const modalTitle = $('#node-mini-title');

  const stats = {
    total: $('#nodes-total'),
    reachable: $('#nodes-reachable'),
    online: $('#nodes-online'),
    offline: $('#nodes-offline'),
    disabled: $('#nodes-disabled'),
    peers: $('#nodes-peers'),
    interfaces: $('#nodes-interfaces'),
    attention: $('#nodes-attention'),
    healthLabel: $('#nodes-health-label'),
    healthFill: $('#nodes-health-fill'),
    peerNote: $('#nodes-peer-note'),
    peerOnline: $('#nodes-peer-online'),
    peerBlocked: $('#nodes-peer-blocked'),
    peerNodes: $('#nodes-peer-nodes'),
    ifaceNote: $('#nodes-iface-note'),
    ifaceUp: $('#nodes-iface-up'),
    ifaceDown: $('#nodes-iface-down'),
    ifaceNodes: $('#nodes-iface-nodes'),
    attentionNote: $('#nodes-attention-note'),
    alertOffline: $('#nodes-alert-offline'),
    alertIface: $('#nodes-alert-iface'),
    alertPeers: $('#nodes-alert-peers'),
    syncText: $('#nodes-sync-text'),
    syncDot: $('#nodes-sync-dot'),
    filterAll: $('#nodes-filter-all'),
    filterOnline: $('#nodes-filter-online'),
    filterOffline: $('#nodes-filter-offline'),
    filterDisabled: $('#nodes-filter-disabled'),
    filterPeers: $('#nodes-filter-peers'),
  };

  let nodes = [];
  let activeFilter = 'all';
  let searchText = '';
  let editingId = null;
  let loading = false, saving=false, previousFocus=null;
  const saveState=(msg='')=>{const el=$('#nova-node-save-status');if(el){el.textContent=msg;el.hidden=!msg;}};
  const inspector = $('#nova-node-inspector');
  const workspace = $('.nodes-workspace');
  const nova = () => document.documentElement.dataset.layout === 'nova';
  let selectedId = null, detailTab = 'overview', fleetPage = 1, fleetSize = 8;
  const directory = $('.nova-fleet-directory');
  const loadingPanel = $('#nu-node-loading');
  let nodeView = 'list', viewChosen = false;
  try { const saved = localStorage.getItem('nova.nodeView'); if (['list','cards'].includes(saved)) {nodeView=saved;viewChosen=true;} } catch (_) {}
  const effectiveView = () => viewChosen ? nodeView : (innerWidth < 760 ? 'cards' : 'list');
  function syncNodeView() {
    if (!directory) return;
    const view = effectiveView();
    directory.dataset.nodeView = view;
    $$('[data-nu-node-view]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.nuNodeView===view)));
  }
  function hasCurrentReport(n) {return Boolean(n.enabled && n.online && n.summary);}
  function hasAttention(n) {return Boolean(n.enabled && (!n.online || (hasCurrentReport(n) && (peerCounts(n).blocked > 0 || interfaceCounts(n).total > interfaceCounts(n).up))));}
  function protocolBadges(n) {
    if (!hasCurrentReport(n)) return '';
    const p=n.summary.info?.protocols || {}, labels=[];
    if (p.wireguard?.tools_present) labels.push('<span class="nu-proto">WG</span>');
    if (p.amneziawg?.system_tools_present || ['2.0','3.1'].includes(p.amneziawg?.prepared_generation)) labels.push('<span class="nu-proto nu-proto-awg">AWG</span>');
    return labels.length?'<span class="nu-protocols" title="Reported runtime tools">'+labels.join('')+'</span>':'';
  }
  const detailId = () => new URLSearchParams(location.search).get('node');
  function goNode(id) {
    const url = new URL(location.href);
    if (id == null) url.searchParams.delete('node'); else url.searchParams.set('node', String(id));
    history.pushState(null, '', url);
    detailTab = 'overview';
    render();
  }
  function selectNode(id) { selectedId = String(id); detailTab = 'overview'; render(); if (innerWidth < 760) inspector?.scrollIntoView({block:'nearest'}); }


  const escapeHtml = (value) => String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');

  function csrfHeaders(json = false) {
    const headers = typeof window.csrfHeaders === 'function'
      ? window.csrfHeaders(json)
      : {};
    if (json) headers['Content-Type'] = 'application/json';
    return headers;
  }

  function notify(message, type = 'info') {
    if (nova() && window.toast) return window.toast(message, type);
    if (typeof window.toastSafe === 'function') {
      window.toastSafe(message, type);
      return;
    }
    const fn = type === 'success' ? window.toastSuccess
      : type === 'error' ? window.toastError
      : type === 'warn' ? window.toastWarn
      : window.toastInfo;
    if (typeof fn === 'function') fn(message);
  }

  async function api(url, options = {}) {
    const response = await fetch(url, {
      credentials: 'same-origin',
      cache: 'no-store',
      ...options,
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(payload.message || payload.error || `Request failed (${response.status})`);
    }
    return payload;
  }

  function setSync(state, text) {
    if (stats.syncText) stats.syncText.textContent = text;
    if (stats.syncDot) {
      stats.syncDot.className = `nodes-sync-dot ${state === 'loading' ? 'is-loading' : state === 'ok' ? 'is-ok' : state === 'bad' ? 'is-bad' : 'is-idle'}`;
    }
    refreshButton?.classList.toggle('is-loading', state === 'loading');
  }

  function parseISO(value) {
    if (!value) return null;
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }

  function timeAgo(value) {
    const date = parseISO(value);
    if (!date) return 'Never';
    const seconds = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
    if (seconds < 45) return 'Just now';
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
    if (seconds < 86400 * 30) return `${Math.floor(seconds / 86400)}d ago`;
    return date.toLocaleDateString();
  }

  function nodeStatus(node) {
    if (!node.enabled) return { key: 'disabled', label: 'Disabled' };
    if (node.online) return { key: 'online', label: 'Online' };
    return { key: 'offline', label: 'Offline' };
  }

  function peerCounts(node) {
    const peers = node.summary?.peers || {};
    return {
      total: Number(peers.total || 0),
      online: Number(peers.online || 0),
      blocked: Number(peers.blocked || 0),
    };
  }

  function interfaceCounts(node) {
    const interfaces = node.summary?.interfaces || {};
    return {
      total: Number(interfaces.count || 0),
      up: Number(interfaces.up || 0),
    };
  }

  function visibleNodes() {
    const query = searchText.trim().toLowerCase();
    return nodes.filter((node) => {
      const peers = peerCounts(node);
      const info = node.summary?.info || {};
      const haystack = [
        node.id,
        node.name,
        node.base_url,
        info.host,
        info.public_ipv4,
        nodeStatus(node).label,
      ].join(' ').toLowerCase();

      if (query && !haystack.includes(query)) return false;
      if (activeFilter === 'online' && !(node.enabled && node.online)) return false;
      if (activeFilter === 'offline' && !(node.enabled && !node.online)) return false;
      if (activeFilter === 'disabled' && node.enabled) return false;
      if (activeFilter === 'with-peers' && peers.total <= 0) return false;
      if (nova() && activeFilter === 'with-interfaces' && !(hasCurrentReport(node) && interfaceCounts(node).total > 0)) return false;
      if (nova() && activeFilter === 'attention' && !hasAttention(node)) return false;
      return true;
    });
  }

  function endpointHost(url) {
    try {
      return new URL(url).hostname || '';
    } catch (_) {
      return '';
    }
  }

  function cardHtml(node) {
    const status = nodeStatus(node);
    const peers = peerCounts(node);
    const interfaces = interfaceCounts(node);
    const info = node.summary?.info || {};
    const lastSeen = node.summary?.last_seen || node.last_seen || '';
    const host = info.host || endpointHost(node.base_url || '');
    const publicIpv4 = info.public_ipv4 || '';
    const publicIpv6 = info.public_ipv6 || '';
    const publicIp = publicIpv4 || publicIpv6;
    const awg = info.protocols?.amneziawg;
    const prepared = awg?.prepared_generation;
    const protocolLabel = prepared === '2.0' || prepared === '3.1' ? `AWG ${prepared} prepared` : awg?.system_tools_present ? 'External AWG detected' : awg ? 'WireGuard only' : 'Protocol inventory unavailable';
    const peerHealth = peers.total ? Math.round((peers.online / peers.total) * 100) : 0;
    const ifaceHealth = interfaces.total ? Math.round((interfaces.up / interfaces.total) * 100) : 0;
    const seenNote = status.key === 'online'
      ? 'Agent responded successfully'
      : status.key === 'disabled'
        ? 'Health checks are paused'
        : 'Agent could not be reached';

    return `
      <article class="node-card is-${status.key}" data-node-id="${escapeHtml(node.id)}">
        <div class="node-card__head">
          <div class="node-card__identity">
            <span class="node-card__avatar" aria-hidden="true"><i class="fas fa-server"></i></span>
            <div class="node-card__title">
              <span class="node-card__name" title="${escapeHtml(node.name || '')}">${escapeHtml(node.name || `Node ${node.id}`)}</span>
              <span class="node-card__id">Node #${escapeHtml(node.id)}${host ? ` · ${escapeHtml(host)}` : ''}</span>
            </div>
          </div>
          <span class="node-status is-${status.key}"><i class="fas fa-circle"></i>${status.label}</span>
        </div>

        <div class="node-card__endpoint">
          <div class="node-endpoint-main">
            <i class="fas fa-link" aria-hidden="true"></i>
            <code title="${escapeHtml(node.base_url || '')}">${escapeHtml(node.base_url || 'No endpoint')}</code>
            <button class="nodes-icon-btn node-copy-endpoint" type="button" title="Copy endpoint" aria-label="Copy endpoint"><i class="fas fa-copy"></i></button>
          </div>
          <div class="node-endpoint-meta">
            ${publicIp ? `<span><i class="fas fa-globe"></i><b title="${escapeHtml(publicIp)}">${escapeHtml(publicIp)}</b></span>` : '<span><i class="fas fa-globe"></i><b>Public IP unavailable</b></span>'}
            ${publicIpv4 && publicIpv6 ? `<span><i class="fas fa-code-branch"></i><b title="${escapeHtml(publicIpv6)}">IPv4 + IPv6</b></span>` : ''}
            <span><i class="fas ${node.enabled ? 'fa-shield-halved' : 'fa-pause'}"></i><b>${node.enabled ? 'Monitoring enabled' : 'Monitoring paused'}</b></span>
            <span><i class="fas fa-network-wired"></i><b>${escapeHtml(protocolLabel)}</b></span>
          </div>
        </div>

        <div class="node-card__metrics">
          <div class="node-card__metric">
            <small>Peers</small>
            <strong>${peers.total}</strong>
            <span>${peers.total ? `${peers.online} online${peers.blocked ? ` · ${peers.blocked} blocked` : ''}` : 'No peers reported'}</span>
            <div class="node-mini-track"><i style="width:${peerHealth}%"></i></div>
          </div>
          <div class="node-card__metric">
            <small>Interfaces</small>
            <strong>${interfaces.total}</strong>
            <span>${interfaces.total ? `${interfaces.up} up` : 'No interfaces reported'}</span>
            <div class="node-mini-track is-blue"><i style="width:${ifaceHealth}%"></i></div>
          </div>
          <div class="node-card__metric">
            <small>Last seen</small>
            <strong class="node-last-seen" data-iso="${escapeHtml(lastSeen)}">${escapeHtml(timeAgo(lastSeen))}</strong>
            <span>${escapeHtml(seenNote)}</span>
          </div>
        </div>

        <div class="node-card__footer">
          <label class="node-enable" title="Enable or disable this node">
            <input class="node-enable-input" type="checkbox" ${node.enabled ? 'checked' : ''}>
            <span class="node-enable__track" aria-hidden="true"></span>
            <span>${node.enabled ? 'Enabled' : 'Paused'}</span>
          </label>
          <button class="nodes-btn nodes-btn--primary node-open-peers" type="button"><i class="fas fa-users"></i> Peers</button>
          <button class="nodes-icon-btn node-diagnose" type="button" title="Diagnostics" aria-label="Diagnostics" ${node.enabled?'':'disabled'}><i class="fas fa-stethoscope"></i></button>
          <button class="nodes-icon-btn node-awg" type="button" title="AmneziaWG runtime" aria-label="AmneziaWG runtime" ${node.enabled?'':'disabled'}><i class="fas fa-shield-halved"></i></button>
          <button class="nodes-btn nodes-btn--quiet node-edit" type="button"><i class="fas fa-pen"></i> Edit</button>
          <button class="nodes-icon-btn is-danger node-delete" type="button" title="Delete node" aria-label="Delete node"><i class="fas fa-trash"></i></button>
        </div>
      </article>`;
  }

  function novaRow(node) {
    const st = nodeStatus(node), peers = peerCounts(node), interfaces = interfaceCounts(node);
    const id = escapeHtml(node.id), chosen = String(node.id) === selectedId;
    return `<article class="node-card nova-node-row ${chosen?'is-selected':''}" data-node-id="${id}">
      <button type="button" class="nova-node-select" aria-pressed="${chosen}" title="Select node"><span class="node-card__avatar"><i class="fas fa-server" aria-hidden="true"></i></span><span><strong>${escapeHtml(node.name || `Node ${id}`)}</strong><small>${escapeHtml(node.base_url || 'No endpoint')}</small>${protocolBadges(node)}</span></button>
      <span class="node-status is-${st.key}"><i class="fas fa-circle"></i>${st.key==='disabled'?'Paused':st.label}<small class="node-last-seen" data-iso="${escapeHtml(node.summary?.last_seen||node.last_seen||'')}">${escapeHtml(timeAgo(node.summary?.last_seen||node.last_seen||''))}</small></span>
      <span class="nova-node-count"><small>Peers</small><b>${node.enabled && node.online && node.summary?peers.total:"—"}</b></span><span class="nova-node-count"><small>Interfaces</small><b>${node.enabled && node.online && node.summary?interfaces.total:'—'}</b></span>
      <span class="nova-node-row-actions"><button type="button" class="nodes-icon-btn node-edit" title="Edit node" aria-label="Edit node"><i class="fas fa-pen"></i></button><button type="button" class="nodes-icon-btn nova-node-open" title="Open node" aria-label="Open ${escapeHtml(node.name || 'node')}"><i class="fas fa-arrow-right"></i></button></span></article>`;
  }
  function renderInspector(node, detail) {
    if (!inspector) return;
    inspector.hidden = false;
    if (!node) {
      inspector.innerHTML = `<article class="nova-empty-inspector"><header><span class="node-card__avatar"><i class="fas fa-server"></i></span><div><h2>Node inspector</h2><p>No node selected</p></div></header><div class="nova-empty-inspector-body"><section class="nova-infra-panel nova-fleet-health"><div class="nova-fleet-health-icon"><i class="fas fa-heart-pulse"></i></div><div><h3>Awaiting an agent</h3><p>${nodes.length?'Select a node from the directory to view its current report.':'Connect a remote node to inspect its reachability and runtime.'}</p></div></section><div class="nova-empty-inspector-grid"><section class="nova-infra-panel"><h3><i class="fas fa-users"></i> Peer activity</h3><strong>—</strong><p>No agent selected</p></section><section class="nova-infra-panel"><h3><i class="fas fa-network-wired"></i> Interfaces</h3><strong>—</strong><p>No agent selected</p></section></div><section class="nova-infra-panel"><h3><i class="fas fa-shield-halved"></i> Protocol runtime</h3><p>WireGuard and AmneziaWG readiness appear here after selecting an agent.</p></section><button class="nodes-btn nodes-btn--primary" type="button" data-nova-add-node><i class="fas fa-plus"></i> Add node</button></div></article>`;
      return;
    }
    const st = nodeStatus(node), info = node.summary?.info || {}, counts = interfaceCounts(node), peers = peerCounts(node);
    const id = escapeHtml(node.id), name = escapeHtml(node.name || `Node ${id}`), known = !!node.summary && node.enabled && node.online;
    const protocols = info.protocols || {}, awg = protocols.amneziawg, wg = protocols.wireguard;
    const generation = ['2.0','3.1'].includes(awg?.prepared_generation) ? 'AWG '+awg.prepared_generation+' prepared' : awg?.system_tools_present ? 'External runtime detected' : awg ? 'Not prepared' : 'Not reported';
    const names = Array.isArray(node.summary?.interfaces?.names) && known ? node.summary.interfaces.names : [];
    const last = escapeHtml(node.summary?.last_seen || node.last_seen || '');
    const kv = (label, value) => `<div><dt>${label}</dt><dd>${escapeHtml(value ?? 'Not reported')}</dd></div>`;
    const links = `<div class="nova-node-actions"><button class="nodes-btn nodes-btn--primary node-open-peers" type="button"><i class="fas fa-users"></i> Peers</button><button type="button" class="nodes-btn nodes-btn--quiet node-awg" ${node.enabled?'':'disabled'}><i class="fas fa-shield-halved"></i> AmneziaWG</button><button class="nodes-btn nodes-btn--quiet node-diagnose" type="button" ${node.enabled?'':'disabled'}><i class="fas fa-stethoscope"></i> Diagnostics</button><button class="nodes-btn nodes-btn--quiet node-edit" type="button"><i class="fas fa-pen"></i> Edit</button></div>`;
    const health = node.enabled ? node.online ? 'Agent reachable' : 'Agent unreachable' : 'Health checks paused';
    const overview = `<div class="nova-node-detail-grid"><section class="nova-infra-panel nova-fleet-health is-${st.key}"><div class="nova-fleet-health-icon"><i class="fas fa-heart-pulse"></i></div><div><h3>${health}</h3><p>${known?'Latest agent summary available.':'No current reachable agent report.'}</p><dl><div><dt>Last seen</dt><dd class="node-last-seen" data-iso="${last}">${escapeHtml(timeAgo(last))}</dd></div>${kv('Summary response',known && Number.isFinite(node.summaryResponseMs)?`${node.summaryResponseMs} ms · browser to panel API`:'Not measured')}${kv('Agent endpoint',node.base_url)}</dl></div></section><section class="nova-infra-panel nova-fleet-tile"><h3><i class="fas fa-users"></i> Peer activity</h3><strong>${known?peers.total:'—'}</strong><p>${known?`${peers.online} online · ${peers.blocked} blocked`:'Unavailable'}</p></section><section class="nova-infra-panel nova-fleet-tile"><h3><i class="fas fa-network-wired"></i> Interfaces</h3><strong>${known?counts.total:'—'}</strong><p>${known?`${counts.up} up · ${Math.max(0,counts.total-counts.up)} down`:'Unavailable'}</p></section><section class="nova-infra-panel nova-fleet-wide"><h3><i class="fas fa-shield-halved"></i> Protocol runtime</h3><dl>${kv('WireGuard',known&&wg?wg.tools_present?'Tools detected':'Tools not detected':'Not reported')}${kv('AmneziaWG',known?generation:'Not reported')}</dl></section><section class="nova-infra-panel nova-fleet-wide"><h3>Quick actions</h3>${links}<button type="button" class="nodes-btn nodes-btn--quiet node-copy-endpoint"><i class="fas fa-copy"></i> Copy endpoint</button><button type="button" class="nodes-btn nodes-btn--quiet" data-node-refresh><i class="fas fa-rotate"></i> Refresh fleet</button></section><section class="nova-infra-panel nova-fleet-wide"><h3>Endpoint details</h3><dl>${kv('Host',info.host || endpointHost(node.base_url))}${kv('Public IPv4',known?info.public_ipv4||'Not reported':'Not reported')}${kv('Public IPv6',known?info.public_ipv6||'Not reported':'Not reported')}</dl></section></div>`;
    const interfaces = `<section class="nova-infra-panel"><h3>Reported interfaces</h3>${names.length?`<ul class="nova-interface-names">${names.map(n=>`<li><i class="fas fa-network-wired"></i> ${escapeHtml(n)}</li>`).join('')}</ul>`:'<p>No interface inventory reported by the selected node.</p>'}<p>Manage WireGuard interfaces in Peers and managed AmneziaWG interfaces in the runtime workspace.</p>${links}</section>`;
    const panels = {overview, interfaces, peers:`<section class="nova-infra-panel"><h3>Peer inventory</h3><dl>${kv('Total',known?peers.total:'Unavailable')}${kv('Online',known?peers.online:'Unavailable')}${kv('Blocked',known?peers.blocked:'Unavailable')}</dl><button class="nodes-btn nodes-btn--primary node-open-peers" type="button">Open peer workspace</button></section>`,runtime:`<section class="nova-infra-panel"><h3>AmneziaWG runtime</h3><dl>${kv('Reported runtime',known?generation:'Not reported')}</dl><p>Installation, verification and interface logs are available in the server-scoped AmneziaWG workspace.</p><button class="nodes-btn nodes-btn--primary node-awg" type="button" ${node.enabled?'':'disabled'}>Open AmneziaWG</button></section>`,diagnostics:`<section class="nova-infra-panel"><h3>Diagnostics</h3><p>Use Panel Center for the existing node-scoped diagnostic checks.</p><button type="button" class="nodes-btn nodes-btn--primary node-diagnose" ${node.enabled?'':'disabled'}>Open diagnostics</button></section>`};
    inspector.innerHTML = `<article class="node-card nova-node-selected is-${st.key}" data-node-id="${id}"><header class="nova-node-inspector-head"><span class="node-card__avatar"><i class="fas fa-server"></i></span><div><h2>${name}</h2><small>Node #${id} · ${escapeHtml(node.base_url||'')}</small>${protocolBadges(node)}</div><span class="node-status is-${st.key}"><i class="fas fa-circle"></i>${st.key==='disabled'?'Paused':st.label}</span></header><nav class="nova-node-tabs" aria-label="Node sections">${[['overview','Overview','fa-gauge'],['interfaces','Interfaces','fa-network-wired'],['peers','Peers','fa-users'],['runtime','AmneziaWG','fa-shield-halved'],['diagnostics','Diagnostics','fa-stethoscope']].map(([key,label,icon])=>`<button type="button" data-node-tab="${key}" aria-pressed="${key===detailTab}"><i class="fas ${icon}" aria-hidden="true"></i> ${label}</button>`).join('')}</nav>${panels[detailTab]||overview}<footer class="nova-node-footer"><label class="node-enable"><input class="node-enable-input" type="checkbox" ${node.enabled?'checked':''}><span class="node-enable__track" aria-hidden="true"></span><span>${node.enabled?'Enabled':'Paused'}</span></label><button class="nodes-icon-btn node-delete is-danger" type="button" aria-label="Delete node" title="Delete node"><i class="fas fa-trash"></i></button>${detail?'<button class="nodes-btn nodes-btn--quiet nova-node-back" type="button"><i class="fas fa-arrow-left"></i> Back to directory</button>':''}</footer></article>`;
  }
  function render() {
    if (!grid || !empty) return;
    if (!nova() && ['with-interfaces','attention'].includes(activeFilter)) {activeFilter='all';fleetPage=1;}
    syncNodeView();
    $$('[data-nu-filter]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.nuFilter===activeFilter)));
    $$('.nodes-filters [data-node-filter]').forEach(b=>{b.classList.toggle('is-active', b.dataset.nodeFilter===activeFilter);b.setAttribute('aria-pressed',String(b.dataset.nodeFilter===activeFilter));});
    const list = visibleNodes();
    const wanted = nova() ? detailId() : null;
    const detail = wanted ? nodes.find(n=>String(n.id)===wanted) : null;
    const pages = Math.max(1, Math.ceil(list.length / fleetSize));
    fleetPage = Math.min(Math.max(1, fleetPage), pages);
    const visible = list.slice((fleetPage-1)*fleetSize, fleetPage*fleetSize);
    if (nova()) {
      $('#nova-fleet-range').textContent = list.length ? `${(fleetPage-1)*fleetSize+1}–${Math.min(fleetPage*fleetSize,list.length)} of ${list.length} nodes` : '0 nodes';
      $('#nova-fleet-page').textContent = `Page ${fleetPage} of ${pages}`;
      $('#nova-fleet-prev').disabled = fleetPage<=1; $('#nova-fleet-next').disabled = fleetPage>=pages;
    }
    if (nova()) {
      if (detail) selectedId = String(detail.id);
      else if (!visible.some(n=>String(n.id)===selectedId)) {selectedId = visible.length?String(visible[0].id):null; detailTab='overview';};
      workspace?.classList.toggle('nova-node-detail', !!detail);
      workspace?.classList.toggle('nova-node-empty', !list.length && !detail);
      grid.innerHTML = visible.map(novaRow).join('');
      renderInspector(detail || list.find(n=>String(n.id)===selectedId), !!detail);
    } else {
      workspace?.classList.remove('nova-node-detail','nova-node-empty');
      if(inspector){inspector.hidden=true;inspector.replaceChildren();}
      grid.innerHTML = list.map(cardHtml).join('');
    }
    empty.hidden = list.length > 0 || !!detail || (nova() && loading && !loadingPanel?.hidden);
    if (list.length && loadingPanel) loadingPanel.hidden=true;
    grid.hidden = list.length === 0;

    if (!nodes.length) {
      const title = empty.querySelector('h3');
      if (title) title.textContent = 'No remote nodes configured';
      if (emptyCopy) emptyCopy.textContent = 'Install the node agent on another server, then add its URL and API key here.';
      if (emptyAddButton) emptyAddButton.hidden = false;
    } else if (!list.length) {
      const title = empty.querySelector('h3');
      if (title) title.textContent = 'No matching nodes';
      if (emptyCopy) emptyCopy.textContent = 'Change the search text or choose a different status filter.';
      if (emptyAddButton) emptyAddButton.hidden = true;
    }
    const clear = $('#nova-clear-node-filters');
    if (clear) clear.hidden = !nova() || !nodes.length || !!list.length;
    updateStats();
  }

  $('#nova-fleet-prev')?.addEventListener('click',()=>{fleetPage--;render();});
  $('#nova-fleet-next')?.addEventListener('click',()=>{fleetPage++;render();});
  $('#nova-fleet-size')?.addEventListener('change',event=>{fleetSize=Number(event.target.value)||8;fleetPage=1;render();});
  function updateStats() {
    const total = nodes.length;
    const online = nodes.filter((node) => node.enabled && node.online).length;
    const offline = nodes.filter((node) => node.enabled && !node.online).length;
    const disabled = nodes.filter((node) => !node.enabled).length;
    const peerTotal = nodes.reduce((sum, node) => sum + peerCounts(node).total, 0);
    const peerOnline = nodes.reduce((sum, node) => sum + peerCounts(node).online, 0);
    const peerBlocked = nodes.reduce((sum, node) => sum + peerCounts(node).blocked, 0);
    const interfaceTotal = nodes.reduce((sum, node) => sum + interfaceCounts(node).total, 0);
    const interfaceUp = nodes.reduce((sum, node) => sum + interfaceCounts(node).up, 0);
    const nodesWithPeers = nodes.filter((node) => peerCounts(node).total > 0).length;
    const nodesReportingInterfaces = nodes.filter((node) => interfaceCounts(node).total > 0).length;
    const interfaceDown = Math.max(0, interfaceTotal - interfaceUp);
    const attention = offline + peerBlocked + interfaceDown;
    const monitored = Math.max(0, total - disabled);
    const availability = monitored ? Math.round((online / monitored) * 100) : 0;

    const put=(id,value)=>{const el=$(id);if(el)el.textContent=value;};
    put('#nu-filter-interfaces',String(nodes.filter(n=>hasCurrentReport(n)&&interfaceCounts(n).total>0).length));
    put('#nu-filter-attention',String(nodes.filter(hasAttention).length));
    put('#nova-fleet-availability',monitored?`${online} / ${monitored}`:'—');
    put('#nova-fleet-peer-online',String(peerOnline));
    put('#nova-fleet-if-up',`${interfaceUp} / ${interfaceTotal}`);
    const seen=nodes.map(n=>n.summary?.last_seen||n.last_seen).filter(v=>v&&Number.isFinite(Date.parse(v))).sort((a,b)=>Date.parse(b)-Date.parse(a))[0];
    put('#nova-fleet-last',seen?timeAgo(seen):'—');
    if (stats.total) stats.total.textContent = String(total);
    if (stats.reachable) stats.reachable.textContent = String(online);
    if (stats.online) stats.online.textContent = String(online);
    if (stats.offline) stats.offline.textContent = String(offline);
    if (stats.disabled) stats.disabled.textContent = String(disabled);
    if (stats.peers) stats.peers.textContent = String(peerTotal);
    if (stats.interfaces) stats.interfaces.textContent = String(interfaceTotal);
    if (stats.attention) stats.attention.textContent = String(attention);
    if (stats.healthFill) stats.healthFill.style.width = `${availability}%`;
    if (stats.filterAll) stats.filterAll.textContent = String(total);
    if (stats.filterOnline) stats.filterOnline.textContent = String(online);
    if (stats.filterOffline) stats.filterOffline.textContent = String(offline);
    if (stats.filterDisabled) stats.filterDisabled.textContent = String(disabled);
    if (stats.filterPeers) stats.filterPeers.textContent = String(nodesWithPeers);

    if (stats.healthLabel) {
      stats.healthLabel.textContent = total === 0
        ? 'No nodes configured'
        : monitored === 0
          ? `${disabled} paused · no active monitoring`
          : `${online} online · ${offline} offline${disabled ? ` · ${disabled} paused` : ''}`;
    }
    if (stats.peerNote) stats.peerNote.textContent = peerTotal ? `${peerOnline} online${peerBlocked ? ` · ${peerBlocked} blocked` : ''}` : 'No remote peers';
    if (stats.peerOnline) stats.peerOnline.textContent = String(peerOnline);
    if (stats.peerBlocked) stats.peerBlocked.textContent = String(peerBlocked);
    if (stats.peerNodes) stats.peerNodes.textContent = String(nodesWithPeers);
    if (stats.ifaceNote) stats.ifaceNote.textContent = interfaceTotal ? `${interfaceUp} up${interfaceDown ? ` · ${interfaceDown} down` : ''}` : 'No interfaces';
    if (stats.ifaceUp) stats.ifaceUp.textContent = String(interfaceUp);
    if (stats.ifaceDown) stats.ifaceDown.textContent = String(interfaceDown);
    if (stats.ifaceNodes) stats.ifaceNodes.textContent = String(nodesReportingInterfaces);
    if (stats.alertOffline) stats.alertOffline.textContent = String(offline);
    if (stats.alertIface) stats.alertIface.textContent = String(interfaceDown);
    if (stats.alertPeers) stats.alertPeers.textContent = String(peerBlocked);
    if (stats.attentionNote) {
      stats.attentionNote.textContent = attention === 0
        ? 'Nothing needs attention'
        : [offline ? `${offline} unreachable` : '', interfaceDown ? `${interfaceDown} interface down` : '', peerBlocked ? `${peerBlocked} blocked peer${peerBlocked === 1 ? '' : 's'}` : ''].filter(Boolean).join(' · ');
    }
  }

  async function enrichNode(node) {
    if (!node.enabled) {
      node.online = false;
      return node;
    }
    try {
      const started = performance.now();
      const summary = await api(`/api/nodes/${node.id}/summary`);
      node.summaryResponseMs = Math.round(performance.now()-started);
      node.summary = summary || {};
      node.online = Boolean(summary?.online);
      if (summary?.last_seen) node.last_seen = summary.last_seen;
    } catch (_) {
      node.online = false;
    }
    return node;
  }

  async function load() {
    if (loading) return;
    loading = true;
    setSync('loading', 'Refreshing');
    if (nova() && !nodes.length && loadingPanel) { loadingPanel.hidden=false; empty.hidden=true; }
    try {
      const payload = await api('/api/nodes');
      nodes = (Array.isArray(payload) ? payload : payload.nodes || []).map((node) => ({ ...node, summary: node.summary || null }));
      render();
      await Promise.all(nodes.map(enrichNode));
      render();
      setSync('ok', nodes.length ? 'Up to date' : 'Ready');
    } catch (error) {
      console.error('Node load failed:', error);
      nodes = [];
      render();
      setSync('bad', 'Unavailable');
      notify(error.message || 'Could not load nodes.', 'error');
    } finally {
      loading = false;
      const wasInitialLoading = loadingPanel && !loadingPanel.hidden;
      if (loadingPanel) loadingPanel.hidden=true;
      if (nova() && wasInitialLoading) render();
    }
  }

  function setKeyVisibility(visible) {
    if (!keyInput || !keyToggle) return;
    keyInput.type = visible ? 'text' : 'password';
    keyToggle.setAttribute('aria-pressed', String(visible));
    keyToggle.setAttribute('aria-label', visible ? 'Hide API key' : 'Show API key');
    const icon = keyToggle.querySelector('i');
    if (icon) icon.className = visible ? 'fas fa-eye-slash' : 'fas fa-eye';
  }

  function openModal(mode = 'add', node = null) {
    if (!modal || !form || saving) return;
    previousFocus=document.activeElement;saveState();
    editingId = mode === 'edit' && node ? node.id : null;
    form.reset();
    setKeyVisibility(false);

    if (editingId && node) {
      if (modalTitle) modalTitle.textContent = 'Edit node';
      const modalCopy = modal?.querySelector('.nodes-modal__head p');
      if (modalCopy) modalCopy.textContent = 'Update the label, endpoint or credentials used for Nova monitoring.';
      if (nameInput) nameInput.value = node.name || '';
      if (urlInput) urlInput.value = node.base_url || '';
      if (keyInput) {
        keyInput.value = '';
        keyInput.required = false;
      }
      if (keyHelp) keyHelp.textContent = 'Leave this blank to keep the existing API key.';
    } else {
      if (modalTitle) modalTitle.textContent = 'Add node';
      const modalCopy = modal?.querySelector('.nodes-modal__head p');
      if (modalCopy) modalCopy.textContent = 'Register a remote node and keep its monitoring credentials in Nova.';
      if (keyInput) keyInput.required = true;
      if (keyHelp) keyHelp.textContent = 'Required when adding a node. The key is stored by the panel and is not displayed again.';
    }

    modal.hidden = false;
    modal.classList.add('open');
    modal.setAttribute('aria-hidden', 'false');
    document.body.classList.add('modal-open');
    setTimeout(() => nameInput?.focus(), 30);
  }

  function closeModal() {
    if (!modal || saving) return;
    modal.classList.remove('open');
    modal.setAttribute('aria-hidden', 'true');
    modal.hidden = true;
    document.body.classList.remove('modal-open');
    editingId = null;
    if(keyInput) keyInput.value = '';
    setKeyVisibility(false);saveState();if(previousFocus?.isConnected)previousFocus.focus();previousFocus=null;
  }

  async function copyText(value) {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      notify('Endpoint copied.', 'success');
    } catch (_) {
      notify('Could not copy endpoint.', 'error');
    }
  }

  openButton?.addEventListener('click', () => openModal('add'));
  emptyAddButton?.addEventListener('click', () => openModal('add'));
  refreshButton?.addEventListener('click', load);
  closeButton?.addEventListener('click', closeModal);
  cancelButton?.addEventListener('click', closeModal);
  keyToggle?.addEventListener('click', () => setKeyVisibility(keyInput?.type === 'password'));
  modal?.addEventListener('click', (event) => {
    if (event.target?.dataset?.close) closeModal();
  });

  document.addEventListener('keydown', (event) => {
    if(event.key==='Tab' && modal?.classList.contains('open')){const items=$$('button:not([disabled]),input:not([disabled])',modal).filter(el=>el.getClientRects().length);const first=items[0],last=items.at(-1);if(first&&event.shiftKey&&(document.activeElement===first||!modal.contains(document.activeElement))){event.preventDefault();last.focus();}else if(last&&!event.shiftKey&&(document.activeElement===last||!modal.contains(document.activeElement))){event.preventDefault();first.focus();}}
    if (event.key === 'Escape' && modal?.classList.contains('open')) {
      closeModal();
      return;
    }
    if (event.key === '/' && !modal?.classList.contains('open')) {
      const active = document.activeElement;
      const typing = active && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName);
      if (!typing) {
        event.preventDefault();
        search?.focus();
      }
    }
  });

  search?.addEventListener('input', () => {
    fleetPage=1; searchText = search.value || '';
    render();
  });

  $$('.nodes-filters [data-node-filter]').forEach((button) => {
    button.addEventListener('click', () => {
      fleetPage=1; activeFilter = button.dataset.nodeFilter || 'all';
      $$('.nodes-filters [data-node-filter]').forEach((item) => item.classList.toggle('is-active', item === button));
      render();
    });
  });

  $$('[data-nu-filter]').forEach(b=>b.addEventListener('click',()=>{if(nova()) $(`.nodes-filters [data-node-filter="${b.dataset.nuFilter}"]`)?.click();}));
  $$('[data-nu-node-view]').forEach(b=>b.addEventListener('click',()=>{if(!nova())return;nodeView=b.dataset.nuNodeView;viewChosen=true;try{localStorage.setItem('nova.nodeView',nodeView);}catch(_){}syncNodeView();}));
  window.addEventListener('resize',syncNodeView,{passive:true});
  $('#nova-clear-node-filters')?.addEventListener('click', () => {
    search.value = ''; searchText = '';
    $('[data-node-filter="all"]').click();
    search.focus();
  });

  form?.addEventListener('submit', async (event) => {
    event.preventDefault();if(saving)return;
    const name = String(nameInput?.value || '').trim();
    const baseUrl = String(urlInput?.value || '').trim();
    const apiKey = String(keyInput?.value || '').trim();

    if (!name || !baseUrl || (!editingId && !apiKey)) {
      notify('Complete the node name, base URL, and API key.', 'warn');
      return;
    }

    try {
      const parsed = new URL(baseUrl);
      if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('bad protocol');
    } catch (_) {
      notify('Base URL must start with http:// or https://.', 'warn');
      urlInput?.focus();
      return;
    }

    const payload = { name, base_url: baseUrl.replace(/\/+$/, '') };
    if (apiKey) payload.api_key = apiKey;

    const submit = form.querySelector('button[type="submit"]');
    saving=true;saveState('Saving node…');modal.setAttribute('aria-busy','true');
    if (submit) submit.disabled = true;
    for(const el of [closeButton,cancelButton,nameInput,urlInput,keyInput,keyToggle])if(el)el.disabled=true;
    try {
      await api(editingId ? `/api/nodes/${editingId}` : '/api/nodes', {
        method: editingId ? 'PATCH' : 'POST',
        headers: csrfHeaders(true),
        body: JSON.stringify(payload),
      });
      const wasEditing = Boolean(editingId);
      saving=false;closeModal();
      await load();
      notify(wasEditing ? 'Node updated.' : 'Node added.', 'success');
    } catch (error) {
      saveState(error.message || 'Could not save node.');notify(error.message || 'Could not save node.', 'error');
    } finally {
      saving=false;modal.setAttribute('aria-busy','false');
      for(const el of [closeButton,cancelButton,nameInput,urlInput,keyInput,keyToggle])if(el)el.disabled=false;
      if (submit) submit.disabled = false;
    }
  });

  workspace?.addEventListener('click', async (event) => {
    if (nova() && event.target.closest('[data-nova-add-node]')) { openButton.click(); return; }
    const row = event.target.closest('.node-card');
    if (!row) return;
    const id = Number(row.dataset.nodeId);
    const node = nodes.find((item) => Number(item.id) === id);
    if (!node) return;
    if(nova()) {
      if(event.target.closest('.nova-node-select')) { selectNode(id); return; }
      if(event.target.closest('.nova-node-open')) { goNode(id); return; }
      if(event.target.closest('.nova-node-back')) { goNode(null); return; }
      const tab=event.target.closest('[data-node-tab]');
      if(event.target.closest('[data-node-refresh]')) {load();return;}
      if(tab){detailTab=tab.dataset.nodeTab;renderInspector(node,!!detailId());inspector.querySelector(`[data-node-tab="${detailTab}"]`)?.focus();return;}
    }

    if (event.target.closest('.node-copy-endpoint')) {
      await copyText(node.base_url || '');
      return;
    }
    if (event.target.closest('.node-open-peers')) {
      try { localStorage.setItem('peer_scope', String(id)); } catch (_) {}
      window.location.href = '/users';
      return;
    }
    if (event.target.closest('.node-diagnose') && node.enabled) { window.location.href = '/operations?from=node&node=' + encodeURIComponent(id); return; }
    if (event.target.closest('.node-awg') && node.enabled) { window.location.href = '/amneziawg?node=' + encodeURIComponent(id); return; }
    if (event.target.closest('.node-edit')) {
      openModal('edit', node);
      return;
    }
    if (event.target.closest('.node-delete')) {
      const confirmed = typeof window.uiConfirm === 'function'
        ? await window.uiConfirm({
            title: 'Delete node',
            body: `Delete “${node.name || `Node ${id}`}” from this panel? This removes the saved node record; it does not uninstall the agent on the remote server.`,
            okText: 'Delete',
            cancelText: 'Cancel',
          })
        : await window.wgConfirm(`Delete ${node.name || `Node ${id}`}?`);
      if (!confirmed) return;
      try {
        await api(`/api/nodes/${id}`, { method: 'DELETE', headers: csrfHeaders() });
        nodes = nodes.filter((item) => Number(item.id) !== id);
        render();
        notify('Node deleted.', 'success');
      } catch (error) {
        notify(error.message || 'Could not delete node.', 'error');
      }
    }
  });

  workspace?.addEventListener('change', async (event) => {
    const input = event.target.closest('.node-enable-input');
    if (!input) return;
    const row = input.closest('.node-card');
    const id = Number(row?.dataset?.nodeId);
    const node = nodes.find((item) => Number(item.id) === id);
    if (!node) return;

    const enabled = input.checked;
    input.disabled = true;
    try {
      await api(`/api/nodes/${id}`, {
        method: 'PATCH',
        headers: csrfHeaders(true),
        body: JSON.stringify({ enabled }),
      });
      node.enabled = enabled;
      node.online = false;
      render();
      if (enabled) {
        await enrichNode(node);
        render();
      }
      notify(enabled ? 'Node enabled.' : 'Node disabled.', 'success');
    } catch (error) {
      input.checked = !enabled;
      notify(error.message || 'Could not update node.', 'error');
    } finally {
      input.disabled = false;
    }
  });

  function refreshRelativeTimes() {
    $$('.node-last-seen[data-iso]', workspace).forEach((element) => {
      element.textContent = timeAgo(element.dataset.iso || '');
    });
  }

  window.addEventListener('popstate',()=>{detailTab='overview';render();});
  new MutationObserver(()=>render()).observe(document.documentElement,{attributes:true,attributeFilter:['data-layout']});
  load();
  setInterval(refreshRelativeTimes, 30000);
})();
