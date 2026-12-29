(() => {
  if (window.__WG_TOAST_V2__) return;
  window.__WG_TOAST_V2__ = true;

  const ACTIVE = new Map();
  const MAX_VISIBLE = 4;
  const DEFAULT_MS = 3000;

  const normalizeType = (type) => {
    const t = String(type || 'info').toLowerCase();
    if (['success', 'ok', 'good'].includes(t)) return 'success';
    if (['error', 'bad', 'danger'].includes(t)) return 'error';
    if (['warn', 'warning'].includes(t)) return 'warn';
    return 'info';
  };

  const iconFor = (type, loading) => {
    if (loading) return 'fa-circle-notch';
    if (type === 'success') return 'fa-circle-check';
    if (type === 'error') return 'fa-circle-exclamation';
    if (type === 'warn') return 'fa-triangle-exclamation';
    return 'fa-circle-info';
  };

  // Nova uses local SVG icons. Other layouts retain the existing Font Awesome icons.
  const novaIcon = (type, loading) => {
    const paths = loading ? "<path d=\"M12 3a9 9 0 0 1 9 9M12 21a9 9 0 0 1-9-9\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/><circle cx=\"12\" cy=\"3\" r=\"1.1\" fill=\"currentColor\" stroke=\"none\"/><circle cx=\"12\" cy=\"21\" r=\"1.1\" fill=\"currentColor\" stroke=\"none\"/>" : ({
      success:"<rect x=\"3.5\" y=\"3.5\" width=\"17\" height=\"17\" rx=\"5\"/><path d=\"m7.5 12 3 3 6-6\"/>",
      error:"<rect x=\"3.5\" y=\"3.5\" width=\"17\" height=\"17\" rx=\"5\"/><path d=\"m8.5 8.5 7 7m0-7-7 7\"/>",
      warn:"<path d=\"M10.4 4.6 3.1 17.4A2 2 0 0 0 4.8 20h14.4a2 2 0 0 0 1.7-2.6L13.6 4.6a1.8 1.8 0 0 0-3.2 0Z\"/><path d=\"M12 9v4\"/><circle cx=\"12\" cy=\"16.2\" r=\".9\" fill=\"currentColor\" stroke=\"none\"/>",
      info:"<rect x=\"3.5\" y=\"3.5\" width=\"17\" height=\"17\" rx=\"5\"/><path d=\"M12 11v5\"/><circle cx=\"12\" cy=\"7.8\" r=\".9\" fill=\"currentColor\" stroke=\"none\"/>"
    }[type]);
    return `<svg class="nova-toast-symbol" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${paths}</svg>`;
  };

  const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));

  function installStyle() {
    if (document.getElementById('wg-toast-v2-style')) return;
    const style = document.createElement('style');
    style.id = 'wg-toast-v2-style';
    style.textContent = `
      #ui-toast-container {
        position: fixed !important;
        top: 18px !important;
        right: 18px !important;
        z-index: 2147483000 !important;
        width: min(390px, calc(100vw - 28px)) !important;
        display: grid !important;
        gap: 9px !important;
        pointer-events: none !important;
      }
      .ui-toast-notification {
        --toast-accent: #64748b;
        --toast-soft: rgba(100,116,139,.10);
        position: relative;
        display: grid;
        grid-template-columns: 36px minmax(0,1fr) 30px;
        align-items: center;
        gap: 10px;
        min-height: 58px;
        padding: 10px 10px 11px;
        overflow: hidden;
        border: 1px solid #d7e1ea;
        border-radius: 15px;
        background: rgba(255,255,255,.97);
        color: #172033;
        box-shadow: 0 14px 36px rgba(15,23,42,.14);
        backdrop-filter: blur(14px) saturate(125%);
        -webkit-backdrop-filter: blur(14px) saturate(125%);
        pointer-events: auto;
        opacity: 0;
        transform: translateY(-7px) scale(.985);
        transition: opacity .16s ease, transform .16s ease;
      }
      .ui-toast-notification .nova-toast-symbol { display:none; }
      .ui-toast-notification.show { opacity: 1; transform: none; }
      .ui-toast-notification.hide { opacity: 0; transform: translateY(-5px) scale(.985); pointer-events:none; }
      .ui-toast-notification.success { --toast-accent:#15966f; --toast-soft:rgba(21,150,111,.11); }
      .ui-toast-notification.warn { --toast-accent:#b7791f; --toast-soft:rgba(183,121,31,.11); }
      .ui-toast-notification.error { --toast-accent:#c05260; --toast-soft:rgba(192,82,96,.11); }
      .ui-toast-notification.info { --toast-accent:#58728f; --toast-soft:rgba(88,114,143,.11); }
      .ui-toast-notification .ui-toast-icon {
        width: 36px; height: 36px;
        display: grid; place-items: center;
        border: 1px solid color-mix(in srgb, var(--toast-accent) 26%, #d7e1ea);
        border-radius: 11px;
        background: var(--toast-soft);
        color: var(--toast-accent);
        font-size: 14px;
      }
      .ui-toast-notification.loading .ui-toast-icon i { animation: wgToastSpin .8s linear infinite; }
      .ui-toast-notification .ui-toast-copy { min-width:0; display:grid; gap:2px; }
      .ui-toast-notification .ui-toast-title { color:#172033; font:800 12px/1.2 var(--ui-font, "Segoe UI",sans-serif); }
      .ui-toast-notification .ui-toast-message { color:#59697b; font:650 12px/1.35 var(--ui-font, "Segoe UI",sans-serif); overflow-wrap:anywhere; }
      .ui-toast-notification .ui-toast-close {
        width:30px; height:30px; display:grid; place-items:center;
        padding:0; border:1px solid #d7e1ea; border-radius:10px;
        background:#f6f9fb; color:#718196; cursor:pointer;
      }
      .ui-toast-notification .ui-toast-close:hover { color:#172033; background:#eef3f7; }
      .ui-toast-notification .ui-toast-progress {
        position:absolute; left:0; bottom:0; height:2px;
        width:100%; background:var(--toast-accent);
        transform-origin:left;
        animation: wgToastProgress var(--toast-ms,3000ms) linear forwards;
      }
      .ui-toast-notification.persist .ui-toast-progress,
      .ui-toast-notification.loading .ui-toast-progress { display:none; }
      .ui-toast-notification.bump { animation: wgToastBump .18s ease; }

      html[data-theme="dark"] .ui-toast-notification,
      html.dark .ui-toast-notification,
      body.dark .ui-toast-notification {
        border-color:#2a3c4c;
        background:rgba(14,25,35,.97);
        color:#e8eef5;
        box-shadow:0 16px 40px rgba(0,0,0,.34);
      }
      html[data-theme="dark"] .ui-toast-notification .ui-toast-title,
      html.dark .ui-toast-notification .ui-toast-title,
      body.dark .ui-toast-notification .ui-toast-title { color:#e8eef5; }
      html[data-theme="dark"] .ui-toast-notification .ui-toast-message,
      html.dark .ui-toast-notification .ui-toast-message,
      body.dark .ui-toast-notification .ui-toast-message { color:#9fb0bf; }
      html[data-theme="dark"] .ui-toast-notification .ui-toast-close,
      html.dark .ui-toast-notification .ui-toast-close,
      body.dark .ui-toast-notification .ui-toast-close {
        border-color:#2a3c4c; background:#13212c; color:#8fa1b0;
      }
      html[data-theme="dark"] .ui-toast-notification .ui-toast-close:hover,
      html.dark .ui-toast-notification .ui-toast-close:hover,
      body.dark .ui-toast-notification .ui-toast-close:hover { background:#182936; color:#e8eef5; }


      @keyframes wgToastSpin { to { transform:rotate(360deg); } }
      @keyframes wgToastProgress { from { transform:scaleX(1); } to { transform:scaleX(0); } }
      @keyframes wgToastBump { 50% { transform:translateY(1px) scale(.99); } }
      @media (max-width:640px) {
        #ui-toast-container { top:10px !important; right:10px !important; width:calc(100vw - 20px) !important; }
      }
      @media (prefers-reduced-motion:reduce) {
        .ui-toast-notification, .ui-toast-notification .ui-toast-progress, .ui-toast-notification.loading .ui-toast-icon i { animation:none !important; transition:none !important; }
      }
    `;
    document.head.appendChild(style);
  }

  function host() {
    installStyle();
    let el = document.getElementById('ui-toast-container');
    if (!el) {
      el = document.createElement('div');
      el.id = 'ui-toast-container';
      el.setAttribute('role', 'status');
      el.setAttribute('aria-live', 'polite');
      el.setAttribute('aria-atomic', 'false');
      el.setAttribute('aria-relevant', 'additions text');
      document.body.appendChild(el);
    }
    if(el.parentElement!==document.body) document.body.appendChild(el);
    return el;
  }

  function cleanLegacyHosts() {
    document.querySelectorAll('#peer-toast-box, body > .toasts').forEach((node) => {
      try { node.remove(); } catch (_) {}
    });
  }

  function titleFor(type, loading) {
    if (loading) return 'Working';
    if (type === 'success') return 'Success';
    if (type === 'error') return 'Error';
    if (type === 'warn') return 'Attention';
    return 'Notice';
  }

  function toast(message, type = 'info', options = {}) {
    if (typeof options === 'number') options = { duration: options };
    if (typeof options === 'boolean') options = { persist: options };
    options = options || {};

    cleanLegacyHosts();

    const kind = normalizeType(type);
    const text = String(message ?? '').trim();
    const loading = !!options.loading;
    const persist = !!options.persist || loading;
    const requestedDuration = Number(options.duration || DEFAULT_MS);
    const duration = persist ? 0 : Math.max(900, Number.isFinite(requestedDuration) ? requestedDuration : DEFAULT_MS);
    const key = `${kind}\u0000${loading}\u0000${persist}\u0000${text}`;

    const current = ACTIVE.get(key);
    if (current?.isConnected) {
      current.classList.remove('bump');
      void current.offsetWidth;
      current.classList.add('bump');
      if (!persist) scheduleClose(current, duration, key);
      return current;
    }

    const el = document.createElement('div');
    el.className = `ui-toast-notification ${kind}${loading ? ' loading' : ''}${persist ? ' persist' : ''}`;
    el.dataset.toastKey = key;
    if (duration) el.style.setProperty('--toast-ms', `${duration}ms`);
    el.innerHTML = `
      <span class="ui-toast-icon"><i class="fas ${iconFor(kind, loading)}" aria-hidden="true"></i>${novaIcon(kind, loading)}</span>
      <span class="ui-toast-copy">
        <span class="nova-toast-origin"></span>
        <strong class="ui-toast-title" dir="auto">${escapeHtml(options.title || titleFor(kind, loading))}</strong>
        <span class="ui-toast-message" dir="auto">${escapeHtml(text)}</span>
      </span>
      <button type="button" class="ui-toast-close" aria-label="Dismiss"><i class="fas fa-xmark" aria-hidden="true"></i><svg class="nova-toast-symbol" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" focusable="false"><path d="m6 6 12 12M18 6 6 18"/></svg></button>
      <span class="ui-toast-progress" aria-hidden="true"></span>
    `;

    const origin = document.querySelector('.nx-breadcrumb strong, .nx-breadcrumb b')?.textContent?.trim()
      || ({index:'Dashboard',users:'Peers',subscriptions_page:'Subscriptions',nodes_page:'Nodes',amneziawg_page:'AmneziaWG'}[document.body.dataset.page])
      || 'WG Panel';
    el.querySelector('.nova-toast-origin').textContent = origin;
    const close = () => closeToast(el, key);
    el.close = close;
    el.hide = close;
    if(options.actionText && typeof options.onAction==='function') {
      const action=document.createElement('button');action.type='button';action.className='ui-toast-action';action.textContent=options.actionText;
      action.addEventListener('click',()=>{try{options.onAction();}finally{close();}},{once:true});el.querySelector('.ui-toast-copy').appendChild(action);
    }
    el.querySelector('.ui-toast-close')?.addEventListener('click', close, { once: true });

    const h = host();
    h.prepend(el);
    ACTIVE.set(key, el);

    // A keyboard user's focused action or dismiss button must not disappear
    // because an unrelated notification arrived. Evict another oldest toast.
    const visible = Array.from(h.querySelectorAll('.ui-toast-notification')).filter(item => !item.__toastClosing);
    for (let excess = visible.length - MAX_VISIBLE; excess > 0;) {
      const oldest = visible.pop();
      if (!oldest) break;
      if (oldest.contains(document.activeElement)) continue;
      closeToast(oldest, oldest.dataset.toastKey || '');
      excess--;
    }
    el.addEventListener('pointerenter', event => {
      if (event.pointerType === 'touch') return;
      el.__toastHovered = true; pauseClose(el);
    });
    el.addEventListener('pointerleave', () => {
      el.__toastHovered = false; resumeClose(el, key);
    });
    el.addEventListener('focusin', event => {
      if (!el.contains(event.relatedTarget)) el.__toastOpener = event.relatedTarget;
      pauseClose(el);
    });
    el.addEventListener('focusout', event => {
      if (!el.contains(event.relatedTarget)) resumeClose(el, key, event.relatedTarget);
    });

    requestAnimationFrame(() => el.classList.add('show'));
    if (duration) scheduleClose(el, duration, key);
    return el;
  }

  function scheduleClose(el, ms, key) {
    clearTimeout(el.__toastTimer);
    el.__toastTimer = null;
    el.__toastRemaining = ms;
    const progress = el.querySelector('.ui-toast-progress');
    if (progress) {
      progress.style.animation = 'none';
      void progress.offsetWidth;
      progress.style.animation = '';
      progress.style.setProperty('--toast-ms', `${ms}ms`);
      el.style.setProperty('--toast-ms', `${ms}ms`);
    }
    if (el.__toastHovered || el.contains(document.activeElement)) {
      if (progress) progress.style.animationPlayState = 'paused';
      return;
    }
    resumeClose(el, key);
  }

  function pauseClose(el) {
    if (el.__toastTimer !== null && el.__toastTimer !== undefined) {
      clearTimeout(el.__toastTimer);
      el.__toastRemaining = Math.max(0, el.__toastDeadline - performance.now());
      el.__toastTimer = null;
    }
    const progress = el.querySelector('.ui-toast-progress');
    if (progress) progress.style.animationPlayState = 'paused';
  }

  function resumeClose(el, key, focusTarget = document.activeElement) {
    if (el.__toastClosing || el.__toastRemaining === undefined || el.__toastTimer != null ||
        el.__toastHovered || el.contains(focusTarget)) return;
    const progress = el.querySelector('.ui-toast-progress');
    if (progress) progress.style.animationPlayState = 'running';
    el.__toastDeadline = performance.now() + el.__toastRemaining;
    el.__toastTimer = setTimeout(() => closeToast(el, key), el.__toastRemaining);
  }

  function closeToast(el, key) {
    if (!el || el.__toastClosing) return;
    el.__toastClosing = true;
    clearTimeout(el.__toastTimer);
    if (ACTIVE.get(key) === el) ACTIVE.delete(key);
    if (el.contains(document.activeElement)) {
      const opener = el.__toastOpener;
      if (opener?.isConnected && !el.contains(opener)) opener.focus?.({preventScroll:true});
      if (el.contains(document.activeElement)) document.activeElement?.blur?.();
    }
    el.classList.remove('show');
    el.classList.add('hide');
    setTimeout(() => {
      try { HTMLElement.prototype.remove.call(el); } catch (_) { try { el.parentNode?.removeChild(el); } catch (_) {} }
    }, 180);
  }

  window.toast = toast;
  window.notify = (msg, type = 'info', ms = 2200) => toast(msg, type, { duration: ms });
})();
