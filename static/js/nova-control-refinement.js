(() => {
  'use strict';
  const states = new Set(['ready', 'missing', 'stale', 'error']);
  function text(el, value) { if (el && el.textContent !== value) el.textContent = value; }
  function render(node, item) {
    if (!node) return;
    const valid = item && typeof item.label === 'string' && states.has(item.state);
    const state = valid ? item.state : 'stale';
    const label = valid ? item.label : 'Status unavailable';
    const at = valid && typeof item.at === 'string' && item.at ? item.at : null;
    const detail = valid && Array.isArray(item.unhealthy) ? item.unhealthy.filter(v => typeof v === 'string') : [];
    const cls = 'rp-status ' + state;
    if (node.className !== cls) node.className = cls;
    const value = node.querySelector('.nb-health-state');
    if (value) {
      text(value, label);
      text(node.querySelector('.nb-health-time'), valid ? (at || 'No heartbeat') : 'Check failed · status unverified');
    } else text(node, [node.dataset.label, label].filter(Boolean).join(' · '));
    node.title = valid ? [at || 'No heartbeat', ...detail].join(' · ') : 'Status check failed; current service state is unverified.';
  }
  window.NovaWorkerStatus = {render};
})();
