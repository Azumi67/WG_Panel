/* Mirror only existing, page-scoped rendered values; no API calls or timers. */
(() => {
  'use strict';
  const scope = document.getElementById('main-content') || document; 
  // Decorative weather: local browser calendar, deterministic across page navigation.
  // No geolocation, external services, server calls or access to workspace data.
  const root = document.documentElement;
  const departure = root.dataset.authPage === 'signout';
  if (departure || scope.querySelector('.nova-pan-visual, .nova-auth-scene')) {
    let weatherTimer;
    function refreshRoomWeather() {
      clearTimeout(weatherTimer);
      if (departure && root.dataset.novaWeather) return;
      if ((!departure && document.hidden) || root.dataset.layout !== 'nova' && !root.hasAttribute('data-public-nova') && !(root.dataset.authPage && root.dataset.design === 'nova')) return;
      window.WGNovaRoomClock?.apply();
      if (!departure) weatherTimer = setTimeout(refreshRoomWeather, 60000);
    }
    document.addEventListener('visibilitychange', refreshRoomWeather);
    new MutationObserver(refreshRoomWeather).observe(root, {attributes:true, attributeFilter:['data-layout','data-design','data-public-nova']});
    refreshRoomWeather();
  }

  scope.querySelectorAll('.nova-pan-visual [data-pan-source]').forEach(target => {
    const selector = target.dataset.panSource;
    if (!selector) return;
    // Selectors are fixed by the shared Jinja room template, never user input.
    const source = scope.querySelector(selector.startsWith('#') || selector.startsWith('[') ? selector : '#' + CSS.escape(selector));
    if (!source || source.closest('.nova-pan-visual')) return;
    const update = () => {
      const value = (source.textContent || '').trim().replace(/\s+/g, ' ');
      const text = value || '—';
      target.textContent = text.length > 19 ? text.slice(0, 18) + '…' : text;
      const line = target.parentElement;
      // The nested SVG clips as a fallback on hidden or non-Nova layouts.
      if (line && typeof line.getComputedTextLength === 'function') {
        while (target.textContent.length > 2 && line.getComputedTextLength() > 93) {
          target.textContent = target.textContent.replace(/…$/, '').slice(0, -1) + '…';
        }
      }
    };
    update();
    new MutationObserver(update).observe(source, {childList:true, subtree:true, characterData:true});
  });
})();
