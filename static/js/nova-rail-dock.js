/* Use the existing persisted sidebar control; never duplicate theme/layout state. */
(() => {
  const rail = document.getElementById('panel-sidebar');
  if (!rail) return;
  const appearance = rail.querySelector('.nova-dock-appearance');
  const pin = rail.querySelector('#sb2-pin');
  appearance?.addEventListener('click', () => {
    if (document.documentElement.dataset.layout !== 'nova') return;
    if (rail.classList.contains('is-collapsed')) pin?.click();
    rail.querySelector('#theme-switcher [aria-pressed="true"], #theme-switcher button')?.focus({preventScroll:true});
  });
  const refresh = () => {
    const collapsed = rail.classList.contains('is-collapsed');
    if (pin) {
      pin.title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
      if (document.documentElement.dataset.layout === 'nova') {
        const caption = pin.querySelector('span');
        if (caption) caption.textContent = collapsed ? 'Expand' : 'Collapse';
      }
    }
    rail.querySelectorAll('.nx-nav .sb2-link').forEach(link => {
      const label = link.querySelector('.sb2-text')?.textContent.trim();
      if (!label) return;
      link.setAttribute('aria-label', label);
      if (collapsed) link.title = label;
      else link.removeAttribute('title');
    });
  };
  new MutationObserver(refresh).observe(rail,{attributes:true,attributeFilter:['class']});
  refresh();
  const update = rail.querySelector('#sb2-update-open');
  const state = rail.querySelector('#sb2-version-state');
  if (update && state) {
    const syncUpdateLabel = () => {
      const status = state.textContent.trim();
      const label = status ? `Update Center · ${status}` : 'Update Center';
      update.title = label;
      update.setAttribute('aria-label', label);
    };
    new MutationObserver(syncUpdateLabel).observe(state, {childList:true,subtree:true,characterData:true});
    syncUpdateLabel();
  }
})();
