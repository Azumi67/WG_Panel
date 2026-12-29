(() => {
  'use strict';
  window.addEventListener('click', event => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const el = event.target instanceof Element ? event.target.closest('a.sb2-account-logout,a.account-signout') : null;
    if (!el) return;
    const form = document.querySelector('#nova-logout-dialog form');
    if (!form) return;
    const target = new URL(form.action, location.href);
    if (target.origin !== location.origin) return;
    target.searchParams.set('view','nova');
    event.preventDefault(); event.stopImmediatePropagation(); location.assign(target.href);
  }, true);
})();
