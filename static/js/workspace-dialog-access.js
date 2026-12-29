/* Explicit integration for custom modal owners. No global click interception,
   no inferred modal state, no changes to native <dialog> or API callbacks. */
(() => {
  'use strict';
  const stack = [];
  const visible = el => !!el?.isConnected && !el.closest('[hidden],[inert],[aria-hidden=true]') &&
    !!el.getClientRects().length && getComputedStyle(el).visibility === 'visible';
  const focusable = el => visible(el) && el.tabIndex >= 0 && !el.matches(':disabled');
  const stops = sheet => Array.from(sheet.querySelectorAll(
    'a[href],button,input:not([type=hidden]),select,textarea,summary,[tabindex],[contenteditable=true]'
  )).filter(focusable);
  const focus = el => { if (visible(el)) { el.focus({preventScroll:true}); return true; } return false; };
  const top = () => stack.at(-1);
  function open(modal, cancel, opener = document.activeElement) {
    if (stack.some(item => item.modal === modal)) return;
    const sheet = modal.matches('[role=dialog]') ? modal.querySelector('.modal-content') || modal :
      modal.querySelector('[role=dialog]') || modal.querySelector('.modal-content') || modal;
    modal.setAttribute('aria-hidden','false');
    sheet.classList.add('wg-managed-dialog');
    const originalTabindex = sheet.getAttribute('tabindex');
    sheet.tabIndex = -1;
    stack.push({modal,sheet,cancel,opener,originalTabindex});
    // Focus the container instead of a destructive action or text field.
    focus(sheet);
  }
  function close(modal) {
    const index = stack.findIndex(item => item.modal === modal);
    if (index < 0) return;
    const wasTop = index === stack.length - 1;
    const {sheet,opener,originalTabindex} = stack.splice(index,1)[0];
    const restore = wasTop && (modal.contains(document.activeElement) ||
      document.activeElement === document.body);
    if (restore) document.activeElement?.blur?.();
    modal.setAttribute('aria-hidden','true');
    sheet.classList.remove('wg-managed-dialog');
    if (originalTabindex === null) sheet.removeAttribute('tabindex');
    else sheet.setAttribute('tabindex',originalTabindex);
    if (restore) {
      const current = top();
      if (current) { if (!current.sheet.contains(opener) || !focus(opener)) focus(current.sheet); }
      else focus(opener);
    }
  }
  document.addEventListener('keydown', event => {
    const current = top();
    if (!current || event.defaultPrevented || event.isComposing || !visible(current.sheet) ||
      document.querySelector('dialog[open]')) return;
    const {sheet,cancel} = current;
    // Do not steal Escape from an open select/popover; its own handler wins.
    if (event.key === 'Escape') {
      if (sheet.querySelector('[aria-expanded=true][aria-haspopup]') ||
          document.activeElement?.matches('select')) return;
      if (typeof cancel === 'function') {event.preventDefault();cancel();}
      return;
    }
    if (event.key !== 'Tab') return;
    const items = stops(sheet);
    const first = items[0], last = items.at(-1), active = document.activeElement;
    if (!first) {event.preventDefault();focus(sheet);return;}
    if (!items.includes(active) || (event.shiftKey ? active === first : active === last)) {
      event.preventDefault();focus(event.shiftKey ? last : first);
    }
  });
  window.WGDialogAccess = {open,close};
})();
