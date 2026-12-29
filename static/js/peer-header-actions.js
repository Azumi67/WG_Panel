(() => {
  const shortcuts = [...document.querySelectorAll('[data-peer-shortcut]')];
  function available(button) {
    const target = document.getElementById(button.dataset.peerShortcut);
    return target && !target.disabled && !target.hidden && target.getClientRects().length > 0 && getComputedStyle(target).visibility !== 'hidden';
  }
  function sync() { shortcuts.forEach(button => { button.disabled = !available(button); }); }
  shortcuts.forEach(button => {
    button.addEventListener('click', () => { if (available(button)) document.getElementById(button.dataset.peerShortcut).click(); });
  });
  const actions = document.querySelector('.peer-page-actions');
  if (actions) new MutationObserver(sync).observe(actions, {subtree:true, childList:true, attributes:true, attributeFilter:['disabled','hidden','style','class','aria-disabled']});
  sync(); window.addEventListener('resize',sync);
})();
