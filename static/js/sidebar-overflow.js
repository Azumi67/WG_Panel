(() => {
  const sidebar = document.querySelector('.sidebar.sb2');
  const body = sidebar?.querySelector('.sb2-body');
  if (!body) return;

  const hint = document.createElement('button');
  hint.type = 'button';
  hint.className = 'sb2-overflow-hint';
  hint.hidden = true;
  const hintIcon=document.createElementNS('http://www.w3.org/2000/svg','svg');
  hintIcon.setAttribute('viewBox','0 0 24 24');
  hintIcon.setAttribute('aria-hidden','true');
  hintIcon.setAttribute('fill','none');
  hintIcon.setAttribute('stroke','currentColor');
  hintIcon.setAttribute('stroke-width','2');
  hintIcon.setAttribute('stroke-linecap','round');
  hintIcon.setAttribute('stroke-linejoin','round');
  const hintPath=document.createElementNS('http://www.w3.org/2000/svg','path');
  hintIcon.append(hintPath);
  const hintLabel=document.createElement('span');
  hintLabel.className='sb2-overflow-label';
  hint.append(hintLabel,hintIcon);
  body.querySelector('.sb2-bottom')?.before(hint);

  const navs = [...body.querySelectorAll('nav[aria-label="Primary"]')];
  const active = () => navs.find(nav => nav.getClientRects().length && nav.clientHeight);
  const selected = nav => nav?.querySelector('a[aria-current="page"], a.active');
  const mobile = matchMedia('(max-width: 760px)');
  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  let frame = 0;
  let lastSelected = null;
  let lastCollapsed=sidebar.classList.contains("is-collapsed");
  let restored = false;
  let restoredPosition = false;
  const scrollKey = () => 'wg.sidebar.scroll.' + (document.documentElement.dataset.resellerWorkspace==='true' ? 'reseller' : 'panel') + '.' + (document.documentElement.dataset.layout || 'default');
  function saveScroll() {
    if (!restored) return;
    try { sessionStorage.setItem(scrollKey(), JSON.stringify({nav:active()?.scrollTop||0,body:body.scrollTop})); } catch (_) {}
  }
  function restoreScroll() {
    if (restored) return;
    const nav=active(); if (!nav) return;
    try {const value=JSON.parse(sessionStorage.getItem(scrollKey())||'null'); if(value) {restoredPosition=true;nav.scrollTop=Number(value.nav)||0;body.scrollTop=Number(value.body)||0;}} catch (_) {}
    restored=true;
  }

  function update() {
    const nav = active();
    if (!nav) {
      hint.hidden = true;
      return;
    }
    const down = nav.scrollHeight - nav.clientHeight - nav.scrollTop > 3;
    const up = nav.scrollTop > 3;
    hint.hidden = !down && !up;
    hintLabel.textContent = down ? 'More menu items' : 'Back to top';
    hintPath.setAttribute('d',down?'m7 10 5 5 5-5':'m7 14 5-5 5 5');
    hint.title=down?'More navigation items':'Back to top';
    hint.setAttribute('aria-label', down ? 'Scroll to more navigation items' : 'Scroll navigation to the top');
    hint.dataset.direction = down ? 'down' : 'up';
  }

  function reveal() {
    frame = 0;
    const first = !restored;
    restoreScroll();
    const nav = active();
    const link = selected(nav);
    const collapsed=sidebar.classList.contains("is-collapsed");
    const changed = link !== lastSelected || collapsed!==lastCollapsed;
    lastCollapsed=collapsed;
    lastSelected = link;
    if (document.documentElement.dataset.layout === "nova" && ((first && restoredPosition) || (!first && !changed))) {update();return;}
    if (!link || (mobile.matches && !document.body.classList.contains('wg-mobile-menu-open'))) return;
    for (let parent = link.parentElement; parent && parent !== nav; parent = parent.parentElement) {
      if (parent.tagName === 'DETAILS' && !parent.open) parent.open = true;
    }
    update();
    if (document.documentElement.dataset.layout === 'nova' && (mobile.matches || matchMedia('(max-height: 720px)').matches)) {
      const bounds = body.getBoundingClientRect();
      const target = link.getBoundingClientRect();
      if (target.top < bounds.top + 4) body.scrollTop += target.top - bounds.top - 4;
      else if (target.bottom > bounds.bottom - 4) body.scrollTop += target.bottom - bounds.bottom + 4;
      return;
    }
    const bounds = nav.getBoundingClientRect();
    const target = link.getBoundingClientRect();
    const top = bounds.top + nav.clientTop;
    const bottom = top + nav.clientHeight;
    const padding = 4;
    if (target.top < top + padding) {
      nav.scrollTop += target.top - top - padding;
    } else if (target.bottom > bottom - padding) {
      nav.scrollTop += target.bottom - bottom + padding;
    }
    update();
  }

  function scheduleReveal() {
    if (!frame) frame = requestAnimationFrame(reveal);
  }

  hint.onclick = () => {
    const nav = active();
    if (nav) nav.scrollTo({top: hint.dataset.direction === 'down' ? nav.scrollTop + nav.clientHeight * .8 : 0, behavior: reducedMotion.matches ? 'instant' : 'smooth'});
  };

  const observer = new ResizeObserver(update);
  observer.observe(body);
  const selectionObserver = new MutationObserver(() => {
    if (selected(active()) !== lastSelected) scheduleReveal();
  });
  navs.forEach(nav => {
    observer.observe(nav);
    nav.addEventListener('scroll', () => {update();saveScroll();}, {passive: true});
    selectionObserver.observe(nav, {subtree: true, attributes: true, attributeFilter: ['class', 'aria-current']});
  });
  new MutationObserver(scheduleReveal).observe(document.documentElement, {attributes: true, attributeFilter: ['data-design', 'data-layout', 'data-workspace-density']});
  let opened = document.body.classList.contains('wg-mobile-menu-open');
  new MutationObserver(() => {
    const nowOpen = document.body.classList.contains('wg-mobile-menu-open');
    if (nowOpen && !opened) scheduleReveal();
    opened = nowOpen;
  }).observe(document.body, {attributes: true, attributeFilter: ['class']});
  new MutationObserver(scheduleReveal).observe(sidebar,{attributes:true,attributeFilter:['class']});
  window.addEventListener('resize', scheduleReveal, {passive: true});
  window.addEventListener('pageshow', scheduleReveal);
  body.addEventListener('click',event=>{if(event.target.closest('nav a[href]'))saveScroll();},{capture:true});
  window.addEventListener('pagehide',saveScroll);body.addEventListener('scroll',saveScroll,{passive:true});
  update();
  reveal();
})();
