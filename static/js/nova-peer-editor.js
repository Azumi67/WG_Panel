(() => {
  'use strict';
  const root = document.documentElement;
  const enabled = () => root.dataset.layout === 'nova';
  document.querySelectorAll('.nova-form-nav').forEach(nav => {
    const form = nav.closest('form');
    const modal = form.closest('.peerx-form-modal');
    const buttons = Array.from(nav.querySelectorAll('[data-nova-form-jump]'));
    const sections = buttons.map(button => document.getElementById(button.getAttribute('aria-controls')));
    const available = section => section && !section.hidden && getComputedStyle(section).display !== 'none';
    function sync(preferred) {
      if (!enabled()) return;
      buttons.forEach((button, i) => { button.hidden = !available(sections[i]); });
      const current = buttons.findIndex(button => button.getAttribute('aria-current') === 'true' && !button.hidden);
      const next = preferred !== undefined && !buttons[preferred]?.hidden ? preferred : current >= 0 ? current : buttons.findIndex(button => !button.hidden);
      buttons.forEach((button, i) => { if (i === next) button.setAttribute('aria-current','true'); else button.removeAttribute('aria-current'); });
    }
    buttons.forEach((button,i) => button.addEventListener('click', () => {
      if (!enabled() || !available(sections[i])) return;
      sync(i);
      sections[i].focus({preventScroll:true});
      const offset = getComputedStyle(nav).position === 'sticky' && matchMedia('(max-width:760px)').matches ? nav.offsetHeight + 10 : 10;
      const target = sections[i].getBoundingClientRect().top - form.getBoundingClientRect().top + form.scrollTop - offset;
      form.scrollTo({top:Math.max(0,target),behavior:'instant'});
      if (matchMedia('(max-width:760px)').matches) nav.scrollLeft += button.getBoundingClientRect().left - nav.getBoundingClientRect().left - 8;
    }));
    form.addEventListener('focusin',event => {
      const i = sections.findIndex(section => section?.contains(event.target));
      if (i >= 0) sync(i);
    });
    const observer = new MutationObserver(() => sync());
    for (const section of sections) if (section) observer.observe(section,{attributes:true,attributeFilter:['hidden','style','class']});
    observer.observe(modal,{attributes:true,attributeFilter:['aria-hidden','style','class']});
    observer.observe(root,{attributes:true,attributeFilter:['data-layout']});
    sync();
  });
})();
