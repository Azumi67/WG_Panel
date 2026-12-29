(() => {
  'use strict';
  const root=document.documentElement;
  function choose(value, fromUser = true) {
    const locked = root.dataset.designLock === 'modern';
    if (root.hasAttribute('data-reseller-workspace') && value === 'legacy') value = 'nova';
    const layout = locked ? 'modern' : ['modern', 'legacy', 'nova'].includes(value) ? value : 'nova';
    const design = layout === 'legacy' ? 'legacy' : 'modern';
    const previous = root.dataset.layout;
    root.dataset.layout = layout;
    root.dataset.design = design;
    if (!locked) {
      document.cookie = `wg-nova-default-v2=1; Path=/; Max-Age=31536000; SameSite=Lax${location.protocol === 'https:' ? '; Secure' : ''}`;
      try { localStorage.setItem('wg-design', layout); } catch (_) {}
      document.cookie = `wg-design=${layout}; Path=/; Max-Age=31536000; SameSite=Lax${location.protocol === 'https:' ? '; Secure' : ''}`;
    }
    document.querySelectorAll('[data-design-choice]').forEach(button => {
      button.setAttribute('aria-pressed', String(button.dataset.designChoice === layout));
    });
    if (fromUser && previous !== layout) {
      const url = new URL(location.href);
      url.searchParams.set('design', layout);
      if (previous === 'nova' || layout === 'nova' || document.body.dataset.page === 'index') {
        location.assign(url.href);
        return;
      }
      history.replaceState(history.state, '', url);
    }
    if (document.body.dataset.page === 'index' && root.dataset.renderDesign !== design) {
      const url = new URL(location.href);
      url.searchParams.set('design', layout);
      location.replace(url.href);
      return;
    }
    window.dispatchEvent(new Event('wg-design-change'));
    window.dispatchEvent(new Event('resize'));
  }
  document.querySelectorAll('[data-design-choice]').forEach(button =>
    button.addEventListener('click', () => choose(button.dataset.designChoice)));
  window.addEventListener('storage', event => { if (event.key === 'wg-design') choose(event.newValue); });
  choose(root.dataset.layout || root.dataset.design, false);
  const dialog=document.getElementById('nx-command'), input=document.getElementById('nx-command-input'), results=document.getElementById('nx-command-results');
  if(dialog&&input&&results){
    const entries=[...document.querySelectorAll('.nx-nav a, .wg-workspace-tools a')].map(a=>({name:a.textContent.trim(),href:a.getAttribute('href')})).filter((a,i,all)=>all.findIndex(x=>x.href===a.href)===i);
    const render=()=>{results.replaceChildren();const q=input.value.toLowerCase().trim();entries.filter(e=>e.name.toLowerCase().includes(q)).forEach(e=>{const a=document.createElement('a');a.href=e.href;a.textContent=e.name;results.appendChild(a);});document.getElementById('nx-command-empty').hidden=!!results.children.length;};
    let anchor=null;
    const position=()=>{if(!dialog.open)return;const r=anchor?.getBoundingClientRect();const w=dialog.offsetWidth;const h=dialog.offsetHeight;const visible=r&&r.width&&r.height;const x=visible?r.right-w:(innerWidth-w)/2;const y=visible?r.bottom+8:16;dialog.style.setProperty('--search-x',Math.max(12,Math.min(x,innerWidth-w-12))+'px');dialog.style.setProperty('--search-y',Math.max(12,Math.min(y,innerHeight-h-12))+'px');};
    const open=(event)=>{if(dialog.open)return;anchor=(event?.currentTarget instanceof HTMLElement ? event.currentTarget : null)||[...document.querySelectorAll('[data-nx-search]')].find(b=>b.getBoundingClientRect().width);input.value='';render();dialog.show();position();input.focus({preventScroll:true});};
    document.addEventListener('pointerdown',e=>{if(dialog.open&&!dialog.contains(e.target)&&!e.target.closest('[data-nx-search]'))dialog.close();});document.addEventListener('keydown',e=>{if(dialog.open&&e.key==='Escape'){dialog.close();anchor?.focus();}});window.addEventListener('resize',position);window.addEventListener('scroll',position,true);
    document.querySelectorAll('[data-nx-search]').forEach(b=>b.addEventListener('click',open));
    input.addEventListener('input',()=>{render();position();});input.addEventListener('keydown',e=>{if(e.key==='Enter'){const first=results.querySelector('a');if(first)first.click();}});
    document.querySelector('[data-nx-search-close]')?.addEventListener('click',()=>dialog.close());
    dialog.addEventListener('click',e=>{if(e.target===dialog){const r=dialog.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)dialog.close();}});
    document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&['modern','nova'].includes(root.dataset.design)){e.preventDefault();dialog.open?dialog.close():open();}});
  }
  document.addEventListener('DOMContentLoaded',()=>{
    if(root.dataset.design==='modern'&&document.body.dataset.page==='settings_page'){const connection=document.getElementById('tg-acc-token');if(connection)connection.open=true;}
    if(document.body.dataset.page==='users'&&new URLSearchParams(location.search).get('create')==='1')setTimeout(()=>document.getElementById('create-peer-btn')?.click(),0);
  });
})();
