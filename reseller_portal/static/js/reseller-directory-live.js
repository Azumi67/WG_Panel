(() => {
  'use strict';
  const root = document.querySelector('.nova-partner[data-desk-tab="accounts"]');
  const directory = root?.querySelector('[data-rp-directory-snapshot]');
  const list = directory?.querySelector('.rp-record-list');
  const sync = directory?.querySelector('[data-rp-directory-sync]');
  const label = sync?.querySelector('[data-rp-sync-label]');
  const health = root?.querySelector('[data-rp-directory-health]');
  if (!root || !directory || !list || !sync || !label || !health) return;
  const nova = () => document.documentElement.dataset.layout === 'nova';
  window.rpDirectoryLiveActive = nova;
  let running = false, lastInteraction = 0, epoch = 0, lastCheck = null;
  const touch = () => { lastInteraction = performance.now(); epoch++; };
  for (const event of ['click','input','change','submit']) root.addEventListener(event, touch, true);
  document.addEventListener('scroll', touch, {capture:true, passive:true});
  function busy() {
    return document.hidden || !nova() || !!document.querySelector('dialog[open]') ||
      !!root.querySelector('input:focus,select:focus,textarea:focus,[contenteditable]:focus,.np-inspector:focus-within,.rp-page-controls:focus-within') ||
      performance.now() - lastInteraction < 450;
  }
  function state(text, detail, kind='ready') {
    if (label.textContent !== text) label.textContent = text;
    sync.dataset.state = kind;
    sync.title = detail + (lastCheck ? ' · Last checked '+lastCheck.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}) : '');
  }
  function text(node,value) { if (node && node.textContent !== value) node.textContent = value; }
  const rows = el => [...el.querySelectorAll(':scope > .rp-account[data-np-id]')];
  const identity = el => rows(el).map(n=>n.dataset.npId).join(',');
  const fields = ['.rp-record-person h2','.rp-record-person small','.rp-record-usage strong','.rp-record-usage progress','.rp-record-stat','.rp-record-expiry'];
  function updateRow(current, next) {
    let changed = false;
    for (const [key,value] of Object.entries(next.dataset)) if (key.startsWith('np') && current.dataset[key] !== value) { current.dataset[key]=value; changed=true; }
    // Leave the avatar, inspector button and Manage button mounted. Only update server-owned data.
    for (const selector of fields) {
      const a = [...current.querySelectorAll(selector)], b = [...next.querySelectorAll(selector)];
      for (let i=0;i<a.length && i<b.length;i++) {
        if (selector.endsWith('progress')) {
          for (const attr of ['value','max']) if (a[i].getAttribute(attr)!==b[i].getAttribute(attr)) { a[i].setAttribute(attr,b[i].getAttribute(attr)); changed=true; }
        } else if (selector==='.rp-record-expiry' && a[i].querySelector('time')?.dateTime && a[i].querySelector('time')?.dateTime===b[i].querySelector('time')?.dateTime) {
          const time=a[i].querySelector('time'), display=window.rpHumanDate?.(time.dateTime)||b[i].querySelector('time').textContent;
          if(time.textContent!==display){time.textContent=display;changed=true;}
        } else if (a[i].innerHTML!==b[i].innerHTML) { a[i].replaceChildren(...b[i].cloneNode(true).childNodes); changed=true; }
      }
    }
    const inspect = current.querySelector('[data-np-inspect]'), freshInspect = next.querySelector('[data-np-inspect]');
    if (inspect && freshInspect && inspect.getAttribute('aria-label') !== freshInspect.getAttribute('aria-label')) inspect.setAttribute('aria-label',freshInspect.getAttribute('aria-label'));
    if (changed) document.getElementById('account-'+current.dataset.npId)?.remove(); // Closed cached account form is no longer authoritative.
    return changed;
  }
  function renderHealth(data) {
    for (const node of health.querySelectorAll('[data-rp-health]')) {
      window.NovaWorkerStatus.render(node, data?.[node.dataset.rpHealth]);
    }
  }
  function applySnapshot(next, manual) {
    const newList=next.querySelector('.rp-record-list'), oldPager=directory.querySelector('.rp-pagination'), newPager=next.querySelector('.rp-pagination');
    if (!newList || !oldPager || !newPager || !/^\d+$/.test(next.dataset.matching||'')) throw Error('Invalid directory response');
    const structural=identity(list)!==identity(newList) || directory.dataset.page!==next.dataset.page;
    if (structural && !manual) return false; // Do not insert, remove or reorder rows while the administrator is reading.
    const anchor = rows(list).find(n=>{const r=n.getBoundingClientRect();return r.bottom>0&&r.top<innerHeight;}) || directory;
    const anchorId=anchor.dataset.npId, top=anchor.getBoundingClientRect().top;
    const scroll=[];
    for(let p=directory.parentElement;p;p=p.parentElement) if(p.scrollHeight>p.clientHeight&&/(auto|scroll)/.test(getComputedStyle(p).overflowY))scroll.push([p,p.scrollTop,p.scrollLeft]);
    const x=window.scrollX,y=window.scrollY;
    const existing=new Map(rows(list).map(n=>[n.dataset.npId,n]));
    let changed=false;
    if (structural) {
      const freshRows=rows(newList);
      for(const row of freshRows){ const old=existing.get(row.dataset.npId); if(old)updateRow(old,row); }
      const wanted=new Set(freshRows.map(n=>n.dataset.npId));
      for(const id of existing.keys())if(!wanted.has(id))document.getElementById('account-'+id)?.remove();
      list.replaceChildren(...(freshRows.length?freshRows.map(n=>existing.get(n.dataset.npId)||n):[...newList.childNodes]));changed=true;
    } else {
      for (const row of rows(newList)) changed=updateRow(existing.get(row.dataset.npId),row)||changed;
      if (!existing.size && list.textContent.trim()!==newList.textContent.trim()) { list.replaceChildren(...newList.childNodes);changed=true; }
    }
    for(const key of ['accountCount','pendingCount','matching','page','pageSize'])directory.dataset[key]=next.dataset[key];
    for(const node of root.querySelectorAll('[data-rp-live-count]'))text(node,node.dataset.rpLiveCount==='accounts'?next.dataset.accountCount:next.dataset.pendingCount);
    text(directory.querySelector('[data-rp-live-matching]'),next.dataset.matching+' matching');
    const count=root.querySelector('.rp-search-count');if(count)text(count,next.dataset.matching+(root.querySelector('.rp-searchbar [name=q]')?.defaultValue||new URL(location.href).searchParams.get('status')?' results':' resellers'));
    if(oldPager.innerHTML!==newPager.innerHTML){oldPager.replaceWith(newPager);changed=true;}
    if(changed)window.rpRefreshDates?.();
    // Preserve scroll in nested panel containers as well as ordinary window scrolling.
    for(const [el,sy,sx] of scroll){if(el.scrollTop!==sy)el.scrollTop=sy;if(el.scrollLeft!==sx)el.scrollLeft=sx;}
    if(window.scrollX!==x||window.scrollY!==y)window.scrollTo({left:x,top:y,behavior:'instant'});
    const sameAnchor=anchorId?rows(list).find(n=>n.dataset.npId===anchorId):directory;
    if(sameAnchor){const delta=sameAnchor.getBoundingClientRect().top-top;if(Math.abs(delta)>1){const el=scroll[0]?.[0];if(el)el.scrollTop+=delta;else window.scrollBy({top:delta,behavior:'instant'});}}
    return true;
  }
  async function refresh(manual=false) {
    if (running || !nova() || document.hidden || document.querySelector('dialog[open]') || (!manual && busy())) return;
    running=true;sync.setAttribute('aria-busy','true');const ticket=epoch;
    if(manual)state('Checking…','Checking current directory','checking');
    const controller=new AbortController(), timer=setTimeout(()=>controller.abort(),12000);
    try {
      const url=new URL(location.href);url.searchParams.set('tab','accounts');url.searchParams.set('_directory_snapshot','1');
      const options={credentials:'same-origin',cache:'no-store',signal:controller.signal};
      const [result,healthResult]=await Promise.allSettled([fetch(url,options).then(async r=>{if(!r.ok||r.redirected)throw Error('Directory unavailable');const doc=new DOMParser().parseFromString(await r.text(),'text/html');const next=doc.querySelector('[data-rp-directory-snapshot="1"]');if(!next)throw Error('Directory response unavailable');return next;}),fetch(health.dataset.rpHealthUrl,options).then(r=>{if(!r.ok||r.redirected)throw Error('Health unavailable');return r.json();})]);
      if (ticket!==epoch || document.hidden || !nova() || document.querySelector('dialog[open]') || (!manual&&busy())) {if(manual)state('Live','Waiting until the page is idle');return;}
      renderHealth(healthResult.status==='fulfilled' ? healthResult.value : null);
      if(result.status!=='fulfilled')throw result.reason;
      const applied=applySnapshot(result.value,manual);
      lastCheck=new Date();
      if(!applied)state('Changes ready','Click to update the directory without reloading','pending');
      else if(healthResult.status!=='fulfilled')state('Check status','Directory updated; worker health could not be checked','error');
      else state('Live','Directory up to date');
    } catch (_) {state('Check failed','Last displayed data retained. Click to try again.','error');}
    finally{clearTimeout(timer);running=false;sync.removeAttribute('aria-busy');}
  }
  sync.hidden=false;
  sync.addEventListener('click',()=>refresh(true));
  setInterval(()=>refresh(),45000);
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
})();
