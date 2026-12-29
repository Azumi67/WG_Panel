(() => {
  'use strict';
  const root = document.getElementById('panel-notifications');
  if (!root) return;
  const desktop = root.parentNode, anchor = root.nextSibling;
  const mobile = document.getElementById('wg-mobile-topbar');
  const media = matchMedia('(max-width:760px)'), bell = root.querySelector('button'), menu = root.querySelector('section');
  const badge = root.querySelector('[data-review-count]'), list = menu.querySelector('[data-inbox-list]');
  const filters = menu.querySelector('[data-inbox-filters]'), unreadOnly = menu.querySelector('[data-inbox-unread]');
  const status = menu.querySelector('[data-inbox-status]'), refresh = menu.querySelector('[data-alert-refresh]');
  const markVisible = menu.querySelector('[data-inbox-mark]');
  const paths = {purchase:'/resellers/api/purchase-alerts', security:'/resellers/api/security-alerts', health:'/resellers/api/health-alert-reads'};
  const categories = {all:'All',shield:'Security',team:'Team',billing:'Billing',system:'System',bots:'Bots'};
  const sources = {purchase:[],security:[],health:[]};
  let category = 'all', purchaseUnread = 0, purchaseTotal = 0, healthLoaded = 0, initialized = false;
  const heldUnread = new Set(), autoFailed = new Set(), visibleSince = new Map();
  let autoTimer = 0;
  let busy = false, queued = false, forceQueued = false, marking = false, previousRender = '', errors = [];
  function place() {
    const destination = media.matches && mobile ? mobile : desktop;
    // Keep one live inbox in the header across layout changes; never move it into the sidebar.
    if (root.parentNode !== destination) {
      if (destination === desktop) desktop.insertBefore(root, anchor);
      else destination.append(root);
    }
    const extra = document.getElementById('sc137-open');
    if (extra && root.parentNode && extra.nextSibling !== root) root.parentNode.insertBefore(extra,root);
  }
  media.addEventListener('change',place);
  new MutationObserver(place).observe(document.documentElement,{attributes:true,attributeFilter:['data-design']}); place();
  async function api(path, body) {
    const controller = new AbortController(), timer = setTimeout(() => controller.abort(),11000);
    const headers = {'X-Panel-Viewer':root.dataset.admin};
    const options = {credentials:'same-origin',cache:'no-store',signal:controller.signal,headers};
    if (body) {options.method='POST';headers['Content-Type']='application/json';headers['X-CSRFToken']=root.dataset.csrf;options.body=JSON.stringify(body);}
    try {const response=await fetch(path,options);if(!response.ok)throw Error('Request failed');return await response.json();}
    finally {clearTimeout(timer);}
  }
  const all = () => Object.values(sources).flat();
  const count = kind => kind==='billing' ? purchaseUnread : all().filter(x=>x.unread && x.category===kind).length;
  const total = () => purchaseUnread + sources.security.filter(x=>x.unread).length + sources.health.filter(x=>x.unread).length;
  const displayCount = n => n>99?'99+':String(n);
  function safeHref(href) {return typeof href==='string' && /^\/(?![\/\\])/.test(href) ? href : '/logs';}
  function updateCounts() {
    const n=total();badge.hidden=!n;badge.textContent=displayCount(n);
    bell.setAttribute('aria-label',n?'Notifications, '+n+' unread':'Notifications');
    for(const button of filters.querySelectorAll('button')) {
      const key=button.dataset.category, unread=key==='all'?n:count(key);
      button.textContent=categories[key]+(unread?' · '+displayCount(unread):'');
      button.setAttribute('aria-pressed',String(category===key));
    }
    for (const kind of ['team','shield']) {
      for (const shortcut of document.querySelectorAll('[data-inbox-shortcut="'+kind+'"]')) {
        const num=count(kind); shortcut.hidden=!num;shortcut.textContent=displayCount(num);
        shortcut.setAttribute('aria-label','Open '+categories[kind]+' notifications, '+num+' unread');
      }
      for (const summary of document.querySelectorAll('[data-inbox-summary="'+kind+'"]')) {
        summary.textContent=initialized ? count(kind)+' unread '+categories[kind].toLowerCase()+' alerts' : 'Checking alerts…';
      }
    }
  }
  for (const [key,label] of Object.entries(categories)) {
    const b=document.createElement('button'); b.type='button';b.dataset.category=key;b.textContent=label;b.setAttribute('aria-pressed',String(key==='all'));
    b.addEventListener('click',()=>{category=key;render();});filters.append(b);
  }
  function selected() {return all().filter(x=>(category==='all'||x.category===category)&&(!unreadOnly.checked||x.unread));}
  function text(tag,value,cls) {const el=document.createElement(tag);el.textContent=value;if(cls)el.className=cls;return el;}
  function render() {
    updateCounts();if(menu.hidden)return;
    const items=selected();
    const signature=JSON.stringify([items,category,unreadOnly.checked,errors,initialized,purchaseTotal,purchaseUnread]);
    if(signature===previousRender)return;previousRender=signature;
    const focused=document.activeElement?.closest('[data-inbox-key]')?.dataset.inboxKey;
    const scroll=list.scrollTop;
    const rows=items.map(item=>{
      const row=document.createElement('article');row.className='panel-alert-item'+(item.unread?' unread':'');row.dataset.inboxKey=item.key;
      const header=document.createElement('div');header.className='panel-inbox-meta';header.append(text('span',categories[item.category],'panel-inbox-category'),text('span',item.unread?'Unread':'Read','panel-alert-state'));
      const glyph=text('span','','ns-inbox-glyph');glyph.dataset.glyph=item.category;glyph.setAttribute('aria-hidden','true');row.prepend(glyph);row.append(header,text('b',item.title));
      if(item.description)row.append(text('p',item.description));
      if(item.at){const date=new Date(item.at);if(!Number.isNaN(date.valueOf())){const time=text('time',date.toLocaleString());time.dateTime=date.toISOString();row.append(time);}}
      const actions=document.createElement('div');actions.className='panel-inbox-actions';
      const open=text('a','Open '+(item.category==='shield'?'Shield':item.category==='team'?'Team':'details'));open.href=safeHref(item.href);
      open.addEventListener('click',async e=>{if(e.ctrlKey||e.metaKey||e.shiftKey||e.altKey||!item.unread)return;e.preventDefault();if(await acknowledge([item]))location.assign(open.href);});
      actions.append(open);
      const read=text('button',item.unread?'Mark read':'Mark unread');read.type='button';read.dataset.readToggle='';read.setAttribute('aria-pressed',String(item.unread));read.addEventListener('click',async()=>{if(busy||marking){status.textContent='Refreshing notifications. Please retry in a moment.';return;}const restore=!item.unread;if(restore)heldUnread.add(item.key);else heldUnread.delete(item.key);if(!await acknowledge([item],restore)&&restore)heldUnread.delete(item.key);});actions.append(read);
      row.append(actions);return row;
    });
    if(!rows.length)rows.push(text('p',initialized?'No '+(unreadOnly.checked?'unread ':'')+'notifications in this view.':'Loading notifications…','panel-inbox-empty'));
    if((category==='all'||category==='billing')&&purchaseTotal>sources.purchase.length){const more=text('a','More pending payments in the review queue');more.href=menu.querySelector('[data-inbox-purchase-link]').href;more.className='panel-inbox-more';rows.push(more);}
    list.replaceChildren(...rows);list.scrollTop=scroll;
    if(focused){const row=rows.find(x=>x.dataset?.inboxKey===focused);row?.querySelector('button,a')?.focus({preventScroll:true});}
    status.textContent=errors.length?'Could not refresh '+errors.join(', ')+'. Existing counts are retained.':'';
    markVisible.disabled=busy||marking||!items.some(x=>x.unread);
    scheduleVisible();
  }
  async function fetchPurchases() {
    const detailed=!menu.hidden;
    const data=await api(paths.purchase+(detailed?'':'?summary=1'));
    purchaseUnread=Number(data.unread)||0;purchaseTotal=Number(data.count)||0;
    if(detailed)sources.purchase=(data.items||[]).map(x=>({key:'purchase:'+x.kind+':'+x.id,source:'purchase',category:'billing',id:x.id,kind:x.kind,title:(x.kind==='commerce'?'Request #':'Order #')+x.id+' · '+x.plan,description:x.amount,href:x.href,unread:!(x.kind==='commerce'?(data.commerce_read||[]):(data.read||[])).includes(x.id)}));
    if(data.href)menu.querySelector('[data-inbox-purchase-link]').href=safeHref(data.href);
  }
  async function fetchSecurity() {
    const data=await api(paths.security);
    sources.security=(data.items||[]).map(x=>({key:x.id,source:'security',category:x.kind==='team'?'team':'shield',id:x.id,title:x.title,at:x.at,href:x.href||(x.kind==='team'?'/resellers/staff':'/shield'),unread:!!x.unread}));
  }
  async function fetchHealth(force) {
    if(!force && Date.now()-healthLoaded<120000)return;
    const [data,seen]=await Promise.all([api('/api/health-center'),api(paths.health)]);
    sources.health=(data.items||[]).filter(x=>x.state!=='healthy').map(x=>({key:'health:'+x.id,source:'health',category:x.id==='telegram'?'bots':'system',id:x.id,title:x.label,description:x.summary,href:x.href,signature:x.state+' '+x.summary,unread:seen[x.id]!==x.state+' '+x.summary}));
    const recovered=Object.fromEntries((data.items||[]).filter(x=>x.state==='healthy'&&seen[x.id]).map(x=>[x.id,null]));
    if(Object.keys(recovered).length)await api(paths.health,recovered);
    healthLoaded=Date.now();
  }
  async function load(force=false) {
    if(document.hidden)return;
    if(busy||marking){queued=true;forceQueued||=force;return;}
    busy=true;refresh.disabled=true;markVisible.disabled=true;
    try {
      const results=await Promise.allSettled([fetchPurchases(),fetchSecurity(),fetchHealth(force)]);
      errors=results.flatMap((r,i)=>r.status==='rejected'?[['billing','security','health'][i]]:[]);initialized=true;
    } finally {busy=false;refresh.disabled=false;render();markVisible.disabled=marking||!selected().some(x=>x.unread);scheduleVisible();drain();}
  }
  function drain(){if(queued&&!busy&&!marking){const f=forceQueued;queued=false;forceQueued=false;load(f);}}
  async function acknowledge(items, makeUnread=false, automatic=false) {
    if(busy||marking){status.textContent="Refreshing notifications. Please retry in a moment.";return false;}
    const keys=new Set(items.map(x=>x.key));
    const unread=all().filter(x=>keys.has(x.key)&&x.unread!==makeUnread);if(!unread.length)return true;
    marking=true;markVisible.disabled=true;refresh.disabled=true;
    const groups=['security','purchase','health'];let ok=true;
    try {
      for(const source of groups){
        const rows=unread.filter(x=>x.source===source);if(!rows.length)continue;
        try {
          if(source==='security')await api(paths.security,{ids:rows.map(x=>x.id),unread:makeUnread});
          else if(source==='purchase'){const result=await api(paths.purchase,{ids:rows.filter(x=>x.kind!=='commerce').map(x=>x.id),commerce_ids:rows.filter(x=>x.kind==='commerce').map(x=>x.id),unread:makeUnread});purchaseUnread=Number(result.unread)||0;}
          else await api(paths.health,Object.fromEntries(rows.map(x=>[x.id,makeUnread?null:x.signature])));
          rows.forEach(x=>x.unread=makeUnread);
        }catch(_){ok=false;if(automatic)rows.forEach(x=>autoFailed.add(x.key));}
      }
    }finally{marking=false;refresh.disabled=false;render();markVisible.disabled=!selected().some(x=>x.unread);status.textContent=!ok?'Some notifications could not be marked read. Please retry.':errors.length?'Could not refresh '+errors.join(', ')+'. Existing counts are retained.':'';drain();}
    return ok;
  }
  // Only substantially visible rows are acknowledged, after a short dwell.
  // A manually restored unread state survives until the drawer is closed.
  function scheduleVisible(){
    clearTimeout(autoTimer);if(menu.hidden||document.hidden)return;
    autoTimer=setTimeout(checkVisible,200);
  }
  function checkVisible(){
    if(menu.hidden||document.hidden)return;
    if(busy||marking){scheduleVisible();return;}
    const bounds=list.getBoundingClientRect(), drawer=menu.getBoundingClientRect(), clip={top:Math.max(bounds.top,drawer.top),bottom:Math.min(bounds.bottom,drawer.bottom),height:Math.min(bounds.bottom,drawer.bottom)-Math.max(bounds.top,drawer.top)}, now=Date.now(), visible=new Set(), ready=[];
    if(clip.height<=0)return;
    for(const row of list.querySelectorAll('.panel-alert-item.unread')){
      const key=row.dataset.inboxKey;if(heldUnread.has(key)||autoFailed.has(key))continue;
      const r=row.getBoundingClientRect(), height=Math.min(r.bottom,clip.bottom,innerHeight)-Math.max(r.top,clip.top,0);
      if(height<Math.min(r.height,clip.height)*.6||r.width<=0)continue;
      visible.add(key);if(!visibleSince.has(key))visibleSince.set(key,now);
      if(now-visibleSince.get(key)>=650)ready.push(...all().filter(x=>x.key===key&&x.unread));
    }
    for(const key of visibleSince.keys())if(!visible.has(key))visibleSince.delete(key);
    if(ready.length)acknowledge(ready,false,true).finally(scheduleVisible);else if(visible.size)scheduleVisible();
  }
  list.addEventListener('scroll',scheduleVisible,{passive:true});menu.addEventListener('scroll',scheduleVisible,{passive:true});
  window.addEventListener('resize',scheduleVisible,{passive:true});
  function open(kind='all') {if(menu.hidden){heldUnread.clear();autoFailed.clear();visibleSince.clear();}category=kind;menu.hidden=false;bell.setAttribute('aria-expanded','true');previousRender='';render();load();}
  function close(){clearTimeout(autoTimer);visibleSince.clear();menu.hidden=true;bell.setAttribute('aria-expanded','false');}
  bell.addEventListener('click',()=>menu.hidden?open():close());
  unreadOnly.addEventListener('change',render);refresh.addEventListener('click',()=>load(true));
  markVisible.addEventListener('click',()=>acknowledge(selected()));
  document.addEventListener('click',e=>{
    const trigger=e.target.closest('[data-inbox-shortcut],[data-inbox-open]');
    if(trigger){e.preventDefault();open(trigger.dataset.inboxShortcut||trigger.dataset.inboxOpen);return;}
    if(!e.composedPath().includes(root)&&!menu.hidden)close();
  });
  document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!menu.hidden){close();bell.focus();}});
  document.addEventListener('purchase-reviewed',()=>load());
  document.addEventListener('visibilitychange',()=>{visibleSince.clear();if(!document.hidden){load();scheduleVisible();}else clearTimeout(autoTimer);});
  load();setInterval(()=>load(),15000);
})();
