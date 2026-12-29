(() => {
 const run = () => {
 if (!document.querySelector('#set-panels')) return;
 const nova = () => document.documentElement.dataset.layout === 'nova';
 const el = (tag, text, cls) => {const n=document.createElement(tag); n.textContent=text; if(cls)n.className=cls; if(tag==='button')n.type='button'; return n;};
 const svg = (name) => {const n=document.createElementNS('http://www.w3.org/2000/svg','svg');n.setAttribute('viewBox','0 0 24 24');n.setAttribute('aria-hidden','true');const p=document.createElementNS(n.namespaceURI,'path');p.setAttribute('d',({shield:'M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6z M8 12l3 3 5-6',speed:'M4 18a9 9 0 1 1 16 0 M12 15l5-6',network:'M9 3h6v6H9z M12 9v4 M5 17v-4h14v4 M2 17h6v5H2z M16 17h6v5h-6z',team:'M9 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM3 20v-3a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v3M16 5a3 3 0 0 1 0 6m2 2a4 4 0 0 1 3 4v3',customer:'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM4 21v-2a6 6 0 0 1 6-5h4a6 6 0 0 1 6 5v2',send:'M3 10 21 3l-6 18-4-8z M11 13 21 3'})[name]);n.append(p);return n;};
 for(const [selector,name] of [['.sec-card--policy-compact .sec-card__icon','shield'],['.ac-speed .ac-symbol','speed'],['.iface-console__title-icon','network'],['#card-telegram .nv-tg-delivery-icon','send']]) {const host=document.querySelector(selector);if(host){const art=svg(name);art.classList.add('nv-refine-svg');host.append(art);host.classList.add('nv-refine-icon');}}
 const refreshers=[];
 const speed=document.querySelector('.ac-speed');
 if(speed){
   const directories=[...speed.querySelectorAll('[data-qos-directory]')], names={interface:'Interfaces',account:'Resellers',customer:'Customers'};
   const nav=el('nav','','nv-qos-nav');nav.setAttribute('aria-label','Speed limit directories');
   const key='wg.nova.qos.directory';let selected=new URLSearchParams(location.search).get('qos_view');
   try{selected=selected||sessionStorage.getItem(key);}catch(_){}
   if(!directories.some(s=>s.dataset.qosDirectory===selected))selected=directories[0]?.dataset.qosDirectory;
   const buttons=directories.map(section=>{
     const id=section.dataset.qosDirectory,b=el('button',names[id],'nv-qos-directory-button');b.prepend(svg({interface:'network',account:'team',customer:'customer'}[id]));b.setAttribute('aria-controls','nv-qos-directory-'+id);section.id='nv-qos-directory-'+id;
     const counter=section.querySelector('h3 .ac-tag');if(counter)b.append(el('span',counter.textContent.trim(),'nv-qos-count'));
     b.onclick=()=>{selected=id;try{sessionStorage.setItem(key,id);}catch(_){}renderDirectory();};
     section.querySelectorAll('.ac-qos-page a').forEach(a=>{try{const url=new URL(a.href,location.href);url.searchParams.set('qos_view',id);a.href=url.href;}catch(_){}});
     nav.append(b);return b;
   });
   speed.querySelector('.ac-band')?.append(nav);
   function renderDirectory(){nav.hidden=!nova();directories.forEach((section,i)=>{const active=section.dataset.qosDirectory===selected;section.classList.toggle('nv-qos-directory-inactive',nova()&&!active);buttons[i].setAttribute('aria-pressed',String(active));});}
   refreshers.push(renderDirectory);
 }

 for(const section of document.querySelectorAll('[data-qos-directory]:not([data-qos-server])')) {
 const rows=[...section.querySelectorAll('[data-qos-row]')]; if(!rows.length)continue;
 const bar=el('div','','nv-refine-toolbar');const search=el('input','','input');search.type='search';search.placeholder='Search '+(section.dataset.qosDirectory==='interface'?'interfaces':'resellers');search.setAttribute('aria-label',search.placeholder);
 const filter=el('select','','input');filter.setAttribute('aria-label','Filter speed limits');for(const [v,t] of [['all','All policies'],['1','Limited'],['0','No cap']])filter.add(new Option(t,v));
 const size=el('select','','input');size.setAttribute('aria-label','Rows per page');for(const v of [10,25,50])size.add(new Option(v+' / page',v));bar.append(search,filter,size);section.querySelector('.ac-label').before(bar);
 const foot=el('div','','nv-refine-toolbar');const count=el('span','','ac-muted');count.setAttribute('aria-live','polite');const prev=el('button','Previous','ac-btn'),next=el('button','Next','ac-btn');foot.append(count,prev,next);section.append(foot);let page=0;
 function render(){const active=nova();bar.hidden=foot.hidden=!active;const matches=rows.filter(r=>r.querySelector('strong').textContent.toLowerCase().includes(search.value.trim().toLowerCase())&&(filter.value==='all'||r.dataset.limited===filter.value));const n=Number(size.value);page=Math.max(0,Math.min(page,Math.ceil(matches.length/n)-1));const shown=new Set(matches.slice(page*n,(page+1)*n));for(const r of rows)r.hidden=active&&!shown.has(r);count.textContent=matches.length?`${page*n+1}–${Math.min((page+1)*n,matches.length)} of ${matches.length}`:'No matching policies';prev.disabled=page===0;next.disabled=(page+1)*n>=matches.length;}
 for(const c of [search,filter,size])c.addEventListener(c===search?'input':'change',()=>{page=0;render();});prev.onclick=()=>{page--;render();};next.onclick=()=>{page++;render();};refreshers.push(render);
 }
 const modal=document.querySelector('#sec-advanced-modal .sec-modal-body');if(modal){const nav=el('nav','','nv-refine-toolbar nv-advanced-nav');nav.setAttribute('aria-label','Advanced security sections');const sections=[...modal.querySelectorAll(':scope > .sec-advanced-section')];for(const [i,label] of ['Policy','Login guard','Firewall','Deny list','Temporary allow','Alerts'].entries()){if(!sections[i])continue;const b=el('button',label,'btn secondary sm');b.onclick=()=>sections[i].scrollIntoView({block:'start'});nav.append(b);}modal.before(nav);}
 document.querySelectorAll('[data-nv-jump]').forEach(b=>b.onclick=()=>{document.getElementById('sec-advanced-trigger')?.click();setTimeout(()=>document.getElementById(b.dataset.nvJump)?.scrollIntoView({block:'center'}),150);});
 const badge=document.getElementById('iface-status');function runtime(){if(!badge)return;const state=badge.textContent.trim();for(const [id,hide] of [['iface-up',state==='Up'],['iface-down',state==='Down']]){const b=document.getElementById(id);if(b)b.classList.toggle('nv-runtime-hidden',hide);}}if(badge){new MutationObserver(runtime).observe(badge,{childList:true,subtree:true,characterData:true});runtime();}
 const token=document.getElementById('tg-chip-token'),health=document.getElementById('tg-chip-bot');function bot(){if(!token||!health)return;const missing=token.textContent.trim()==='Missing'; const strip=token.closest('.tg-status-strip'); if(strip)strip.classList.toggle('nv-unconfigured',missing && health.textContent.trim()!=='Online');}if(token&&health){const observer=new MutationObserver(bot); for(const target of [token,health])observer.observe(target,{childList:true,subtree:true,characterData:true});bot();}
 const refresh=()=>refreshers.forEach(f=>f());new MutationObserver(refresh).observe(document.documentElement,{attributes:true,attributeFilter:['data-layout']});refresh();
 };if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',run);else run();
})();
