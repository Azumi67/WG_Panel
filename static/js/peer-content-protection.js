(() => {
  'use strict';
  const forms='#create-peer-form,#edit-peer-form,#bulk-form,#sub-form';
  const admin=()=>window.WG_PANEL_IS_ADMIN===true && !window.RESELLER_SECTION && !window.RESELLER_ACCOUNT_ID;
  const pendingDefinitions=new Map();
  function sharedDefinitions(key,load){if(!pendingDefinitions.has(key)){const p=Promise.resolve().then(load).finally(()=>pendingDefinitions.delete(key));pendingDefinitions.set(key,p);}return pendingDefinitions.get(key);}
  function onFormOpen(form,load){const modal=form.closest('dialog,.modal,[id$="-modal"]');if(!modal){void load();return;}let wasOpen=false;const check=()=>{const open=modal.open===true||modal.classList.contains('open')||modal.classList.contains('show')||modal.getAttribute('aria-hidden')==='false'||(modal.getClientRects().length>0&&getComputedStyle(modal).visibility!=='hidden');if(open&&!wasOpen)void load();wasOpen=open;};new MutationObserver(check).observe(modal,{attributes:true,attributeFilter:['class','style','open','aria-hidden','hidden']});check();}
  const make=(tag,cls,txt)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(txt)e.textContent=txt;return e;};
  function chip(label,fn){const b=make('button','cp-form-chip',label);b.type='button';b.setAttribute('aria-pressed','false');b.addEventListener('click',fn);return b;}
  function identity(kind,id,extra={}){
    const q={kind};
    if(/^\d+$/.test(String(id||'')))q.id=String(id);
    else if(kind==='peer' && /^[A-Za-z0-9+/]{43}=$/.test(String(extra.key||'')) && /^\d+$/.test(String(extra.node||''))){q.key=extra.key;q.node=String(extra.node);}
    else return null;
    return q;
  }
  function notify(text,type){
    if(typeof window.toast==='function'){window.toast(text,type,{title:'AdGuard',duration:8500});return;}
    const n=make('div','cp-customer-notice',text);n.dataset.type=type;n.setAttribute('role',type==='error'?'alert':'status');document.body.append(n);setTimeout(()=>n.remove(),10000);
  }
  async function review(form,kind,id,extra={}){
    const preset=form?.querySelector('[name=cp_review_preset]')?.value;
    const definition=form?.querySelector('[name=cp_review_definition]')?.value, definition_revision=form?.querySelector('[name=cp_review_definition_revision]')?.value;
    if(!admin()||(!definition&&!['inherit','security','family','custom'].includes(preset)))return false;
    const q=kind==='bulk'?(Array.isArray(id)&&id.length&&id.length<=128&&id.every(x=>Number.isSafeInteger(x)&&x>0)?{kind,ids:id}:null):identity(kind,id,extra);
    if(!q){notify('Customer saved. Protection identity unavailable; edit the existing customer to retry.','error');return false;}
    const categories=(form.querySelector('[name=cp_review_categories]')?.value||'').split(',').filter(Boolean);
    notify('Customer saved. Applying AdGuard protection…','info');
    try{
      const r=await fetch('/api/content-protection/customer-policy',{method:'POST',credentials:'same-origin',headers:{Accept:'application/json','Content-Type':'application/json','X-CSRFToken':document.querySelector('meta[name="csrf-token"]')?.content||form.querySelector('[name=csrf_token]')?.value||'',...(window.csrfHeaders?.(true)||{})},body:JSON.stringify({...q,preset,categories,...(definition?{definition,definition_revision}:{})})});
      let data;try{data=await r.json();}catch(e){throw Error('Host response unavailable (HTTP '+r.status+'). Check current policy before retrying.');}
      if(!r.ok||!data.ok){const detail=data.error||(data.hosts||[]).map(h=>(h.node==='local'?'Local server':'Node '+h.node)+': '+(h.ok?'applied':h.error)).join(' · ');throw Error(detail||'Host did not confirm protection');}
      notify('Customer protection saved on '+data.hosts.length+' host(s). Client verification is separate.','success');
    }catch(e){notify('Customer saved; protection not confirmed. '+e.message+' Edit the existing customer to retry.','error');}
    return false;
  }
  async function current(form,kind,id,extra={}){
    const q=identity(kind,id,extra),panel=form?.querySelector('.cp-current-policy');if(!panel||!q||!admin())return;
    const token=String(Date.now())+Math.random();panel.dataset.request=token;panel.textContent='Reading current protection…';
    try{const r=await fetch('/api/content-protection/customer-policy?'+new URLSearchParams(q),{credentials:'same-origin',headers:{Accept:'application/json'}});const d=await r.json();if(!r.ok||!d.ok)throw Error();if(panel.dataset.request!==token)return;
      panel.textContent=d.items.map(x=>x.interface+': '+(!x.available?'Unavailable':!x.preset?'No assigned policy':x.preset[0].toUpperCase()+x.preset.slice(1)+(x.scope==='interface'?' (inherited)':'')+(x.enhanced?' · Enhanced':'')+(x.active?' · Active':' · Not verified'))).join(' | ')||'No saved configurations';
    }catch(e){if(panel.dataset.request===token)panel.textContent='Current protection unavailable';}
  }
  function attach(form){
    if(form.querySelector('.cp-server-panel')||!admin())return;
    const panel=make('section','cp-form-panel cp-server-panel');panel.setAttribute('aria-label','AdGuard protection');
    const head=make('div','cp-form-heading'),icon=make('i','fa-solid fa-shield-halved');icon.setAttribute('aria-hidden','true');head.append(icon,make('strong','cp-form-title','DNS protection'));panel.append(head);
    {
      const hidden=make('input');hidden.type='hidden';hidden.name='cp_review_preset';hidden.value='';
      const catValue=make('input');catValue.type='hidden';catValue.name='cp_review_categories';catValue.value='';
      const choices=make('div','cp-form-chips'),bmap={},help=make('small','cp-form-help');help.setAttribute('aria-live','polite');
      const isCreate=form.id==='create-peer-form'||form.id==='bulk-form';const descriptions={'':isCreate?'Follows interface defaults.':'Keep existing protection; new configurations inherit interface defaults.','inherit':'Remove individual assignment; mandatory interface policy remains.','security':'Malware and phishing · enhanced DNS restrictions.','family':'Adult content, malware and phishing · enhanced DNS restrictions.','custom':'Choose installed lists. Protection is applied automatically after saving.'};
      const custom=make('div','cp-form-categories');custom.hidden=true;
      const title=make('strong','cp-form-label','Filter lists');const host=make('select','input cp-form-host');host.setAttribute('aria-label','Filter library server');
      const local=make('option','','Local server');local.value='local';host.append(local);
      const load=chip('Load lists',()=>loadCatalog());load.removeAttribute('aria-pressed');
      const top=make('div','cp-form-library-head');top.append(host,load);
      const list=make('div','cp-form-chips');const picked=make('div','cp-form-chips cp-form-picked');const search=make('input','input cp-form-search');search.type='search';search.placeholder='Find a blocklist…';search.setAttribute('aria-label','Find a blocklist');const hint=make('small','cp-form-help','Load the filter library from the server that will protect this customer.');hint.setAttribute('role','status');
      if(form.id!=='sub-form'){host.hidden=true;load.textContent='Refresh lists';}custom.append(title,top,picked,search,list,hint);let loaded=false,loading=false,selected=new Set(),catalog=[];
      const validId=id=>typeof id==='string'&&(/^(adult|malware|phishing|gambling|social|ads)$/.test(id)||(/^user-[a-z0-9]+(?:-[a-z0-9]+)*$/.test(id)&&id.length<=45));
      const link=make('a','cp-form-library-link','Manage filter lists in AdGuard');link.href='/adguard?cp_library=1';link.target='_blank';link.rel='noopener';custom.append(link);
      function renderList(){
        list.replaceChildren();picked.replaceChildren();const q=search.value.trim().toLowerCase();
        for(const c of catalog){if(!validId(c.id))continue;
          if(selected.has(c.id)){const b=chip(c.label+' ×',()=>{selected.delete(c.id);sync();renderList();});b.setAttribute('aria-pressed','true');b.setAttribute('aria-label','Remove '+c.label);picked.append(b);continue;}
          if(q&&!c.label.toLowerCase().includes(q)&&!c.id.includes(q))continue;
          const b=chip(c.label+(c.available?'':' · not installed'),()=>{selected.add(c.id);search.value='';sync();renderList();search.focus();});b.disabled=!c.available;b.setAttribute('aria-pressed','false');list.append(b);
        }
        picked.hidden=!picked.children.length;
        if(q&&!list.children.length)list.append(make('small','cp-form-help','No matching lists.'));
      }
      search.addEventListener('input',renderList);search.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();list.querySelector('button:not(:disabled)')?.click();}});
      async function get(url){const r=await fetch(url,{headers:{Accept:'application/json'},credentials:'same-origin'});if(!r.ok)throw Error('Filter library unavailable');const d=await r.json();if(!d.ok)throw Error(d.error||'Filter library unavailable');return d;}
      async function loadCatalog(){if(loading)return;loading=true;load.disabled=true;host.disabled=true;hint.textContent='Loading filter lists…';try{if(!loaded){const targets=await get('/api/content-protection/targets');for(const t of targets.targets||[]){if(t.id==='local'||!t.secure)continue;const o=make('option','',t.name);o.value=t.id;host.append(o);}loaded=true;}const scope=form.id==='sub-form'?null:(document.getElementById('peer-scope')?.value||'local');if(scope!==null){if(![...host.options].some(o=>o.value===scope))throw Error('Selected host unavailable');host.value=scope;}const data=await get('/api/content-protection/status?node='+encodeURIComponent(host.value));catalog=Array.isArray(data.category_catalog)?data.category_catalog:[];selected=new Set([...selected].filter(id=>catalog.some(c=>c.id===id&&c.available)));hint.textContent=catalog.some(c=>c.available)?'Select one or more lists. Each subscription host must have those lists installed.':'No lists installed on this host. Open AdGuard to import one.';}catch(e){catalog=[];selected.clear();hint.textContent='Cannot load lists. Retry or open AdGuard.';}finally{loading=false;load.disabled=false;host.disabled=false;sync();renderList();}}
      host.addEventListener('change',()=>{selected.clear();catalog=[];sync();renderList();loadCatalog();});
      function sync(){for(const [k,b] of Object.entries(bmap))b.setAttribute('aria-pressed',String(!named.value&&k===hidden.value));custom.hidden=hidden.value!=='custom';catValue.value=hidden.value==='custom'?[...selected].sort().join(','):'';help.textContent=named.value?'Saved definition: '+definitionChoice.name+' · applied as a snapshot.':descriptions[hidden.value];if(hidden.value==='custom'&&!selected.size)help.textContent='Select at least one installed list before saving protection.';}
      for(const [k,t] of (isCreate?[['','Inherit'],['security','Security'],['family','Family'],['custom','Custom']]:[['','Keep'],['inherit','Inherit'],['security','Security'],['family','Family'],['custom','Custom']])){bmap[k]=chip(t,()=>{clearNamed();hidden.value=k;sync();if(k==='custom')loadCatalog();});choices.append(bmap[k]);}
      const named=make('input');named.type='hidden';named.name='cp_review_definition';
      const revision=make('input');revision.type='hidden';revision.name='cp_review_definition_revision';
      const saved=make('details','cp-saved-policies');saved.hidden=true;const summary=make('summary','','Choose a saved policy definition');saved.append(summary);
      const find=make('input','input cp-form-search');find.type='search';find.placeholder='Search saved definitions…';find.setAttribute('aria-label','Search saved definitions');
      const results=make('div','cp-saved-results'),msg=make('small','cp-form-help');msg.setAttribute('role','status');saved.append(find,results,msg);
      let definitionChoice=null,definitions=[],sequence=0;
      function clearNamed(){named.value='';revision.value='';definitionChoice=null;summary.textContent='Choose a saved policy definition';}
      function renderDefinitions(){results.replaceChildren();const q=find.value.toLowerCase().trim();for(const d of definitions.filter(x=>x.name.toLowerCase().includes(q))){const b=make('button','cp-saved-choice');b.type='button';b.append(make('strong','',d.name),make('small','cp-form-help',d.preset+' · '+d.hosts.map(h=>h.name).join(', ')));b.onclick=()=>{definitionChoice=d;named.value=d.id;revision.value=d.revision;hidden.value='';selected.clear();sync();renderList();summary.textContent=d.name;saved.open=false;};results.append(b);}if(!results.children.length)results.append(make('small','cp-form-help','No matching saved definitions.'));}
      async function loadDefinitions(){const seq=++sequence;definitions=[];results.replaceChildren();msg.textContent='Loading saved definitions…';const host=form.id==='sub-form'?'all':(document.getElementById('peer-scope')?.value||'local');try{const d=await sharedDefinitions('admin:'+host,()=>get('/api/content-protection/creation-definitions?node='+encodeURIComponent(host)));if(seq!==sequence)return;definitions=(d.definitions||[]).filter(x=>typeof x.name==='string'&&Array.isArray(x.hosts));saved.hidden=!definitions.length&&!named.value;msg.textContent=form.id==='sub-form'?'A matching definition must exist on every subscription host.':'Uses the selected server’s saved filter definition.';renderDefinitions();}catch(e){if(seq===sequence){saved.hidden=!named.value;msg.textContent='Saved definitions unavailable. Use a standard profile or retry.';}}}
      saved.addEventListener('toggle',()=>{if(saved.open)void loadDefinitions();});find.addEventListener('input',renderDefinitions);find.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();if(results.querySelectorAll('button').length===1)results.querySelector('button').click();}});
      if(form.id!=='sub-form')document.getElementById('peer-scope')?.addEventListener('change',()=>{if(named.value){clearNamed();hidden.value='';sync();}saved.open=false;saved.hidden=true;void loadDefinitions();});
      form._cpDefinitionCheck=hosts=>!definitionChoice||hosts.every(h=>definitionChoice.hosts.some(x=>x.id===String(h||'local')));
      const currentPolicy=make('small','cp-form-help cp-current-policy');currentPolicy.setAttribute('role','status');panel.append(currentPolicy,choices,saved,hidden,catValue,named,revision,help,custom);
      form.addEventListener('submit',e=>{if(hidden.value==='custom'&&!selected.size){e.preventDefault();e.stopImmediatePropagation();notify('Select at least one installed custom list.','error');}},true);
      function reset(){clearNamed();saved.open=false;find.value='';hidden.value='';catalog=[];selected.clear();search.value='';currentPolicy.dataset.request='';currentPolicy.textContent='';sync();renderList();}
      form.addEventListener('reset',reset);form._cpReset=reset;sync();onFormOpen(form,loadDefinitions);
    }
    const placement=form.id==='sub-form'?form.querySelector('.subx-client-card .subx-form-grid'):form.querySelector('[data-nova-form-section=limits]');
    if(form.id==='sub-form'&&placement?.querySelector('#nova-sub-contact'))placement.querySelector('#nova-sub-contact').before(panel);else (placement||form).append(panel);
  }
  function attachReseller(form){
    const panel=form.querySelector('[data-rp-create-protection]'),picker=panel?.querySelector('[data-rp-saved-picker]');
    if(!picker||picker.dataset.ready||!window.RESELLER_ACCOUNT_ID)return;
    picker.dataset.ready='true';picker.hidden=true;const summary=picker.querySelector('summary'),search=picker.querySelector('[data-rp-saved-search]'),results=picker.querySelector('[data-rp-saved-results]'),message=picker.querySelector('[data-rp-saved-message]'),value=panel.querySelector('[name=rp_protection_definition]'),version=panel.querySelector('[name=rp_protection_definition_revision]'),hint=panel.querySelector('[data-rp-saved-hint]');
    const radios=[...panel.querySelectorAll('[name=rp_protection_preset]')],custom=[...panel.querySelectorAll('[data-rp-protection-category]')];let rows=[],sequence=0;
    function clear(){value.value='';if(version)version.value='';summary.textContent='Saved profiles (optional)';hint.textContent='Interface defaults apply unless overridden. Mandatory policies remain in force.';}
    function render(){results.replaceChildren();const q=search.value.trim().toLowerCase();for(const d of rows.filter(x=>x.name.toLowerCase().includes(q))){const b=make('button','cp-saved-choice');b.type='button';b.append(make('strong','',d.name),make('small','cp-form-help',d.preset));b.onclick=()=>{value.value=d.id;if(version)version.value=d.revision||'';for(const r of radios)r.checked=false;for(const c of custom)c.checked=false;summary.textContent=d.name;hint.textContent='Saved profile: '+d.name+' · applied at creation. Mandatory policies remain in force.';picker.open=false;};results.append(b);}if(!results.children.length)results.append(make('small','cp-form-help','No saved profiles. Use a standard profile or create one in AdGuard.'));}
    async function load(){const seq=++sequence;rows=[];results.replaceChildren();message.textContent='Loading profiles…';try{const d=await sharedDefinitions('reseller:'+window.RESELLER_ACCOUNT_ID,async()=>{const r=await fetch('/r/api/adguard/templates',{credentials:'same-origin',cache:'no-store',headers:{Accept:'application/json','X-Reseller-Account':String(window.RESELLER_ACCOUNT_ID)}}),d=await r.json();if(!r.ok||!d.ok)throw Error();return d;});if(seq!==sequence)return;rows=(d.templates||[]).filter(x=>typeof x.name==='string');picker.hidden=!rows.length&&!value.value;message.textContent='Choose a saved profile or select a standard profile.';render();}catch(e){if(seq===sequence){picker.hidden=!value.value;message.textContent='Saved profiles unavailable. Retry or select a standard profile.';}}}
    picker.addEventListener('toggle',()=>{if(picker.open)void load();});search.addEventListener('input',render);search.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();if(results.querySelectorAll('button').length===1)results.querySelector('button').click();}});
    for(const r of radios)r.addEventListener('click',clear);for(const c of custom)c.addEventListener('change',clear);
    function reset(){clear();picker.open=false;search.value='';for(const r of radios)r.checked=r.value==='inherit';for(const c of custom)c.checked=false;}
    form.addEventListener('reset',reset);form._rpCpReset=reset;onFormOpen(form,load);
  }
  function scan(){for(const form of document.querySelectorAll(forms)){attach(form);attachReseller(form);}}
  window.WGContentProtection={review,current,hasSelection(form){return admin()&&!!(form?.querySelector('[name=cp_review_definition]')?.value||form?.querySelector('[name=cp_review_preset]')?.value);},covers(form,hosts){return form?._cpDefinitionCheck?.(hosts)!==false;},reset(form){form?._cpReset?.();form?._rpCpReset?.();},refresh:scan};
  scan();const observer=new MutationObserver(records=>{if(records.some(r=>[...r.addedNodes].some(n=>n.nodeType===1&&(n.matches?.('form')||n.querySelector?.('form')))))scan();});observer.observe(document.body,{childList:true,subtree:true});
})();
