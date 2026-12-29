(() => {
  const root = document.querySelector('[data-awg-interfaces]');
  const server = document.querySelector('[data-protocol-server]');
  if (!root || !server) return;
  const find = key => root.querySelector(`[data-${key}]`);
  const overview = document.querySelector('[data-protocol-preparation] .nco-awg-summary');
  const filterButtons = () => [...root.querySelectorAll('[data-nup-awg-filter]'), ...(overview?.querySelectorAll('[data-nco-awg-filter]') || [])];
  const filterKey = button => button.dataset.nupAwgFilter || button.dataset.ncoAwgFilter;
  const form = find('awg-if-form'), dialog = find('awg-dialog');
  const status = find('awg-if-status'), list = find('awg-if-list'), add = find('awg-new');
  const operationDialog=find('awg-operation-dialog');let operationClock=null;
  let operationDelay=null;
  function operationBox(label, detail){if(!nova()||!operationDialog||operationClock!==null)return;operationDialog.querySelector('h3').textContent=label;find('awg-operation-copy').textContent=detail;const start=Date.now();find('awg-operation-time').textContent='Elapsed 0s';operationDelay=setTimeout(()=>{operationDialog.hidden=false;},350);operationClock=setInterval(()=>{find('awg-operation-time').textContent='Elapsed '+Math.floor((Date.now()-start)/1000)+'s';},1000);}
  function closeOperationBox(){clearInterval(operationClock);clearTimeout(operationDelay);operationClock=null;operationDelay=null;if(operationDialog)operationDialog.hidden=true;}
  document.addEventListener('awg-runtime-operation',e=>{if(e.detail?.active)operationBox(e.detail.label,e.detail.target+' · Waiting for job acceptance');else closeOperationBox();});
  let inventoryPage=1, inventoryFilterKey="";
  let inventoryPageSize=8,inventoryPages=1;
  let knownRows = [], diagnosticTarget=null, diagnosticReport='', operationUncertain=false;
  const nova = () => document.documentElement.dataset.layout === 'nova';
  let profileName = null;
  const inspector=document.querySelector('.nco-inspector');
  function selectTab(key){
    if(!inspector)return;
    inspector.querySelectorAll('[data-nco-tab]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.ncoTab===key)));
    inspector.querySelectorAll('[data-nco-panel]').forEach(p=>p.hidden=p.dataset.ncoPanel!==key);
  }
  inspector?.querySelectorAll('[data-nco-tab]').forEach(b=>b.addEventListener('click',()=>selectTab(b.dataset.ncoTab)));
  function updateInspector(row){
    if(!inspector)return;
    const facts=inspector.querySelector('[data-nco-inspector-facts]');facts.replaceChildren();
    const targets=['quick','diag','manage'].map(k=>inspector.querySelector(`[data-nco-${k}-actions]`));targets.forEach(el=>el.replaceChildren());
    const visible=nova()&&!!row;
    if(!visible&&inspector.open)inspector.close();
    inspector.hidden=!visible;
    const state=inspector.querySelector('[data-nco-selected-state]');
    state.textContent=row?.state||'Not reported';state.dataset.state=row?.state||'unknown';
    if(!row)return;
    for(const [label,value,icon] of [['Network',row.address,'fa-network-wired'],['Listen port',row.port!=null?`UDP ${row.port}`:null,'fa-tower-broadcast'],['Outbound',row.egress,'fa-route'],['Start on boot',row.boot,'fa-power-off'],['Peers',row.peer_count,'fa-users'],['Subscription links',row.subscription_link_count,'fa-link']]){
      const item=text('div','','nco-inspector-fact'), glyph=text('i','',`fas ${icon}`), copy=text('div','','nco-fact-copy');glyph.setAttribute('aria-hidden','true');copy.append(text('small',label),text('strong',value==null||value===''?'Not reported':String(value)));item.append(glyph,copy);facts.append(item);
    }
    const card=[...list.querySelectorAll('.awg-if-row')].find(c=>c.dataset.interfaceName===row.name);
    for(const original of card?.querySelectorAll('.awg-if-actions button')||[]){
      const group=['Check','Service log'].includes(original.title)?1:2;
      const copy=()=>{const b=original.cloneNode(true);b.disabled=original.disabled||blocked();b.addEventListener('click',()=>{if(!blocked()&&original.isConnected&&!original.disabled&&profileName===row.name)original.click();});return b;};
      targets[group].append(copy());
      if(['Start','Stop','Restart','Check'].includes(original.title))targets[0].append(copy());
    }
    for(const el of targets)if(!el.children.length)el.append(text('p','No actions available.','awg-muted'));
  }
  function selectProfile(name){profileName=name;showProfile();syncSelection();}
  function closeInspector(restoreFocus=false){
    const previous=profileName;selectProfile(null);selectTab('overview');
    if(restoreFocus){const card=[...list.querySelectorAll('.awg-if-row:not([hidden])')].find(c=>c.dataset.interfaceName===previous);(card?.querySelector('.nova-if-name')||find('awg-search'))?.focus();}
  }
  inspector?.querySelector('[data-nco-close]')?.addEventListener('click',()=>closeInspector(true));
  inspector?.addEventListener('cancel',event=>{event.preventDefault();closeInspector(true);});
  function toggleProfile(name){
    if(!nova())return;
    if(profileName===name){closeInspector();return;}
    selectTab('overview');selectProfile(name);
    if(inspector&&!inspector.hidden&&!inspector.open){inspector.showModal();inspector.scrollTop=0;}
  }

  function showProfile() {
    const caption=document.querySelector('[data-nova-profile-caption]'), values=document.querySelector('[data-nova-profile-values]');
    if(!caption||!values)return;
    const row=knownRows.find(r=>r.name===profileName); values.replaceChildren();
    updateInspector(row);
    caption.textContent=row?`${row.name} · AWG ${row.generation||'unknown'}`:'No interface selected';
    if(!row){values.append(text('p','Select a tunnel to inspect its configured parameters.'));return;}
    const p=row.parameters;
    if(!p){values.append(text('p','Protocol parameters not reported.'));return;}
    const groups=[['Junk packets','fa-layer-group',['Jc','Jmin','Jmax']],['Packet padding','fa-ruler-horizontal',['S1','S2','S3','S4']],['Header ranges','fa-shuffle',['H1','H2','H3','H4']],['Keepalive timeout','fa-heart-pulse',['KeepaliveTimeout']]];
    for(const [label,icon,keys] of groups){
      const item=text('div','','nova-profile-line');
      const heading=text('div','','nova-profile-label');const glyph=text('i','',`fas ${icon}`);glyph.setAttribute('aria-hidden','true');heading.append(glyph,text('span',label));item.append(heading);
      const facts=text('div','','nova-profile-parameters');
      for(const key of keys){
        const v=p[key];const present=v!=null&&v!=='';const pair=text('div','','nova-profile-param');
        if(keys.length>1)pair.append(text('span',key));
        pair.append(text('strong',present?String(v):key==='KeepaliveTimeout'?'No override reported':'—'));facts.append(pair);
      }
      item.append(facts);values.append(item);
    }
  }
  function syncSelection(){
    for(const card of list.querySelectorAll('.awg-if-row')){
      const chosen=card.dataset.interfaceName===profileName;
      card.classList.toggle('nova-if-selected',chosen);
      const button=card.querySelector('.nova-if-name');button?.setAttribute('aria-pressed',String(chosen));button?.setAttribute('aria-expanded',String(chosen&&nova()));
    }
  }
  let deleteTarget = new URLSearchParams(window.location.search).get("delete");
  let revision = 0, busy = false, ready = false, generation = '', selected = null, controllerEnabled = false;
  const text = (tag, value, cls) => {const el = document.createElement(tag); el.textContent = value; if (cls) el.className = cls; return el;};
  const title = action => action[0].toUpperCase()+action.slice(1);
  const blocked = () => busy || operationUncertain || server.dataset.runtimeBusy === '1';
  async function request(target, payload) {
    const response = await fetch('/api/settings/awg-interfaces'+(payload?'':'?node_id='+encodeURIComponent(target)), {credentials:'same-origin',cache:'no-store',...(payload?{method:'POST',headers:{'Content-Type':'application/json','X-CSRFToken':document.querySelector('meta[name="csrf-token"]')?.content || '',...window.csrfHeaders?.(true)},body:JSON.stringify(payload)}:{})});
    const data = await response.json().catch(()=>({}));
    if (!response.ok || !data.ok) throw new Error(data.message || `Request failed (${response.status}).`);
    return data;
  }
  function reset() { if(dialog.open)dialog.close(); form.reset(); selected=null; }
  function open(action, row) {
    if (blocked()) return;
    reset(); selected={action,row,target:server.value};operationUncertain=false;find('awg-if-error').hidden=true;find('awg-if-error').textContent='';dialog.dataset.action=action;find('awg-review-target').textContent='Server · '+(server.selectedOptions[0]?.textContent||server.value)+(row?'  /  Interface · '+row.name:'');
    const create = action==='create', secret = action==='delete', adopt = action==='adopt', edit = action==='edit_egress';
    const settings = action==='edit_settings';
    const fields=find('awg-settings-fields'); fields.replaceChildren(); fields.hidden=!settings;
    const settingsShell=find('awg-settings-shell'); if(settingsShell) settingsShell.hidden=!settings;
    if(settings){
      const keys=['Jc','Jmin','Jmax','S1','S2','S3','S4','H1','H2','H3','H4'];
      if(row.generation==='3.1')keys.push('ContentPaddingAddition','RekeyAfterTime','RekeyTimeout','RejectAfterTime','KeepaliveTimeout','MaxHandshakeAttempts');
      const sections=[['Junk packets','Jc','Jmin','Jmax'],['Packet padding','S1','S2','S3','S4'],['Header ranges','H1','H2','H3','H4']];
      if(row.generation==='3.1') sections.push(['Advanced · optional',...keys.slice(11)]);
      for(const [heading,...group] of sections){
        const section=text('section','','awg-setting-group'), grid=text('div','','awg-setting-grid');
        section.append(text('h3',heading));
        const hints={'Junk packets':'Client and interface defaults','Packet padding':'Must match compatible clients','Header ranges':'Non-overlapping values','Advanced · optional':'Leave blank to use runtime defaults'};
        section.append(text('p',hints[heading]||'','awg-setting-hint'));
        if(heading==='Header ranges')grid.classList.add('awg-header-grid');
        for(const key of group){const label=text('label',key,'awg-field'), input=document.createElement('input');input.className='input';input.name='parameter_'+key;input.value=row.parameters?.[key]??'';input.required=keys.indexOf(key)<11;input.maxLength=21;label.append(input);grid.append(label);}
        section.append(grid);fields.append(section);
      }
    }
    const boot = action==='boot_enable' || action==='boot_disable';
    find('awg-egress-field').hidden=!edit; form.elements.egress.disabled=!edit; form.elements.egress.required=edit;
    const egressShell=find('awg-egress-shell'); if(egressShell) egressShell.hidden=!edit;
    if(edit) form.elements.egress.value=row.egress || '';
    const actionName = settings ? 'Protocol settings' : edit ? 'Outbound routing' : boot ? (action==='boot_enable'?'Enable at boot':'Disable at boot') : title(action);
    find('awg-create-fields').hidden=!create;
    const createShell=find('awg-create-shell'); if(createShell) createShell.hidden=!create;
    for (const key of ['name','address','port']) form.elements[key].disabled=!create;
    find('awg-password').hidden=!secret; form.elements.password.disabled=!secret; form.elements.password.required=secret;
    find('awg-confirm').hidden=!secret; form.elements.confirmed.disabled=!secret; form.elements.confirmed.required=secret;
    find('awg-if-title').textContent=create?'New AWG interface':adopt?`Enable panel management · ${row.name}`:`${actionName} · ${row.name}`;
    if(create){
      let index=0;while(knownRows.some(r=>r.name===`awg${index}`))index++;
      form.elements.name.value=`awg${index}`;
      let port=51822;while(knownRows.some(r=>r.port===port))port++;
      form.elements.port.value=port;
      let subnet=80;while(knownRows.some(r=>String(r.address).startsWith(`10.${subnet}.`)))subnet++;
      form.elements.address.value=`10.${subnet}.0.1/24`;
    }
    find('awg-if-detail').textContent=create?`AWG ${generation} · ${server.value !== 'local' && !controllerEnabled ? 'Creates a stopped test interface.' : 'Creates a panel-managed interface for Peers and Subscriptions.'}`:adopt?'Converts this stopped legacy interface into a panel-managed interface, retaining its name, address, port and server key. New AWG parameters will be generated. Start it after conversion.':secret?`Permanently deletes ${row.name}, stops its service, disables boot activation and removes its ${row.peer_count??'associated'} customer peer(s) and ${row.subscription_link_count??'associated'} subscription configuration(s). Other interfaces and their peers are retained. The installed runtime is not removed.`:edit?'Changes the adapter used for IPv4 forwarding and NAT. The interface must be stopped. Keys, address, port and peers are unchanged.':settings?'Stop the interface and remove customer peers before changing shared protocol values. Blank advanced fields use runtime defaults.':boot?'Change automatic startup after a system reboot. This does not start or stop the interface now.':`Apply ${action} to ${row.name} on the selected server?`;
    dialog.dataset.action=action;find('awg-review-target').textContent=(server.selectedOptions[0]?.textContent||server.value)+(row?' · '+row.name:'');find('awg-if-submit').classList.toggle('awg-danger',secret);
    find('awg-if-submit').textContent=create?'Create interface':adopt?'Enable management':edit?'Save routing':settings?'Save settings':actionName;
    if(nova())window.WGNovaReview?.decorate(dialog,'awg',find('awg-if-title').textContent,actionName,secret||['stop','restart','boot_disable'].includes(action));
    dialog.showModal();
    if(nova()&&!create&&!edit&&!settings&&!secret&&!adopt)dialog.querySelector('[data-awg-cancel]')?.focus();
  }
  function btn(label,fn){const button=text('button','','btn');button.type='button';button.disabled=busy;const icons={'Start':'fa-play','Stop':'fa-stop','Restart':'fa-rotate-right','Delete':'fa-trash','Routing':'fa-route','Settings':'fa-sliders','Enable at boot':'fa-power-off','Disable at boot':'fa-power-off','Check':'fa-stethoscope','Service log':'fa-terminal','Enable management':'fa-shield-halved'};const icon=text('i','',`fa-solid ${icons[label]||'fa-gear'}`);icon.setAttribute('aria-hidden','true');button.append(icon,text('span',label));button.title=label;button.addEventListener('click',fn);return button;}
  function filterRows(){
    const state=nova()?(find('nova-awg-filter')?.value||'all'):'all';
    const q=(find('awg-search')?.value||'').trim().toLowerCase();
    const key=JSON.stringify([server.value,state,q,nova()]);
    if(key!==inventoryFilterKey){inventoryPage=1;inventoryFilterKey=key;}
    const cards=[...list.querySelectorAll('.awg-if-row')];
    const matches=cards.filter(row=>(!q||row.dataset.search.includes(q))&&(state==='all'||row.dataset.interfaceState===state));
    const visible=matches.length,pages=Math.max(1,Math.ceil(visible/inventoryPageSize));
    inventoryPage=Math.max(1,Math.min(inventoryPage,pages));
    const shown=new Set(nova()?matches.slice((inventoryPage-1)*inventoryPageSize,inventoryPage*inventoryPageSize):matches);
    for(const row of cards)row.hidden=!shown.has(row);
    const pager=find('awg-pager');if(pager){inventoryPages=pages;pager.hidden=!nova();find('awg-page').textContent=`${inventoryPage} / ${pages}`;find('awg-range').textContent=`${visible?(inventoryPage-1)*inventoryPageSize+1:0}–${Math.min(visible,inventoryPage*inventoryPageSize)} of ${visible} interfaces`;find('awg-first').disabled=inventoryPage<=1;find('awg-last').disabled=inventoryPage>=pages;find('awg-prev').disabled=inventoryPage<=1;find('awg-next').disabled=inventoryPage>=pages;}
    find('awg-visible-count').textContent=(q||state!=='all')?`${visible} of ${knownRows.length}`:`${knownRows.length} interface${knownRows.length===1?'':'s'}`;
    for(const button of filterButtons())button.setAttribute('aria-pressed',String(filterKey(button)===state));
    const clear=find('nup-awg-clear');if(clear)clear.hidden=!nova()||(!q&&state==='all');
    const empty=find('nup-awg-no-results');if(empty)empty.hidden=!nova()||!knownRows.length||visible!==0;
    if(nova()){
      const visibleCards=[...list.querySelectorAll('.awg-if-row:not([hidden])')];
      if(profileName!==null&&!visibleCards.some(c=>c.dataset.interfaceName===profileName))closeInspector();
    }
  }
  find('awg-first')?.addEventListener('click',()=>{inventoryPage=1;filterRows();});
  find('awg-last')?.addEventListener('click',()=>{inventoryPage=inventoryPages;filterRows();});
  find('awg-page-size')?.addEventListener('change',e=>{inventoryPageSize=Number(e.target.value)||8;inventoryPage=1;filterRows();});
  find('awg-prev')?.addEventListener('click',()=>{inventoryPage--;filterRows();});
  find('awg-next')?.addEventListener('click',()=>{inventoryPage++;filterRows();});
  find('awg-search')?.addEventListener('input',filterRows);
  find('nova-awg-filter')?.addEventListener('change',filterRows);
  for(const button of filterButtons())button.addEventListener('click',()=>{
    const select=find('nova-awg-filter');if(!nova()||!select)return;
    select.value=filterKey(button);filterRows();
  });
  find('nup-awg-clear')?.addEventListener('click',()=>{
    const search=find('awg-search'),select=find('nova-awg-filter');if(search)search.value='';if(select)select.value='all';filterRows();search?.focus();
  });
  const headerActions=root.querySelector('.awg-interface-header-actions');
  const originalParent=headerActions?.parentElement;
  const heroActions=document.querySelector('[data-awg-hero-actions]');
  function placeHeaderActions(){if(headerActions&&originalParent&&heroActions){const parent=nova()?heroActions:originalParent;if(headerActions.parentElement!==parent)parent.append(headerActions);}filterRows();}
  new MutationObserver(()=>{closeInspector();placeHeaderActions();}).observe(document.documentElement,{attributes:true,attributeFilter:['data-layout']});
  placeHeaderActions();
  const journalDialog=find('awg-journal-dialog'), journal=find('awg-journal-results');
  let journalTarget=null, journalRevision=0;
  async function readJournal(){
    const selected=journalTarget, current=++journalRevision;
    if(!selected||!journalDialog.open)return;
    journal.textContent='Loading interface journal…';
    try{
      const response=await fetch('/api/settings/awg-interfaces?node_id='+encodeURIComponent(selected.target)+'&journal='+encodeURIComponent(selected.name),{credentials:'same-origin',cache:'no-store'});
      const result=await response.json();
      if(!response.ok||result.ok!==true||result.name!==selected.name||typeof result.journal!=='string')throw Error('Journal unavailable.');
      if(current===journalRevision&&journalDialog.open&&selected.target===server.value)journal.textContent=result.journal||'No journal entries.';
    }catch(_){if(current===journalRevision&&journalDialog.open)journal.textContent='Journal unavailable. Retry or inspect the selected server service journal.';}
  }
  function openJournal(row){
    journalTarget={target:server.value,name:row.name};
    journalDialog.querySelector('#awg-journal-title').textContent=`Service log · ${row.name}`;
    journalDialog.showModal();readJournal();
  }
  find('awg-journal-close').addEventListener('click',()=>journalDialog.close());
  find('awg-journal-refresh').addEventListener('click',readJournal);
  journalDialog.addEventListener('close',()=>{journalRevision++;journalTarget=null;});
  server.addEventListener('change',()=>{if(journalDialog.open)journalDialog.close();});
  function inventoryStats(rows) {
    const values=rows ? {total:rows.length,active:rows.filter(r=>r.state==='active').length,inactive:rows.filter(r=>r.state==='inactive').length,failed:rows.filter(r=>r.state==='failed').length} : {total:'—',active:'—',inactive:'—',failed:'—'};
    function sumReported(key){if(!rows)return '—';if(rows.some(r=>r[key]==null||r[key]===''||!Number.isFinite(Number(r[key]))||Number(r[key])<0))return '—';return rows.reduce((sum,r)=>sum+Number(r[key]),0);}
    if(overview){const put=(key,value)=>{const el=overview.querySelector(`[data-nco-awg-count="${key}"]`);if(el)el.textContent=String(value);};put('peers',sumReported('peer_count'));put('links',sumReported('subscription_link_count'));put('runtime',rows&&generation?generation:'—');const note=overview.querySelector('[data-nco-awg-note=runtime]');if(note)note.textContent=!rows?'Status unavailable':generation?(ready?'Last test passed · selected server':'Verification required · selected server'):'No prepared generation reported';}
    for (const [key,value] of Object.entries(values)) {const el=find('nova-awg-'+key);if(el)el.textContent=String(value);const metric=overview?.querySelector(`[data-nco-awg-count="${key}"]`);if(metric)metric.textContent=String(value);}
  }
  function render(data) {
    generation=data.generation || ''; controllerEnabled=data.controller_enabled===true; ready=!!data.verified; add.disabled=blocked() || !ready;
    status.textContent=ready?'':'Run a successful isolated runtime test before creating an interface.';
    status.hidden=ready;
    find('awg-scope-note').textContent=server.value==='local'?'Manage customers in Peers or Subscriptions.':controllerEnabled?'Remote AWG customer management enabled. Manage customers in Peers or Subscriptions.':'Remote runtime and interface diagnostics are available. Remote AWG customer provisioning is not enabled.';
    list.replaceChildren();
    const rows=Array.isArray(data.interfaces)?data.interfaces:[];knownRows=rows;document.dispatchEvent(new CustomEvent('awg-interface-inventory',{detail:{server:server.value,count:rows.length,controllerEnabled}}));
    find('awg-count').textContent=rows.length; inventoryStats(rows);
    if (!rows.length) list.append(text('p',ready?'No interfaces yet. Select New interface to get started.':'No interfaces yet. Install and verify the runtime first.','awg-if-empty'));
    rows.forEach((row,index)=>{
      const card=text('article','','awg-if-row'), identity=text('div','','awg-if-identity'), network=text('div','','awg-if-network'), state=text('span',row.state,'awg-state');
      card.dataset.interfaceName = row.name;
      card.dataset.interfaceState = row.state;
      const marker=text('i','','fa-solid fa-tower-broadcast nova-awg-tunnel-icon');marker.setAttribute('aria-hidden','true');card.prepend(marker);
      card.dataset.search=[row.name,row.address,row.port,row.generation,row.egress,row.state].join(' ').toLowerCase();
      identity.append(text('strong',row.name,'awg-interface-name'),text('small',`AWG ${row.generation} · ${row.managed ? "Panel managed" : server.value==='local' ? "Legacy · migration required" : "Test only"}`));network.append(text('small','Tunnel network'),text('strong',row.address),text('small',`UDP ${row.port}`));state.dataset.state=row.state;
      const actions=text('div','','awg-if-actions'), health=text('div','','awg-if-health');
      health.append(state);
      if(row.managed && server.value==='local') health.append(text('small',row.boot==='enabled'?'Boot enabled':row.boot==='disabled'?'Boot disabled':`Boot: ${row.boot||'unknown'}`));
      let allowed=row.state==='active'?['stop','restart','delete']:['inactive','failed'].includes(row.state)?(generation?['start','delete']:['delete']):[];
      if(row.managed && server.value!=='local') allowed=allowed.filter(a=>a!=='delete');
      if(!row.managed && (server.value==='local'||controllerEnabled) && row.state==='inactive')actions.append(btn('Enable management',()=>open('adopt',row)));
      if(!row.managed && (server.value==='local'||controllerEnabled) && row.state==='active')identity.append(text('small','Stop to enable management.'));
      allowed.forEach(action=>{const button=btn(title(action),()=>open(action,row));if(action!=='delete')button.classList.add('nova-awg-quick');if(action==='delete')button.classList.add('awg-danger');if(action==='start')button.classList.add('awg-start');actions.append(button);});
      actions.append(btn('Service log',()=>openJournal(row)));
      if(row.managed && server.value==='local'){
        if(row.egress)network.append(text('small',`Outbound: ${row.egress}`));
        if(row.state==='inactive'){actions.append(btn('Routing',()=>open('edit_egress',row)));if(row.parameters)actions.append(btn('Settings',()=>open('edit_settings',row)));}
        if(['enabled','disabled'].includes(row.boot))actions.append(btn(row.boot==='enabled'?'Disable at boot':'Enable at boot',()=>open(row.boot==='enabled'?'boot_disable':'boot_enable',row)));
      }
      const checkButton=btn('Check',()=>runDiagnostics(row));checkButton.classList.add('nova-awg-quick');actions.append(checkButton);
      const novaFacts=text('div','','nova-infra-only nova-awg-facts');
      for(const [label,value,icon] of [['Network',row.address,'fa-network-wired'],['Port',row.port!=null?`UDP ${row.port}`:'Not reported','fa-layer-group'],['Outbound',row.egress||'Not reported','fa-route'],['Boot',row.boot||'Not reported','fa-power-off'],['Peers',row.peer_count,'fa-users'],['Links',row.subscription_link_count,'fa-link']]){const fact=text('div','','nova-awg-fact');const labelEl=text('small',label);labelEl.prepend(text('i','',`fas ${icon}`));fact.append(labelEl,text('strong',value??'Not reported'));novaFacts.append(fact);}
      card.append(novaFacts);
      const nameButton = text('button', row.name, 'nova-if-name');
      nameButton.type='button';nameButton.setAttribute('aria-label','Open '+row.name+' inspector');nameButton.setAttribute('aria-pressed','false');nameButton.setAttribute('aria-expanded','false');nameButton.setAttribute('aria-controls','nova-awg-inspector');
      nameButton.addEventListener('click',()=>toggleProfile(row.name));
      card.addEventListener('click',event=>{if(nova()&&!event.target.closest('button,a,input,select,textarea'))toggleProfile(row.name);});
      identity.prepend(nameButton);
      const counts=[];
      if(row.peer_count!=null) counts.push(row.peer_count+' peer'+(row.peer_count===1?'':'s'));
      if(row.subscription_link_count!=null) counts.push(row.subscription_link_count+' link'+(row.subscription_link_count===1?'':'s'));
      if(counts.length)identity.append(text('small',counts.join(' · '),'nova-infra-only nova-if-counts'));
      // All permitted controls stay visible. The same buttons retain the original action handlers.
      actions.querySelectorAll('button').forEach(button=>button.setAttribute('aria-label',button.title));
      card.append(identity,network,health,actions);list.append(card);
    });
    if(!rows.some(r=>r.name===profileName)){profileName=null;selectTab('overview');}
    syncSelection();showProfile();filterRows();
    if(deleteTarget && server.value==='local' && !blocked()) {
      const row=rows.find(r=>r.name===deleteTarget && ['active','inactive','failed'].includes(r.state));
      deleteTarget=null; if(row)open('delete',row);
    }
  }
  async function runDiagnostics(row){
    if(blocked())return;
    const modal=find('awg-diagnostic-dialog'), results=find('awg-diagnostic-results');
    diagnosticTarget={name:row.name,target:server.value};diagnosticReport='';
    find('awg-diagnostic-title').textContent=`Diagnostics · ${row.name}`;
    results.replaceChildren(text('p','Checking interface…'));
    find('awg-diagnostic-state').textContent='Checking interface…';find('awg-diagnostic-retry').disabled=true;find('awg-diagnostic-copy').disabled=true;
    if(!modal.open)modal.showModal(); setBusy(true);operationBox('Checking interface',row.name+' · '+(server.selectedOptions[0]?.textContent||server.value));
    try {
      const data=await request(server.value,{action:'diagnostics',node_id:server.value,name:row.name,confirmed:true});
      const labels={service:'Service',boot:'Boot activation',generation:'AWG generation',ipv4_forwarding:'IPv4 forwarding',outbound_interface:'Outbound adapter',firewall_rules_present:'Firewall rules present (of 3)',default_route_devices:'Default route adapters',address_present:'Tunnel address',port_matches:'Listening port',recent_handshakes:'Peers with recent handshake',transfer:'AWG runtime counters (server RX/TX)',tunnel_traffic:'Linux tunnel traffic (server RX/TX)'};
      results.replaceChildren();
      const entries=Object.entries(data.diagnostics||{});if(!entries.length)throw Error('No diagnostic checks were returned. Refresh and try again.');
      const lines=[`Interface: ${row.name}`,`Server: ${server.selectedOptions[0]?.textContent||server.value}`];
      for(const [key,value] of entries){
        const item=text('div','','awg-diagnostic-item');
        const display=typeof value==='boolean'?(value?'OK':'Not confirmed'):key==='tunnel_traffic'&&typeof value==='object'?`RX ${value.received_bytes} B · TX ${value.sent_bytes} B · ${value.received_bytes_per_second} / ${value.sent_bytes_per_second} B/s`:key==='transfer'&&typeof value==='object'?`RX ${value.received_bytes} B · TX ${value.sent_bytes} B`:String(value);
        const tone=value==='Unavailable'?'unknown':value===false||key==='service'&&value==='failed'||key==='firewall_rules_present'&&typeof value==='number'&&value<3?'warn':value===true||key==='service'&&value==='active'?'good':'neutral';
        item.dataset.tone=tone;item.append(text('span',labels[key]||key),text('strong',display));results.append(item);lines.push(`${labels[key]||key}: ${display}`);
      }
      diagnosticReport=lines.join('\n');find('awg-diagnostic-state').textContent='Report received · '+new Date().toLocaleTimeString();find('awg-diagnostic-copy').disabled=false;
    } catch(error){results.replaceChildren(text('p',error.message));find('awg-diagnostic-state').textContent='Check unavailable · retry';}
    finally{closeOperationBox();setBusy(false);find('awg-diagnostic-retry').disabled=false;}
  }
  find('awg-diagnostic-close').addEventListener('click',()=>find('awg-diagnostic-dialog').close());
  find('awg-diagnostic-retry').addEventListener('click',()=>{if(diagnosticTarget?.target===server.value)runDiagnostics(diagnosticTarget);});
  find('awg-diagnostic-copy').addEventListener('click',async()=>{if(!diagnosticReport)return;try{await navigator.clipboard.writeText(diagnosticReport);find('awg-diagnostic-state').textContent='Report copied';}catch{find('awg-diagnostic-state').textContent='Clipboard unavailable; select report text to copy.';}});
  find('awg-diagnostic-dialog').addEventListener('close',()=>{diagnosticTarget=null;diagnosticReport='';});
  function setBusy(value){
    busy=value;add.disabled=blocked()||!ready;server.disabled=value||server.dataset.runtimeBusy==='1';
    if(value)server.dataset.awgBusy='1';else delete server.dataset.awgBusy;
    document.dispatchEvent(new Event('awg-interface-busy'));
    root.querySelectorAll('[data-awg-if-list] button, [data-awg-cancel], [data-awg-if-submit]').forEach(el=>el.disabled=value);
    if(operationUncertain)find('awg-if-submit').disabled=true;
    updateInspector(knownRows.find(r=>r.name===profileName));
    form.querySelectorAll('input').forEach(el=>{if(value){el.dataset.wasDisabled=String(el.disabled);el.disabled=true;}else if('wasDisabled' in el.dataset){el.disabled=el.dataset.wasDisabled==='true';delete el.dataset.wasDisabled;}});
    dialog.setAttribute('aria-busy',String(value));
  }
  async function refresh() {
    if (busy) return;
    const current=++revision, target=server.value; add.disabled=true;
    try {const data=await request(target);if (current===revision) render(data);}
    catch(error){if(current===revision){ready=false;list.replaceChildren();knownRows=[];profileName=null;selectTab('overview');showProfile();inventoryStats(null);filterRows();find('awg-visible-count').textContent='';find('awg-count').textContent='—';status.hidden=false;status.textContent=error.message;}}
  }
  add.addEventListener('click',()=>{if(ready&&!blocked())open('create',null);});
  root.querySelectorAll('[data-awg-cancel]').forEach(el=>el.addEventListener('click',()=>{if(!busy)reset();}));
  dialog.addEventListener('cancel',event=>{if(busy)event.preventDefault();});
  dialog.addEventListener('close',()=>{if(dialog.open)return;form.reset();selected=null;if(operationUncertain){operationUncertain=false;refresh();}});
  server.addEventListener('change',()=>{++revision;reset();find('awg-search').value='';if(find('nova-awg-filter'))find('nova-awg-filter').value='all';list.replaceChildren();knownRows=[];profileName=null;selectTab('overview');showProfile();inventoryStats(null);filterRows();find('awg-visible-count').textContent='';find('awg-count').textContent='—';status.hidden=false;status.textContent='Checking interfaces…';refresh();});
  document.querySelector('[data-protocol-refresh]')?.addEventListener('click',refresh);
  document.addEventListener('awg-runtime-status',refresh);
  form.addEventListener('submit',async event=>{
    event.preventDefault();if(blocked()||operationUncertain||!selected||selected.target!==server.value)return;
    const input=new FormData(form);const payload={action:selected.action,node_id:selected.target,name:selected.row?.name||input.get('name'),confirmed:true};
    if(selected.action==='delete'){if(input.get('confirmed')!=='on')return;payload.password=input.get('password');}
    if(selected.action==='create'){payload.address=input.get('address');payload.port=Number(input.get('port'));}
    if(selected.action==='edit_egress')payload.egress=input.get('egress');
    if(selected.action==='edit_settings')payload.settings=Object.fromEntries([...input].filter(([k])=>k.startsWith('parameter_')).map(([k,v])=>[k.slice(10),v]));
    const target=selected.target, action=selected.action; ++revision;setBusy(true);operationBox(({start:'Starting interface',stop:'Stopping interface',restart:'Restarting interface',create:'Creating interface',delete:'Removing interface',adopt:'Enabling management',edit_egress:'Updating routing',edit_settings:'Updating AWG profile',boot_enable:'Enabling boot restore',boot_disable:'Disabling boot restore'})[action]||'Applying interface operation',payload.name+' · '+(server.selectedOptions[0]?.textContent||target));find('awg-if-error').hidden=false;find('awg-if-error').textContent='Applying operation on the selected server…';status.hidden=false;status.textContent='Applying interface operation…';
    try {const data=await request(target,payload);reset();if(target===server.value)render(data);status.hidden=false;status.textContent=action==='adopt'?'Management enabled. Start the interface.':(data.warning || 'Interface operation completed.');
      if (nova()) window.toast?.(status.textContent, data.warning ? 'warn' : 'success');}
    catch(error){operationUncertain=true;form.elements.password.value='';form.elements.confirmed.checked=false;const msg=error.message+' Close this dialog to refresh current interface status before retrying.';find('awg-if-error').hidden=false;find('awg-if-error').textContent=msg;status.hidden=false;status.textContent=msg;ready=false;}
    finally {closeOperationBox();setBusy(false);document.dispatchEvent(new Event('awg-history-refresh'));}
  });
  if(inspector)root.classList.add('nco-inspector-enabled','nova-awg-selector');
  refresh();
})();

(() => {
  const root=document.querySelector('[data-awg-history]'),server=document.querySelector('[data-protocol-server]');
  if(!root||!server)return;
  const status=root.querySelector('[data-awg-history-status]'),list=root.querySelector('[data-awg-history-list]');let revision=0;
  const el=(tag,value,cls)=>{const node=document.createElement(tag);node.textContent=value;if(cls)node.className=cls;return node;};
  async function refresh(){if(!root.open)return;const current=++revision,target=server.value;status.textContent='Loading recorded actions…';list.replaceChildren();
    try{const response=await fetch('/api/admin_logs?channel=web&q=awg_&order=newest&limit=500',{credentials:'same-origin',cache:'no-store'});if(!response.ok)throw Error('History unavailable');const data=await response.json();if(current!==revision)return;
      const rows=(Array.isArray(data.logs)?data.logs:[]).filter(row=>String(row.action||'').startsWith('awg_')&&String(row.details||'').split(';').some(part=>part.trim()===`server=${target}`)).slice(0,30);
      status.textContent=rows.length?`${rows.length} recent recorded actions`:'No recorded AWG actions for this server.';
      for(const row of rows){const item=el('article','','awg-history-row'),body=el('div',''),heading=el('strong',String(row.action).replace(/^awg_/,'').replaceAll('_',' '));body.append(heading,el('small',String(row.details||'')));item.append(body,el('time',row.time_display||row.ts||''));list.append(item);}
    }catch(error){if(current===revision)status.textContent='History unavailable. Retry or open Activity logs.';}}
  document.querySelector('[data-awg-history-open]').addEventListener('click',()=>{root.showModal();refresh();});
  root.querySelector('[data-awg-history-close]').addEventListener('click',()=>root.close());
  root.addEventListener('close',()=>{revision++;});
  root.querySelector('[data-awg-history-refresh]').addEventListener('click',refresh);server.addEventListener('change',refresh);document.addEventListener('awg-history-refresh',refresh);document.addEventListener('awg-runtime-status',refresh);refresh();
})();
