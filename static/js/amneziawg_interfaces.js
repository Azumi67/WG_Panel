(() => {
  const root = document.querySelector('[data-awg-interfaces]');
  const server = document.querySelector('[data-protocol-server]');
  if (!root || !server) return;
  const find = key => root.querySelector(`[data-${key}]`);
  const form = find('awg-if-form'), dialog = find('awg-dialog');
  const status = find('awg-if-status'), list = find('awg-if-list'), add = find('awg-new');
  let knownRows = [];
  let deleteTarget = new URLSearchParams(window.location.search).get("delete");
  let revision = 0, busy = false, ready = false, generation = '', selected = null, controllerEnabled = false;
  const text = (tag, value, cls) => {const el = document.createElement(tag); el.textContent = value; if (cls) el.className = cls; return el;};
  const title = action => action[0].toUpperCase()+action.slice(1);
  const blocked = () => busy || server.dataset.runtimeBusy === '1';
  async function request(target, payload) {
    const response = await fetch('/api/settings/awg-interfaces'+(payload?'':'?node_id='+encodeURIComponent(target)), {credentials:'same-origin',cache:'no-store',...(payload?{method:'POST',headers:{'Content-Type':'application/json','X-CSRFToken':document.querySelector('meta[name="csrf-token"]')?.content || '',...window.csrfHeaders?.(true)},body:JSON.stringify(payload)}:{})});
    const data = await response.json().catch(()=>({}));
    if (!response.ok || !data.ok) throw new Error(data.message || `Request failed (${response.status}).`);
    return data;
  }
  function reset() { if(dialog.open)dialog.close(); form.reset(); selected=null; }
  function open(action, row) {
    if (blocked()) return;
    reset(); selected={action,row,target:server.value};
    const create = action==='create', secret = action==='delete', adopt = action==='adopt', edit = action==='edit_egress';
    const settings = action==='edit_settings';
    const fields=find('awg-settings-fields'); fields.replaceChildren(); fields.hidden=!settings;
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
    if(edit) form.elements.egress.value=row.egress || '';
    const actionName = settings ? 'Protocol settings' : edit ? 'Outbound routing' : boot ? (action==='boot_enable'?'Enable at boot':'Disable at boot') : title(action);
    find('awg-create-fields').hidden=!create;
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
    find('awg-if-submit').classList.toggle('awg-danger',secret);
    find('awg-if-submit').textContent=create?'Create interface':adopt?'Enable management':edit?'Save routing':settings?'Save settings':actionName;
    dialog.showModal();
  }
  function btn(label,fn){const button=text('button','','btn');button.type='button';button.disabled=busy;const icons={'Start':'fa-play','Stop':'fa-stop','Restart':'fa-rotate-right','Delete':'fa-trash','Routing':'fa-route','Settings':'fa-sliders','Enable at boot':'fa-power-off','Disable at boot':'fa-power-off','Check':'fa-stethoscope','Service log':'fa-terminal','Enable management':'fa-shield-halved'};const icon=text('i','',`fa-solid ${icons[label]||'fa-gear'}`);icon.setAttribute('aria-hidden','true');button.append(icon,text('span',label));button.title=label;button.addEventListener('click',fn);return button;}
  function filterRows(){const q=(find('awg-search')?.value||'').trim().toLowerCase();let visible=0;for(const row of list.querySelectorAll('.awg-if-row')){row.hidden=!!q&&!row.dataset.search.includes(q);if(!row.hidden)visible++;}find('awg-visible-count').textContent=q?`${visible} of ${knownRows.length}`:`${knownRows.length} interface${knownRows.length===1?'':'s'}`;}
  find('awg-search')?.addEventListener('input',filterRows);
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
  function render(data) {
    generation=data.generation || ''; controllerEnabled=data.controller_enabled===true; ready=!!data.verified; add.disabled=blocked() || !ready;
    status.textContent=ready?'':'Run a successful isolated runtime test before creating an interface.';
    status.hidden=ready;
    find('awg-scope-note').textContent=server.value==='local'?'Manage customers in Peers or Subscriptions.':controllerEnabled?'Remote AWG customer management enabled. Manage customers in Peers or Subscriptions.':'Remote runtime and interface diagnostics are available. Remote AWG customer provisioning is not enabled.';
    list.replaceChildren();
    const rows=Array.isArray(data.interfaces)?data.interfaces:[];knownRows=rows;document.dispatchEvent(new CustomEvent('awg-interface-inventory',{detail:{server:server.value,count:rows.length,controllerEnabled}}));
    find('awg-count').textContent=rows.length;
    if (!rows.length) list.append(text('p',ready?'No interfaces yet. Select New interface to get started.':'No interfaces yet. Install and verify the runtime first.','awg-if-empty'));
    rows.forEach(row=>{
      const card=text('article','','awg-if-row'), identity=text('div','','awg-if-identity'), network=text('div','','awg-if-network'), state=text('span',row.state,'awg-state');
      card.dataset.search=[row.name,row.address,row.port,row.generation,row.egress,row.state].join(' ').toLowerCase();
      identity.append(text('strong',row.name,'awg-interface-name'),text('small',`AWG ${row.generation} · ${row.managed ? "Panel managed" : server.value==='local' ? "Legacy · migration required" : "Test only"}`));network.append(text('small','Tunnel network'),text('strong',row.address),text('small',`UDP ${row.port}`));state.dataset.state=row.state;
      const actions=text('div','','awg-if-actions'), health=text('div','','awg-if-health');
      health.append(state);
      if(row.managed && server.value==='local') health.append(text('small',row.boot==='enabled'?'Boot enabled':row.boot==='disabled'?'Boot disabled':`Boot: ${row.boot||'unknown'}`));
      let allowed=row.state==='active'?['stop','restart','delete']:['inactive','failed'].includes(row.state)?(generation?['start','delete']:['delete']):[];
      if(row.managed && server.value!=='local') allowed=allowed.filter(a=>a!=='delete');
      if(!row.managed && (server.value==='local'||controllerEnabled) && row.state==='inactive')actions.append(btn('Enable management',()=>open('adopt',row)));
      if(!row.managed && (server.value==='local'||controllerEnabled) && row.state==='active')identity.append(text('small','Stop to enable management.'));
      allowed.forEach(action=>{const button=btn(title(action),()=>open(action,row));if(action==='delete')button.classList.add('awg-danger');if(action==='start')button.classList.add('awg-start');actions.append(button);});
      actions.append(btn('Service log',()=>openJournal(row)));
      if(row.managed && server.value==='local'){
        if(row.egress)network.append(text('small',`Outbound: ${row.egress}`));
        if(row.state==='inactive'){actions.append(btn('Routing',()=>open('edit_egress',row)));if(row.parameters)actions.append(btn('Settings',()=>open('edit_settings',row)));}
        if(['enabled','disabled'].includes(row.boot))actions.append(btn(row.boot==='enabled'?'Disable at boot':'Enable at boot',()=>open(row.boot==='enabled'?'boot_disable':'boot_enable',row)));
      }
      actions.append(btn('Check',()=>runDiagnostics(row)));
      card.append(identity,network,health,actions);list.append(card);
    });
    filterRows();
    if(deleteTarget && server.value==='local' && !blocked()) {
      const row=rows.find(r=>r.name===deleteTarget && ['active','inactive','failed'].includes(r.state));
      deleteTarget=null; if(row)open('delete',row);
    }
  }
  async function runDiagnostics(row){
    if(blocked())return;
    const modal=find('awg-diagnostic-dialog'), results=find('awg-diagnostic-results');
    find('awg-diagnostic-title').textContent=`Diagnostics · ${row.name}`;
    results.replaceChildren(text('p','Checking interface…'));
    modal.showModal(); setBusy(true);
    try {
      const data=await request(server.value,{action:'diagnostics',node_id:server.value,name:row.name,confirmed:true});
      const labels={service:'Service',boot:'Boot activation',generation:'AWG generation',ipv4_forwarding:'IPv4 forwarding',outbound_interface:'Outbound adapter',firewall_rules_present:'Firewall rules present (of 3)',default_route_devices:'Default route adapters',address_present:'Tunnel address',port_matches:'Listening port',recent_handshakes:'Peers with recent handshake',transfer:'AWG runtime counters (server RX/TX)',tunnel_traffic:'Linux tunnel traffic (server RX/TX)'};
      results.replaceChildren();
      for(const [key,value] of Object.entries(data.diagnostics||{})){
        const item=text('div','','awg-diagnostic-item');
        const display=typeof value==='boolean'?(value?'OK':'Not confirmed'):key==='tunnel_traffic'&&typeof value==='object'?`RX ${value.received_bytes} B · TX ${value.sent_bytes} B · ${value.received_bytes_per_second} / ${value.sent_bytes_per_second} B/s`:key==='transfer'&&typeof value==='object'?`RX ${value.received_bytes} B · TX ${value.sent_bytes} B`:String(value);
        item.append(text('span',labels[key]||key),text('strong',display));results.append(item);
      }
    } catch(error){results.replaceChildren(text('p',error.message));}
    finally{setBusy(false);}
  }
  find('awg-diagnostic-close').addEventListener('click',()=>find('awg-diagnostic-dialog').close());
  function setBusy(value){
    busy=value;add.disabled=blocked()||!ready;server.disabled=value||server.dataset.runtimeBusy==='1';
    if(value)server.dataset.awgBusy='1';else delete server.dataset.awgBusy;
    document.dispatchEvent(new Event('awg-interface-busy'));
    root.querySelectorAll('[data-awg-if-list] button, [data-awg-cancel], [data-awg-if-submit]').forEach(el=>el.disabled=value);
  }
  async function refresh() {
    if (busy) return;
    const current=++revision, target=server.value; add.disabled=true;
    try {const data=await request(target);if (current===revision) render(data);}
    catch(error){if(current===revision){ready=false;list.replaceChildren();find('awg-count').textContent='—';status.hidden=false;status.textContent=error.message;}}
  }
  add.addEventListener('click',()=>{if(ready&&!blocked())open('create',null);});
  root.querySelectorAll('[data-awg-cancel]').forEach(el=>el.addEventListener('click',()=>{if(!busy)reset();}));
  dialog.addEventListener('cancel',event=>{if(busy)event.preventDefault();});
  dialog.addEventListener('close',()=>{form.reset();selected=null;});
  server.addEventListener('change',()=>{++revision;reset();find('awg-search').value='';list.replaceChildren();status.hidden=false;status.textContent='Checking interfaces…';refresh();});
  document.querySelector('[data-protocol-refresh]')?.addEventListener('click',refresh);
  document.addEventListener('awg-runtime-status',refresh);
  form.addEventListener('submit',async event=>{
    event.preventDefault();if(blocked()||!selected||selected.target!==server.value)return;
    const input=new FormData(form);const payload={action:selected.action,node_id:selected.target,name:selected.row?.name||input.get('name'),confirmed:true};
    if(selected.action==='delete'){if(input.get('confirmed')!=='on')return;payload.password=input.get('password');}
    if(selected.action==='create'){payload.address=input.get('address');payload.port=Number(input.get('port'));}
    if(selected.action==='edit_egress')payload.egress=input.get('egress');
    if(selected.action==='edit_settings')payload.settings=Object.fromEntries([...input].filter(([k])=>k.startsWith('parameter_')).map(([k,v])=>[k.slice(10),v]));
    const target=selected.target, action=selected.action; ++revision;setBusy(true);status.hidden=false;status.textContent='Applying interface operation…';
    try {const data=await request(target,payload);reset();if(target===server.value)render(data);status.hidden=false;status.textContent=action==='adopt'?'Management enabled. Start the interface.':(data.warning || 'Interface operation completed.');}
    catch(error){reset();status.hidden=false;status.textContent=error.message+' Refresh before retrying.';ready=false;}
    finally {setBusy(false);document.dispatchEvent(new Event('awg-history-refresh'));}
  });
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
