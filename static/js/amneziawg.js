(() => {
  const card = document.querySelector('[data-protocol-preparation]');
  if (!card) return;
  const find = name => card.querySelector(`[data-${name}]`);
  const form = find('protocol-form');
  const server = find('protocol-server');
  const requestedNode = new URLSearchParams(location.search).get('node');
  if(requestedNode && [...server.options].some(option=>option.value===requestedNode)) server.value=requestedNode;
  const button = form.querySelector('button[type="submit"]');
  const stages = {queued:'Queued',dependencies:'Build dependencies',toolchain:'Go toolchain',sources:'Source verification',building:'Compiling runtime',installing:'Installing runtime',removing:'Uninstalling runtime',testing:'Isolated runtime test',completed:'Operation completed',failed:'Operation failed',unknown:'Status unknown'};
  let inventorySignature='', timer, pending = false, running = false, available = false, checking = false, uncertain = false, reviewJob = false, jobUnknown = false, prepared = '', rollbackGeneration = '', revision = 0, lastError = '', interfaceCount = null, controllerEnabled = false;
  const nova = () => document.documentElement.dataset.layout === 'nova';
  const put = (key,value) => {const el=find(key);if(el)el.textContent=value;};
  const tone = (key, value) => { const el=card.querySelector(`[data-awg-metric="${key}"]`); if(el)el.dataset.tone=value; };
  const resetTones = () => ['wireguard','runtime','verification','customers'].forEach(key=>tone(key,'neutral'));
  const message = (title, text, busy = false) => {
    find('protocol-job').dataset.result = busy?'running':title==='Operation completed'?'good':title==='Operation failed'?'bad':'neutral';
    const glyph=card.querySelector('.nova-job-icon'); if(glyph) glyph.className='nova-infra-only nova-job-icon fas '+(busy?'fa-hourglass-half':title==='Operation completed'?'fa-check':title==='Operation failed'?'fa-triangle-exclamation':'fa-circle-info');
    find('job-stage').textContent = title;
    find('job-message').textContent = text;
    find('job-progress').hidden = !busy;
    find('diagnostic-stage').textContent = title;
    find('diagnostic-message').textContent = text;
    put('nova-runtime-stage',title);put('nova-runtime-message',text);
    find('nova-runtime-job').dataset.result=busy?'running':title==='Operation completed'?'good':title==='Operation failed'?'bad':'neutral';
    find('nova-runtime-progress').hidden=!busy;
  };
  const runtimeDialog = find('protocol-auth'), diagnosticDialog = find('protocol-diagnostics');
  const operation = () => prepared ? (form.elements.operation.value || 'verify') : 'prepare';
  function controls() {
    const action = operation(), remove = action === 'remove', rollback=action==='rollback';
    const blocked = interfaceCount !== null && interfaceCount > 0;
    const maintenanceBlocked = uncertain || checking || jobUnknown;
    find('protocol-constraint').hidden = !blocked || !(remove || rollback);
    find('protocol-constraint').textContent = blocked ? `${interfaceCount} interface(s). Stop them and disable boot activation before uninstalling. Configurations are retained.` : '';
    find('protocol-error').hidden = !lastError;
    find('protocol-error').textContent = lastError;
    find('rollback-option').hidden=server.value!=='local'||!rollbackGeneration||!prepared;
    find('customer-management').textContent = server.value==='local' ? 'Local peers & subscriptions' : controllerEnabled ? 'Remote peers & subscriptions' : 'Test only';
    tone('customers', server.value==='local' || controllerEnabled ? 'good' : 'warn');
    form.hidden = !available || (nova() && (reviewJob || running || pending));
    find('protocol-unavailable').hidden = available || pending || running || reviewJob;
    find('nova-runtime-job').hidden = !(reviewJob || running || pending || uncertain || jobUnknown);
    put('nova-runtime-count',interfaceCount===null?'Not reported':String(interfaceCount));
    find('nova-runtime-refresh').disabled=pending||checking;
    find('nova-diagnostic-refresh').disabled=pending||checking;
    find('copy-journal').disabled=!find('protocol-journal').textContent.trim();
    find('protocol-operation').hidden = !prepared;
    find('open-runtime').disabled = pending || (!nova() && running) || server.dataset.awgBusy === '1';
    if(find('nova-runtime')) find('nova-runtime').disabled=find('open-runtime').disabled;
    button.disabled = pending || running || maintenanceBlocked || (nova() && !form.elements.confirmed.checked);
    if(nova()) button.classList.toggle('awg-danger',remove || rollback);
    server.disabled = pending || server.dataset.awgBusy === '1';
    server.dataset.runtimeBusy = pending || running || uncertain || jobUnknown ? '1' : '0';
    find('protocol-refresh').disabled = pending || checking;
    find('protocol-generations').hidden = !!prepared;
    if(rollback && ['2.0','3.1'].includes(rollbackGeneration))form.querySelector(`input[name="generation"][value="${rollbackGeneration}"]`).checked=true;
    form.querySelectorAll('input').forEach(input => { input.disabled = pending || running; });
    const password = form.elements.password;
    find('protocol-password').hidden = action === 'verify';
    password.required = action !== 'verify'; password.disabled = action === 'verify' || pending || running;
    if (action === 'verify') password.value = '';
    find('protocol-submit').textContent = rollback?'Verify and roll back':remove ? 'Uninstall AWG '+prepared : prepared ? 'Run isolated test' : 'Install & verify';
    find('protocol-description').textContent = rollback?'Stop interfaces and disable boot activation. With existing interfaces only their original generation is allowed. The candidate is verified before activation.':remove ? 'Stop interfaces and disable boot activation. Interface files, keys, Go, WireGuard and the database are retained. Reinstall the original generation before use.' : prepared ? `Verify AWG ${prepared} without changing live interfaces.` : 'Install and automatically verify one runtime generation. Existing WireGuard interfaces remain unchanged.';
    find('protocol-confirm').textContent = rollback?'I authorize offline runtime replacement and have a current backup.':remove ? 'I authorize removing the runtime, keeping interface configurations offline.' : prepared ? 'I authorize a temporary runtime test isolated from production interfaces.' : 'Authorize installation and the isolated verification test.';
  }
  function syncInventory(force=false){const sig=JSON.stringify([server.value,prepared,running,uncertain,jobUnknown,find('test-readiness').textContent]);if(force||sig!==inventorySignature){inventorySignature=sig;document.dispatchEvent(new Event('awg-runtime-status'));}}
  function render(data) {
    const awg = data.inventory?.amneziawg || {};
    const wg = data.inventory?.wireguard || {};
    const state = data.job?.state;
    uncertain=false;jobUnknown=state==='unknown';
    running = !!state && !['completed','failed','unknown'].includes(state);
    prepared = ['2.0','3.1'].includes(awg.prepared_generation) ? awg.prepared_generation : '';
    rollbackGeneration=['2.0','3.1'].includes(awg.rollback_generation)?awg.rollback_generation:'';
    if(!rollbackGeneration&&form.elements.operation.value==='rollback')form.elements.operation.value='verify';
    available = !!prepared || (!awg.system_tools_present && awg.state === 'not_prepared');
    find('wg-state').textContent = wg.tools_present ? 'Tools detected' : 'Tools not detected';
    find('awg-state').textContent = prepared ? `AWG ${prepared} prepared` : awg.system_tools_present ? 'External runtime detected' : 'Not prepared';
    const version=find('awg-version'), releases=find('awg-release-list');
    const installed=awg.prepared_release || {};
    if(version)version.textContent=prepared && installed.runtime ? `Runtime ${installed.runtime} · Tools ${installed.tools||'unknown'}` : '';
    if(releases){
      releases.replaceChildren();
      for(const [generation,release] of Object.entries(awg.available_releases||{})){
        const item=document.createElement('div'), name=document.createElement('strong'), info=document.createElement('small');
        name.textContent='AWG '+generation; info.textContent=`Runtime ${release.runtime} · Tools ${release.tools}`;item.append(name,info);releases.append(item);
      }
    }
    const verified = data.verified === true || (data.verified === undefined && prepared && state === 'completed' && data.job?.generation === prepared && String(data.job?.message || '').startsWith('Isolated runtime test passed.'));
    find('protocol-state').textContent = jobUnknown?'Status unknown':running ? 'Running' : prepared ? (verified ? 'Ready' : 'Unverified') : state === 'failed' ? 'Failed' : awg.system_tools_present ? 'External runtime' : 'Not prepared';
    find('protocol-description').textContent = prepared ? `Verify AWG ${prepared} without changing live interfaces.` : awg.system_tools_present ? 'An external runtime exists. Automatic replacement is disabled.' : 'Install and automatically verify one runtime generation. Existing WireGuard interfaces remain unchanged.';
    if (prepared) form.querySelector(`input[name="generation"][value="${prepared}"]`).checked = true;
    if (data.job) message(stages[state] || 'Operation', String(data.job.message || '').replace(' Production AWG management remains disabled.', ''), running);
    else message(prepared ? 'Ready for verification' : 'No operation running', prepared ? 'Run the isolated runtime test to check compatibility.' : 'Select a generation to install and verify.');
    find('runtime-readiness').textContent = prepared ? `AWG ${prepared} prepared` : 'Not prepared';
    find('test-readiness').textContent = running ? (state === 'testing' ? 'Verifying…' : 'Pending') : verified ? 'Last recorded test passed' : prepared ? 'Verification required' : 'Runtime required';
    tone('wireguard', wg.tools_present ? 'good' : 'warn');
    tone('runtime', prepared ? 'good' : state==='failed' ? 'bad' : 'warn');
    tone('verification', running ? 'neutral' : verified ? 'good' : state==='failed' ? 'bad' : 'warn');
    find('protocol-journal').textContent = data.journal || '';
    put('nova-runtime-installed',find('awg-state').textContent);put('nova-runtime-verified',find('test-readiness').textContent);
    put('nova-diag-wg',find('wg-state').textContent);put('nova-diag-runtime',find('awg-state').textContent);put('nova-diag-verified',find('test-readiness').textContent);
    put('nova-diagnostic-updated','Checked '+new Date().toLocaleTimeString());
    find('copy-journal').textContent='Copy command';
    controls();
  }
  async function request(url, options = {}) {
    const response = await fetch(url, {credentials:'same-origin',cache:'no-store',...options});
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.ok) throw new Error(data.message || `Request failed (${response.status}).`);
    return data;
  }
  async function refresh() {
    clearTimeout(timer);
    if (pending || checking) return;
    checking=true;controls();put('nova-diagnostic-updated','Checking server…');
    const requestRevision = ++revision;
    const target = server.value;
    try {
      const data = await request('/api/settings/protocols?node_id='+encodeURIComponent(target));
      if (requestRevision !== revision) return;
      render(data);
    } catch (error) {
      if (requestRevision !== revision) return;
      available = false;uncertain=true;
      put('nova-diagnostic-updated','Status unavailable · refresh to retry');
      for(const key of ['nova-runtime-installed','nova-runtime-verified','nova-diag-wg','nova-diag-runtime','nova-diag-verified'])put(key,'Unavailable');
      resetTones(); find('awg-version').textContent='';
      find('protocol-state').textContent = 'Unavailable';
      find('runtime-readiness').textContent = 'Unavailable'; find('test-readiness').textContent = 'Unavailable';
      find('protocol-journal').textContent = '';
      find('wg-state').textContent = 'Unavailable'; find('awg-state').textContent = 'Unavailable';
      message('Status unavailable',error.message);
      controls();
    }
    finally {if(requestRevision===revision){checking=false;controls();syncInventory();}}
    if ((running || (reviewJob && uncertain)) && requestRevision === revision) timer = setTimeout(refresh,4000);
  }
  server.addEventListener('change',() => {
    ++revision;
    clearTimeout(timer);
    checking=false;uncertain=false;reviewJob=false;jobUnknown=false;available = false; running = false; prepared = ''; rollbackGeneration=''; lastError=''; interfaceCount=null; controllerEnabled=false;
    form.reset(); if(runtimeDialog.open)runtimeDialog.close(); if(diagnosticDialog.open)diagnosticDialog.close();
    resetTones(); find('awg-version').textContent='';
    find('protocol-state').textContent = 'Checking';
    find('wg-state').textContent = 'Checking'; find('awg-state').textContent = 'Checking';
    find('runtime-readiness').textContent = 'Checking'; find('test-readiness').textContent = 'Checking';
    find('protocol-journal').textContent = '';
    for(const key of ['nova-runtime-installed','nova-runtime-verified','nova-diag-wg','nova-diag-runtime','nova-diag-verified'])put(key,'Checking');
    message('Checking server','Reading runtime inventory.');
    controls(); refresh();
  });
  form.addEventListener('submit',async event => {
    event.preventDefault();
    if (pending || running || !available || checking || uncertain || jobUnknown || server.dataset.awgBusy === '1' || button.disabled || !form.elements.confirmed.checked) return;
    const data = new FormData(form);
    const payload = {generation:operation()==='rollback'?rollbackGeneration:prepared || data.get('generation'),node_id:server.value,action:operation(),password:data.get('password'),confirmed:data.get('confirmed')==='on'};
    ++revision; clearTimeout(timer);
    pending = true; lastError='';reviewJob=nova();
    controls();
    message('Starting operation','Submitting the independent maintenance job.',true);
    if(nova())document.dispatchEvent(new CustomEvent('awg-runtime-operation',{detail:{active:true,label:({verify:'Verifying AWG runtime',prepare:'Preparing AWG runtime',remove:'Removing AWG runtime',rollback:'Restoring AWG runtime'})[payload.action]||'Starting AWG operation',target:server.selectedOptions[0]?.textContent||server.value}}));
    try {
      render(await request('/api/settings/protocols/prepare',{method:'POST',headers:{'Content-Type':'application/json','X-CSRFToken':document.querySelector('meta[name="csrf-token"]')?.content || '',...window.csrfHeaders?.(true)},body:JSON.stringify(payload)}));
      if(!nova())runtimeDialog.close();
    } catch (error) {
      lastError = error.message;reviewJob=false;uncertain=true;
      message('Request not confirmed',error.message+' Check current status before retrying.');
      // An HTTP 409/403 rejects the operation, not the installed runtime.
      // Keep the dialog usable and refresh inventory independently.
      form.elements.operation.value='verify';
    } finally {
      document.dispatchEvent(new CustomEvent('awg-runtime-operation',{detail:{active:false}}));
      form.elements.password.value=''; form.elements.confirmed.checked=false; pending=false; controls();
      if (lastError) await refresh();
      else {syncInventory(true);if (running) timer=setTimeout(refresh,4000);}
    }
  });
  form.querySelectorAll('[name=operation]').forEach(el=>el.addEventListener('change',()=>{form.elements.password.value='';form.elements.confirmed.checked=false;controls();}));
  find('nova-runtime')?.addEventListener('click',()=>find('open-runtime').click());
  find('nova-diagnostics')?.addEventListener('click',()=>find('open-diagnostics').click());
  form.elements.confirmed.addEventListener('change',controls);
  find('nova-runtime-refresh').addEventListener('click',refresh);
  find('nova-diagnostic-refresh').addEventListener('click',refresh);
  find('open-runtime').addEventListener('click',()=>{if(pending||(!nova()&&running)||server.dataset.awgBusy==='1')return;reviewJob=running;form.elements.operation.value='verify';form.elements.confirmed.checked=false;controls();find('runtime-target').textContent=server.selectedOptions[0]?.textContent||'';runtimeDialog.showModal();if(nova())refresh();});
  find('open-diagnostics').addEventListener('click',()=>{find('diagnostics-target').textContent=server.selectedOptions[0]?.textContent||'';diagnosticDialog.showModal();if(nova())refresh();});
  find('close-runtime').addEventListener('click',()=>{if(!pending)runtimeDialog.close();});
  runtimeDialog.addEventListener('cancel',event=>{if(pending)event.preventDefault();});
  runtimeDialog.addEventListener('close',()=>{reviewJob=false;form.elements.password.value='';form.elements.confirmed.checked=false;controls();});
  find('close-diagnostics').addEventListener('click',()=>diagnosticDialog.close());
  find('protocol-refresh').addEventListener('click',refresh);
  find('copy-journal').addEventListener('click',async () => {
    const button = find('copy-journal');
    try { await navigator.clipboard.writeText(find('protocol-journal').textContent);button.textContent='Copied'; }
    catch (_) { button.textContent='Select command to copy'; }
  });
  document.addEventListener('awg-interface-busy',controls);
  document.addEventListener('awg-interface-inventory', event => {
    if(event.detail?.server !== server.value) return;
    interfaceCount=Number.isInteger(event.detail.count)?event.detail.count:null;controllerEnabled=event.detail.controllerEnabled===true;controls();
  });
  controls(); refresh();
})();
