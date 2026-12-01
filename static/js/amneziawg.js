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
  let timer, pending = false, running = false, available = false, prepared = '', rollbackGeneration = '', revision = 0, lastError = '', interfaceCount = null, controllerEnabled = false;
  const message = (title, text, busy = false) => {
    find('job-stage').textContent = title;
    find('job-message').textContent = text;
    find('job-progress').hidden = !busy;
    find('diagnostic-stage').textContent = title;
    find('diagnostic-message').textContent = text;
  };
  const runtimeDialog = find('protocol-auth'), diagnosticDialog = find('protocol-diagnostics');
  const operation = () => prepared ? (form.elements.operation.value || 'verify') : 'prepare';
  function controls() {
    const action = operation(), remove = action === 'remove', rollback=action==='rollback';
    const blocked = interfaceCount !== null && interfaceCount > 0;
    const maintenanceBlocked = false;
    find('protocol-constraint').hidden = !blocked || !(remove || rollback);
    find('protocol-constraint').textContent = blocked ? `${interfaceCount} interface(s). Stop them and disable boot activation before uninstalling. Configurations are retained.` : '';
    find('protocol-error').hidden = !lastError;
    find('protocol-error').textContent = lastError;
    find('rollback-option').hidden=server.value!=='local'||!rollbackGeneration||!prepared;
    find('customer-management').textContent = server.value==='local' ? 'Local peers & subscriptions' : controllerEnabled ? 'Remote peers & subscriptions' : 'Test only';
    form.hidden = !available;
    find('protocol-unavailable').hidden = available;
    find('protocol-operation').hidden = !prepared;
    find('open-runtime').disabled = pending || running || server.dataset.awgBusy === '1';
    button.disabled = pending || running || maintenanceBlocked;
    server.disabled = pending || server.dataset.awgBusy === '1';
    server.dataset.runtimeBusy = pending || running ? '1' : '0';
    find('protocol-refresh').disabled = pending;
    find('protocol-generations').hidden = !!prepared;
    if(rollback && rollbackGeneration)form.querySelector(`input[name="generation"][value="${rollbackGeneration}"]`).checked=true;
    form.querySelectorAll('input').forEach(input => { input.disabled = pending || running; });
    const password = form.elements.password;
    find('protocol-password').hidden = action === 'verify';
    password.required = action !== 'verify'; password.disabled = action === 'verify' || pending || running;
    if (action === 'verify') password.value = '';
    find('protocol-submit').textContent = rollback?'Verify and roll back':remove ? 'Uninstall AWG '+prepared : prepared ? 'Run isolated test' : 'Install & verify';
    find('protocol-description').textContent = rollback?'Stop interfaces and disable boot activation. With existing interfaces only their original generation is allowed. The candidate is verified before activation.':remove ? 'Stop interfaces and disable boot activation. Interface files, keys, Go, WireGuard and the database are retained. Reinstall the original generation before use.' : prepared ? `Verify AWG ${prepared} without changing live interfaces.` : 'Install and automatically verify one runtime generation. Existing WireGuard interfaces remain unchanged.';
    find('protocol-confirm').textContent = rollback?'I authorize offline runtime replacement and have a current backup.':remove ? 'I authorize removing the runtime, keeping interface configurations offline.' : prepared ? 'I authorize a temporary runtime test isolated from production interfaces.' : 'Authorize installation and the isolated verification test.';
  }
  function render(data) {
    const awg = data.inventory?.amneziawg || {};
    const wg = data.inventory?.wireguard || {};
    const state = data.job?.state;
    running = !!state && !['completed','failed','unknown'].includes(state);
    prepared = ['2.0','3.1'].includes(awg.prepared_generation) ? awg.prepared_generation : '';
    rollbackGeneration=awg.rollback_generation||'';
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
    find('protocol-state').textContent = running ? 'Running' : prepared ? (verified ? 'Ready' : 'Unverified') : state === 'failed' ? 'Failed' : awg.system_tools_present ? 'External runtime' : 'Not prepared';
    find('protocol-description').textContent = prepared ? `Verify AWG ${prepared} without changing live interfaces.` : awg.system_tools_present ? 'An external runtime exists. Automatic replacement is disabled.' : 'Install and automatically verify one runtime generation. Existing WireGuard interfaces remain unchanged.';
    if (prepared) form.querySelector(`input[name="generation"][value="${prepared}"]`).checked = true;
    if (data.job) message(stages[state] || 'Operation', String(data.job.message || '').replace(' Production AWG management remains disabled.', ''), running);
    else message(prepared ? 'Ready for verification' : 'No operation running', prepared ? 'Run the isolated runtime test to check compatibility.' : 'Select a generation to install and verify.');
    find('runtime-readiness').textContent = prepared ? `AWG ${prepared} prepared` : 'Not prepared';
    find('test-readiness').textContent = running ? (state === 'testing' ? 'Verifying…' : 'Pending') : verified ? 'Last recorded test passed' : prepared ? 'Verification required' : 'Runtime required';
    find('protocol-journal').textContent = data.journal || '';
    controls();
    document.dispatchEvent(new Event('awg-runtime-status'));
  }
  async function request(url, options = {}) {
    const response = await fetch(url, {credentials:'same-origin',cache:'no-store',...options});
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.ok) throw new Error(data.message || `Request failed (${response.status}).`);
    return data;
  }
  async function refresh() {
    clearTimeout(timer);
    if (pending) return;
    const requestRevision = ++revision;
    const target = server.value;
    try {
      const data = await request('/api/settings/protocols?node_id='+encodeURIComponent(target));
      if (requestRevision !== revision) return;
      render(data);
    } catch (error) {
      if (requestRevision !== revision) return;
      available = false;
      find('protocol-state').textContent = 'Unavailable';
      find('runtime-readiness').textContent = 'Unavailable'; find('test-readiness').textContent = 'Unavailable';
      find('protocol-journal').textContent = '';
      find('wg-state').textContent = 'Unavailable'; find('awg-state').textContent = 'Unavailable';
      message('Status unavailable',error.message);
      controls();
    }
    if (running && requestRevision === revision) timer = setTimeout(refresh,4000);
  }
  server.addEventListener('change',() => {
    ++revision;
    clearTimeout(timer);
    available = false; running = false; prepared = ''; rollbackGeneration=''; lastError=''; interfaceCount=null; controllerEnabled=false;
    form.reset(); if(runtimeDialog.open)runtimeDialog.close(); if(diagnosticDialog.open)diagnosticDialog.close();
    find('protocol-state').textContent = 'Checking';
    find('wg-state').textContent = 'Checking'; find('awg-state').textContent = 'Checking';
    find('runtime-readiness').textContent = 'Checking'; find('test-readiness').textContent = 'Checking';
    find('protocol-journal').textContent = '';
    message('Checking server','Reading runtime inventory.');
    controls(); refresh();
  });
  form.addEventListener('submit',async event => {
    event.preventDefault();
    if (pending || running || !available || server.dataset.awgBusy === '1' || button.disabled) return;
    const data = new FormData(form);
    const payload = {generation:operation()==='rollback'?rollbackGeneration:prepared || data.get('generation'),node_id:server.value,action:operation(),password:data.get('password'),confirmed:data.get('confirmed')==='on'};
    ++revision; clearTimeout(timer);
    pending = true; lastError='';
    controls();
    message('Starting operation','Submitting the independent maintenance job.',true);
    try {
      render(await request('/api/settings/protocols/prepare',{method:'POST',headers:{'Content-Type':'application/json','X-CSRFToken':document.querySelector('meta[name="csrf-token"]')?.content || '',...window.csrfHeaders?.(true)},body:JSON.stringify(payload)}));
      runtimeDialog.close();
    } catch (error) {
      lastError = error.message;
      message('Operation not accepted',error.message);
      // An HTTP 409/403 rejects the operation, not the installed runtime.
      // Keep the dialog usable and refresh inventory independently.
      form.elements.operation.value='verify';
    } finally {
      form.elements.password.value=''; form.elements.confirmed.checked=false; pending=false; controls();
      if (lastError) await refresh();
      else if (running) timer=setTimeout(refresh,4000);
    }
  });
  form.querySelectorAll('[name=operation]').forEach(el=>el.addEventListener('change',()=>{form.elements.password.value='';form.elements.confirmed.checked=false;controls();}));
  find('open-runtime').addEventListener('click',()=>{if(pending||running||server.dataset.awgBusy==='1')return;form.elements.operation.value='verify';form.elements.confirmed.checked=false;controls();find('runtime-target').textContent=server.selectedOptions[0]?.textContent||'';runtimeDialog.showModal();});
  find('open-diagnostics').addEventListener('click',()=>{find('diagnostics-target').textContent=server.selectedOptions[0]?.textContent||'';diagnosticDialog.showModal();});
  find('close-runtime').addEventListener('click',()=>{if(!pending)runtimeDialog.close();});
  runtimeDialog.addEventListener('cancel',event=>{if(pending)event.preventDefault();});
  runtimeDialog.addEventListener('close',()=>{form.elements.password.value='';form.elements.confirmed.checked=false;});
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
