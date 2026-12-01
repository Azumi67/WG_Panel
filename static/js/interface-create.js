(() => {
  const form = document.getElementById('iface-create-form');
  if (!form || !document.getElementById('create-iface-btn')) return;
  const wg = form.querySelector('[value="wg"][name="interface_protocol"]');
  const awg = form.querySelector('[value="awg"][name="interface_protocol"]');
  const note = document.getElementById('iface-protocol-status');
  const name = form.elements.name, address = form.elements.address, port = form.elements.listen_port;
  let target = 'local', revision = 0, pending = false, inventory = [], wgDraft = null;
  const scope = value => String(value || 'local');
  const matches = value => target === scope(value);
  function toggle() {
    const selected = awg.checked;
    for (const group of form.querySelectorAll('[data-wg-only]')) {
      group.hidden = selected;
      for (const input of group.querySelectorAll('input')) input.disabled = selected;
    }
    name.pattern = selected ? 'awg[a-z0-9_\\-]{1,11}' : '[A-Za-z0-9_.\\-]{1,32}';
    port.min = selected ? '1024' : '1';
    if (selected) {
      wgDraft = [name.value,address.value,port.value];
      const rows = [...inventory,...(window.IFACES || [])];
      let i=0; while(rows.some(r=>r.name===`awg${i}`)) i++;
      let p=51822; while(rows.some(r=>Number(r.port||r.listen_port)===p)) p++;
      let n=80; while(n<255 && rows.some(r=>String(r.address||'').startsWith(`10.${n}.`))) n++;
      name.value=`awg${i}`; port.value=p<=65535?String(p):''; address.value=n<255?`10.${n}.0.1/24`:'';
    } else if (wgDraft) {
      [name.value,address.value,port.value] = wgDraft; wgDraft=null;
    }
  }
  wg.addEventListener('change',toggle); awg.addEventListener('change',toggle);
  async function open(value) {
    const current=++revision; target=scope(value); inventory=[]; wgDraft=null;
    wg.checked=true; awg.disabled=true; toggle();
    note.textContent='Checking AmneziaWG availability…';
    try {
      const res=await fetch('/api/settings/awg-interfaces?node_id='+encodeURIComponent(target),{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(20000)});
      const data=await res.json();
      if(current!==revision) return;
      if(!res.ok || data.ok!==true) throw Error('Unavailable');
      inventory=Array.isArray(data.interfaces)?data.interfaces:[];
      awg.disabled=data.verified!==true || (target!=='local' && data.controller_enabled!==true);
      note.textContent=awg.disabled?(data.verified!==true?'Install and verify AWG in AmneziaWG settings.':'Enable remote AWG customer management on this node.'):'Both protocols available. AWG interfaces are created stopped; start them after creation.';
    } catch (_) {
      if(current===revision) note.textContent='Could not verify AWG on this server. WireGuard remains available.';
    }
  }
  async function submit(value, after) {
    if(pending || awg.disabled || !matches(value)) {
      if(!pending) window.toastSafe?.('AWG availability or server changed. Reopen the form.','warn');
      return;
    }
    if(!form.reportValidity()) return;
    pending=true;
    const button=form.querySelector('[type="submit"]'); button.disabled=true;
    const loader=window.toastSafe?.('Creating AmneziaWG interface…','info',true);
    const createdName=name.value.trim();
    let created=false;
    try {
      const res=await fetch('/api/settings/awg-interfaces',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRFToken':document.querySelector('meta[name="csrf-token"]')?.content||'',...window.csrfHeaders?.(true)},body:JSON.stringify({action:'create',node_id:target,name:createdName,address:address.value.trim(),port:Number(port.value),confirmed:true,customer_interface:true})});
      const data=await res.json();
      if(!res.ok || data.ok!==true) throw Error(data.message||`HTTP ${res.status}`);
      created=true;
      window.toastSafe?.('AWG interface created. Start it when ready.','success');
      if(matches(document.getElementById('peer-scope')?.value)) await after(createdName);
    } catch (error) {
      window.toastSafe?.(created?'Interface created; refresh the interface list.':`Creation not confirmed: ${error.message}. Check the interface list before retrying.`,'warn',true);
    } finally {pending=false;button.disabled=false;loader?.remove?.();}
  }
  window.interfaceCreateProtocol={open,submit,matches,isAwg:()=>awg.checked,busy:()=>pending};
})();
