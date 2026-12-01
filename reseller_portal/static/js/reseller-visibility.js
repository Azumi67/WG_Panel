(() => {
'use strict';
const label = iface => {
    const names = (Array.isArray(iface?.reseller_assignments) ? iface.reseller_assignments : []).map(owner => String(owner.username || '')).filter(Boolean);
    return names.length ? `Reseller · ${names.join(', ')}` : '';
};
const pending = new WeakSet();
const approved = new WeakSet();
function assignments(interfaces) {
    if (document.documentElement.hasAttribute('data-reseller-workspace')) return [];
    return [...new Set(interfaces.filter(Boolean).map(iface => label(iface) ? `${iface.node_name ? iface.node_name + ' / ' : ''}${iface.name || iface.iface || 'Interface'} — ${label(iface)}` : '').filter(Boolean))];
}
async function confirmAssignments(interfaces) {
    const assigned = assignments(interfaces);
    if (!assigned.length) return true;
    if (!window.wgConfirm) return false;
    return await window.wgConfirm({title:'Reseller-assigned interface',body:assigned.join('\n')+'\n\nYou are provisioning from the administrator panel. Continue?',okText:'Continue provisioning'});
}
function guardSubmit(event, getInterfaces) {
    const form = event.target;
    if (approved.delete(form)) return;
    const current = getInterfaces(), warning = assignments(current);
    if (!warning.length && !pending.has(form)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (pending.has(form)) return;
    pending.add(form);
    const submitter = event.submitter;
    const signature = interfaces => JSON.stringify(interfaces.map(i => [i?.id, i?.name, i?.node_id, label(i)]));
    const original = signature(current);
    confirmAssignments(current).then(ok => {
        if (!ok || !form.isConnected || original !== signature(getInterfaces())) return;
        approved.add(form);
        try { form.requestSubmit(submitter || undefined); } finally { approved.delete(form); }
    }).catch(() => {}).finally(() => pending.delete(form));
}
window.WGResellerAssignment = {label, confirm: confirmAssignments, guardSubmit};
const host=document.querySelector('[data-reseller-visibility]');
if(!host||host.dataset.mounted)return;
host.dataset.mounted='true';
const title=document.createElement('label');title.textContent='Show customers';title.htmlFor='reseller-visibility-mode';
const select=document.createElement('select');select.id=title.htmlFor;select.className='input reseller-visibility-select';select.disabled=true;
for(const [value,text] of [['admin','Admin only'],['resellers','Resellers only'],['all','All customers']]){const opt=document.createElement('option');opt.value=value;opt.textContent=text;select.append(opt);}
const status=document.createElement('span');status.className='reseller-visibility-status';status.setAttribute('role','status');status.textContent='Loading…';
host.replaceChildren(title,select,status);
async function request(options={}){const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),12000);try{const res=await fetch('/resellers/resource-visibility',{credentials:'same-origin',cache:'no-store',...options,signal:controller.signal});const data=await res.json();if(!res.ok||!['admin','resellers','all'].includes(data.mode))throw Error();return data;}finally{clearTimeout(timer);}}
function saveHeaders(){
    const headers = new Headers(window.csrfHeaders?.(true) || {});
    const token = headers.get('X-CSRFToken') || document.querySelector('meta[name="csrf-token"]')?.content || document.querySelector('#panel-notifications')?.dataset.csrf || '';
    if (token) headers.set('X-CSRFToken', token);
    headers.set('Content-Type', 'application/json');
    return headers;
}
async function load(){select.disabled=true;try{select.value=(await request()).mode;status.textContent='Filter by customer owner';select.disabled=false;}catch(_){status.textContent='Unavailable · Reload to retry';}}
select.onchange=async()=>{select.disabled=true;status.textContent='Saving…';try{const data=await request({method:'POST',headers:saveHeaders(),body:JSON.stringify({mode:select.value})});select.value=data.mode;status.textContent='Saved';if(host.hasAttribute('data-resource-reload')){location.reload();return;}select.disabled=false;}catch(_){await load();status.textContent='Save not confirmed · '+status.textContent;}};
load();
})();
