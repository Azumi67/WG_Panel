(() => {
  'use strict';
  const dialog = document.getElementById('wg-staff-dialog');
  if (!dialog) return;
  const form=document.getElementById('team-account-form');
  const presets={
    monitor:['dashboard','nodes'],
    support:['dashboard','peers','peer_manage','subscriptions','sub_manage'],
    sales:['peers','peer_create','subscriptions','sub_create'],
    clear:[]
  };
  function syncTelegram(){
    if(!form?.elements.telegram_enabled)return;
    const enabled=form.elements.telegram_enabled.checked&&!form.querySelector('[data-team-telegram-fields]').hidden;
    form.querySelector('[data-team-telegram-id]').hidden=!enabled;
    form.elements.telegram_id.required=enabled;
    // Keep the field in the form even when hidden: an explicit unchecked toggle revokes the existing binding.
    form.querySelector('[data-team-bot-summary]').hidden=!enabled;
  }
  function syncCounts(){
    if(!form)return;
    const selected=[...form.querySelectorAll('[name=permissions]:checked')].map(i=>i.value);
    form.querySelector('#access-count').textContent=selected.length+' selected';
    form.querySelectorAll('[data-preset]').forEach(button=>{
      const list=presets[button.dataset.preset];
      button.setAttribute('aria-pressed',String(list.length>0&&list.length===selected.length&&list.every(v=>selected.includes(v))));
    });
    form.querySelectorAll('.wg-team-permission-group').forEach(group=>{
      const n=group.querySelectorAll('input:checked').length;
      group.querySelector('[data-team-grant-count]').textContent=n+' / '+group.querySelectorAll('input').length;
      group.classList.toggle('has-access',n>0);
    });
  }
  document.querySelectorAll('[data-staff-open]').forEach(button => button.addEventListener('click', () => {
    if (form) {
      const mode=button.dataset.staffOpen;
      const edit=mode==='team-edit', reset=mode==='team-reset';
      form.reset();
      form.elements.action.value=edit?'edit':reset?'reset':'create';
      form.elements.id.value=button.dataset.teamId||'';
      form.elements.username.value=button.dataset.teamName||'';
      form.elements.username.readOnly=reset;
      form.querySelector('[data-team-password]').hidden=edit;
      form.elements.password.disabled=edit;
      const tg=form.querySelector('[data-team-telegram-fields]');
      if(tg){
        tg.hidden=reset;tg.disabled=reset;
        form.elements.telegram_id.value=button.dataset.teamTelegram||'';
        form.elements.telegram_enabled.checked=!!button.dataset.teamTelegram;
        form.elements.telegram_id.required=!reset&&form.elements.telegram_enabled.checked;
      }
      const permissions=form.querySelector('.wg-team-permissions');
      form.querySelector('[data-access-hint]').hidden=reset;
      permissions.hidden=reset;permissions.disabled=reset;
      let grants=[];try{grants=JSON.parse(button.dataset.teamGrants||'[]')}catch(_){}
      permissions.querySelectorAll('input').forEach(input=>{input.checked=grants.includes(input.value)});
      document.getElementById('wg-staff-title').textContent=edit?'Edit '+button.dataset.teamName:reset?'Reset password for '+button.dataset.teamName:'New team account';
      document.getElementById('team-submit').textContent=edit?'Save changes':reset?'Reset password':'Create account';
    }
    syncCounts();syncTelegram();if (!dialog.open) dialog.showModal();dialog.querySelector('.wg-team-dialog-scroll')?.scrollTo(0,0);
  }));
  form?.elements.telegram_enabled?.addEventListener('change',()=>{if(!form.elements.telegram_enabled.checked)form.elements.telegram_id.value='';syncTelegram();});
  dialog.querySelectorAll('[data-staff-close]').forEach(button => button.addEventListener('click', () => dialog.close()));
  dialog.addEventListener('close', () => { const password = dialog.querySelector('[name=password]'); if (password) password.value = ''; });
  document.querySelectorAll('[data-staff-revoke]').forEach(form => form.addEventListener('submit', event => {
    if (!window.confirm('Revoke this staff account and end its access?')) event.preventDefault();
  }));
  form?.querySelectorAll('[data-preset]').forEach(button=>button.addEventListener('click',()=>{
    const list=presets[button.dataset.preset];
    form.querySelectorAll('[name=permissions]').forEach(i=>i.checked=list.includes(i.value));
    syncCounts();
  }));
  form?.addEventListener('change',e=>{
    if(e.target.name!=='permissions')return;
    const inputs=e.target.closest('.wg-team-permission-group').querySelectorAll('input');
    const view=inputs[0];
    if(e.target===view&&!view.checked)inputs.forEach(input=>input.checked=false);
    else if(e.target.checked)view.checked=true;
    syncCounts();
  });
  if(form)form.addEventListener('submit',event=>{
    if(form.elements.action.value!=='reset'&&!form.querySelector('[name=permissions]:checked')){
      event.preventDefault();form.querySelector('[name=permissions]')?.focus();window.alert('Choose at least one permission.');
    }
  });
  document.querySelectorAll('[data-team-copy]').forEach(button=>button.addEventListener('click',async()=>{
    const field=document.getElementById(button.dataset.teamCopy);
    try{await navigator.clipboard.writeText(field.value);(button.querySelector('span')||button).textContent='Copied';}
    catch(_){field.focus();field.select();(button.querySelector('span')||button).textContent='Select and copy';}
  }));
})();

(() => {
  const box=document.getElementById('expense-dialog');
  if(!box)return;
  const form=box.querySelector('form'), fields=form.elements;
  function refresh(){
    const price=fields.amount.value.trim(), count=fields.quantity.value;
    const output=box.querySelector('output');
    output.value='—';
    fields.amount.setCustomValidity('');
    if(!/^\d{1,12}(?:\.\d{1,8})?$/.test(price)||!/^\d{1,6}$/.test(count)||Number(count)<1)return;
    const [whole,fraction='']=price.split('.');
    const total=BigInt(whole+fraction.padEnd(8,'0'))*BigInt(count);
    if(total<=0n||total>9000000000000000000n){
      fields.amount.setCustomValidity('Enter a positive price within the supported range.');
      return;
    }
    const cents=String(total%100000000n).padStart(8,'0').replace(/0+$/,'');
    output.value=(total/100000000n).toLocaleString('en-US')+(cents?'.'+cents:'')+' '+fields.currency.value.trim().toUpperCase();
  }
  form.addEventListener('input',refresh);
  document.querySelectorAll('[data-add-cost]').forEach(button=>button.addEventListener('click',()=>{
    form.reset();
    const card=button.closest('.wg-money-overview');
    if(card)fields.currency.value=card.dataset.currency;
    refresh();
    box.showModal();
    box.scrollTop=0;
    form.querySelector('input[type=radio]').focus();
  }));
  box.querySelectorAll('[data-cost-close]').forEach(button=>button.addEventListener('click',()=>box.close()));
})();
document.querySelectorAll("form[data-warning]").forEach(f=>f.addEventListener("submit",e=>{if(!confirm(f.dataset.warning))e.preventDefault()}));
