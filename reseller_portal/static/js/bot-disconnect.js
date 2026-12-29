document.addEventListener('click', async event => {
  const open=event.target.closest('[data-disconnect-open]');
  if(open){
    const dialog=open.closest('[data-disconnect-area]').querySelector('dialog');
    if(!window.wgConfirm){dialog.showModal();return;}
    if(open.dataset.confirming)return;
    open.dataset.confirming='1';
    try{if(await window.wgConfirm({title:dialog.querySelector('h2').textContent,body:dialog.querySelector('p').textContent,okText:'Disconnect bot',cancelText:'Keep connected',variant:'danger'})&&open.isConnected)dialog.querySelector('form').requestSubmit();}finally{delete open.dataset.confirming;}
    return;
  }
  const cancel=event.target.closest('[data-disconnect-cancel]');
  if(cancel)cancel.closest('dialog').close();
});

// Plan shop: update the connection studio in place (workspace bot has its own handler).
let shopConnectionBusy=false;
document.addEventListener('submit',async event=>{
  const form=event.target;
  const shop=form.closest('.studio-shop');
  if(!shop||(!form.matches('[data-shop-async]')&&!form.closest('[data-disconnect-area]')))return;
  event.preventDefault();
  if(shopConnectionBusy)return;
  shopConnectionBusy=true;
  const data=event.submitter?new FormData(form,event.submitter):new FormData(form);
  const dialog=form.closest('dialog');if(dialog?.open)dialog.close();
  const controls=[...shop.querySelectorAll('[data-shop-async] button,[data-disconnect-open]')].map(e=>[e,e.disabled]);
  controls.forEach(([e])=>e.disabled=true);
  const feedback=shop.querySelector('[data-shop-feedback]');
  feedback.hidden=false;feedback.textContent=({restart:'Restart requested…',stop:'Stopping bot…',resume:'Starting bot…',disconnect:'Disconnecting bot…'})[data.get('settings_section')]||'Saving bot connection…';
  let result;
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),30000);
  try{
    const response=await fetch(form.action,{method:'POST',credentials:'same-origin',body:data,headers:{Accept:'application/json'},signal:controller.signal});
    result=await response.json().catch(()=>null);
    if(!response.ok||!result?.ok){const message=result?.error||'Change not confirmed. Refresh status before trying again.';result=null;throw Error(message);}
    feedback.textContent=result.message;
    window.toast?.(result.message,'success');
  }catch(error){
    feedback.textContent=error.name==='AbortError'?'Request timed out. Refresh status before retrying.':String(error.message||'Request not confirmed.');
    window.toast?.(feedback.textContent,'error');
  }finally{
    clearTimeout(timer);
    controls.forEach(([e,disabled])=>e.disabled=disabled);
    if(result){
      const token=result.has_token,enabled=result.enabled;
      const set=(selector,text,kind)=>{const node=shop.querySelector(selector);if(node){node.textContent=text;if(kind)node.className=kind;}};
      set('[data-shop-token-status]','Token · '+(token?'Saved':'Not set'),'rp-status '+(token?'ready':'missing'));
      set('[data-shop-connection]',token&&result.username?'@'+result.username:token?'Token saved':'Not connected','finance-chip '+(token&&enabled?'good':'neutral'));
      set('[data-shop-connection-ready]',token?'Token saved':'Setup required','finance-chip '+(token?'good':'neutral'));
      shop.querySelector('[data-disconnect-area]').hidden=!token;
      const input=shop.querySelector('[name="bot_token"]');input.value='';input.placeholder=token?'Saved; leave blank to keep':'Paste a dedicated bot token';
      shop.querySelector('[name="bot_enabled"]').checked=enabled;
      shop.querySelector('[data-shop-test]').disabled=!token;
      shop.querySelector('[data-shop-check-result]').hidden=true;
      shop.querySelectorAll('[data-shop-runtime]').forEach(button=>{
        const action=button.dataset.shopRuntime;
        button.hidden=action==='resume'?(!token||enabled):(token&&!enabled);
        button.disabled=!token;
        button.title=token?({restart:'Restart bot using saved token',stop:'Stop polling and delivery; keep saved token',resume:'Resume bot using saved token'})[action]:'Save a bot token first';
      });
      const health=shop.querySelector('[data-rp-health="telegram"]');
      if(health&&result.telegram)window.NovaWorkerStatus?.render(health,result.telegram);
      for(const row of shop.querySelectorAll('[data-shop-check-name]')){
        const check=result.checks?.find(item=>item.name===row.dataset.shopCheckName);
        if(check){row.querySelector('.rp-status').className='rp-status '+check.state;row.lastElementChild.textContent=check.detail;}
      }
      const rows=[...shop.querySelectorAll('[data-shop-check-name]')];
      const count=shop.querySelector('[data-shop-check-count]');
      if(count)count.textContent=rows.filter(row=>row.querySelector('.rp-status.ready')).length+' / '+rows.length+' ready';
      if(data.get('settings_section')==='disconnect')input.focus({preventScroll:true});
    }
    shopConnectionBusy=false;
  }
});
