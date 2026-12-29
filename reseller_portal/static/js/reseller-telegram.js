(() => {
  let busy=false;
  const page=()=>document.querySelector('.rp-telegram-page');
  function feedback(message,error=false){
    const box=page()?.querySelector('[data-telegram-feedback]');
    if(!box)return;
    box.hidden=false;box.textContent=message;box.setAttribute('role',error?'alert':'status');
    if(error)box.scrollIntoView({block:'nearest'});
    if(document.documentElement.dataset.layout==='nova' && typeof window.toast==='function')window.toast(String(message||''),error?'error':'success');
  }
  function connection(state){
    if(!state)return;
    const root=page();if(root)root.dataset.ntsState=state.state||'missing';
    const poll=root?.querySelector('[data-last-poll]');
    if(poll&&Object.prototype.hasOwnProperty.call(state,'last_poll')){const value=state.last_poll||'—';if(poll.textContent.trim()!==value)poll.textContent=value;}
    const label=page()?.querySelector('[data-command-state]'),detail=page()?.querySelector('[data-command-detail]');
    if(label){label.textContent=state.label;label.className='rp-status '+state.state;}
    if(detail)detail.textContent=state.detail;
    const notice=root?.querySelector('[data-nts-notify-state]');if(notice)notice.textContent=state.label;
  }
  function notificationSummary(){
    const root=page();if(!root)return;
    const panel=root.querySelector('[data-rp-panel="notifications"]');if(!panel)return;
    const master=panel.querySelector('[data-save-toggle="delivery"]'),events=[...panel.querySelectorAll('.rp-event-preferences input:not(:disabled)')];
    const delivery=panel.querySelector('[data-nts-delivery]'),count=panel.querySelector('[data-nts-event-count]');
    if(delivery)delivery.textContent=master?.checked?'On':'Off';
    if(count)count.textContent=events.filter(el=>el.checked).length+' / '+events.length;
  }
  document.addEventListener('DOMContentLoaded',notificationSummary);
  let checking=false;
  async function health(){
    if(document.hidden||busy||checking||!page())return;
    checking=true;const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),5000);
    try{const response=await fetch('/r/api/management-bot/status',{credentials:'same-origin',cache:'no-store',signal:controller.signal});if(response.ok){const state=await response.json();if(!busy)connection(state);}}
    catch(_){}finally{clearTimeout(timer);checking=false;}
  }
  setInterval(health,15000);
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)health();});
  function update(state){
    connection(state.connection);
    const root=page();
    const recipient=root.querySelector('[data-recipient]');if(recipient)recipient.textContent=state.recipient||'Not linked';
    const enable=root.querySelector('[data-save-toggle="bot_enabled"]');
    enable.checked=state.enabled;enable.disabled=!state.has_token;
    root.querySelector('[data-rp-runtime-form]').hidden=!state.has_token;
    root.querySelectorAll('[data-rp-runtime]').forEach(button=>{
      const action=button.dataset.rpRuntime;
      button.hidden=!state.has_token||(action==='resume'?state.enabled:!state.enabled);
      button.disabled=!state.has_token;
    });
    root.querySelector('[data-connection-label]').textContent=state.enabled?'Enabled':'Disabled';
    root.querySelector('[data-connection-help]').textContent=state.has_token?'Enable or pause your connected bot.':'Verify a token below to connect and enable your bot.';
    root.querySelector('[data-connect-submit]').textContent=state.has_token?'Save connection':'Verify & connect';
    const delivery=root.querySelector('[data-save-toggle="delivery"]');
    if(delivery)delivery.checked=state.notifications_enabled;
    root.querySelector('[data-token-status]').textContent = state.has_token ? 'Saved' : 'Not set';
    const alerts = root.querySelector('[data-alert-status]');
    if (alerts) alerts.textContent = state.notifications_enabled ? (state.enabled ? 'On' : 'Paused') : 'Off';
    const username = /^[a-z0-9_]{5,32}$/i.test(state.username || '') ? state.username : '';
    root.querySelector('[data-bot-name]').textContent = username ? '@' + username : 'Telegram connection';
    const open = root.querySelector('[data-open-bot]');
    open.hidden = !username;
    if (username) open.href = 'https://t.me/' + username;
    else open.removeAttribute('href');
    root.querySelector('[data-disconnect-area]').hidden = !state.has_token;
    const input = root.querySelector('[name="token"]');
    input.placeholder = state.has_token ? 'Saved; leave blank to keep' : 'Paste a dedicated bot token';
    if (!state.has_token) input.value = '';
    const poll = root.querySelector('[data-last-poll]');
    if (!state.polled_at) poll.textContent = '—';
    else {
      const time = document.createElement('time');
      time.dataset.rpTime = '';
      time.dateTime = state.polled_at;
      time.textContent = state.polled_at;
      poll.replaceChildren(time);
      window.rpRefreshDates?.();
    }
    const test=root.querySelector('input[name="action"][value="test"]')?.form.querySelector('button');
    if(test)test.disabled=!state.enabled||!state.has_token;
    notificationSummary();
  }
  async function save(form,toggle,submitter){
    if(busy){if(toggle)toggle.checked=!toggle.checked;return;}
    busy=true;
    const desired=toggle?.checked;
    const data=submitter?new FormData(form,submitter):new FormData(form);
    if(toggle){data.set('action',toggle.dataset.saveToggle);data.delete('token');data.delete('enabled');if(desired)data.set('enabled','on');}
    const controls=[...page().querySelectorAll('input,select,button')].map(el=>[el,el.disabled]);
    controls.forEach(([el])=>el.disabled=true);
    const content=page().querySelector('[data-telegram-content]');
    content.inert=true;page().setAttribute('aria-busy','true');
    const overlay=document.createElement('div');overlay.className='rp-operation-loading';overlay.setAttribute('role','status');overlay.setAttribute('aria-live','polite');
    const verifying=!toggle&&Boolean(data.get('token'));
    overlay.innerHTML='<span class="rp-operation-spinner" aria-hidden="true"></span><div><strong></strong><p></p></div>';
    const art=document.createElement('span');art.className='nts-operation-art';art.setAttribute('aria-hidden','true');
    const action=data.get('action');
    const path=action==='notifications'||action==='delivery'?'M5 18h14l-2-4V9a5 5 0 0 0-10 0v5zm5 3a2 2 0 0 0 4 0':action==='disconnect'?'M4 4l16 16M8 11l-2 2a4 4 0 0 0 5 6l2-2m-2-9 2-2a4 4 0 0 1 6 5l-2 2': 'M3 10 21 3l-5 18-5-7-4 3 1-6zm5 1L21 3 11 14';
    art.innerHTML='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="'+path+'"/></svg>';overlay.querySelector('.rp-operation-spinner').after(art);
    overlay.querySelector('strong').textContent=verifying?'Verifying your bot…':({test:'Sending test message…',restart:'Restarting bot…',stop:'Stopping bot…',resume:'Starting bot…',disconnect:'Disconnecting bot…'})[action]||'Saving your settings…';
    overlay.querySelector('p').textContent=verifying?'Checking the bot identity and Telegram connection.':'Please wait for confirmation.';
    page().querySelector('[data-telegram-feedback]').hidden=true;page().querySelector('.rp-header').after(overlay);overlay.scrollIntoView({block:'nearest'});
    const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),35000);
    let state;
    try{
      const response=await fetch(form.getAttribute('action')||location.pathname,{method:'POST',body:data,credentials:'same-origin',headers:{Accept:'application/json'},signal:controller.signal});
      const result=await response.json().catch(()=>null);
      if(!response.ok||!result?.ok)throw Error(result?.error||(response.status===403?'Access is no longer available. Refresh to check your permissions.':'Could not confirm this action. Refresh to check its current status.'));
      state=result;feedback(result.message);
      if(!toggle&&!['test','notifications'].includes(data.get('action'))){const token=form.querySelector('[name="token"]');if(token){token.value='';token.placeholder=result.has_token?'Saved; leave blank to keep':'Paste a dedicated bot token';}}
    }catch(error){
      if(toggle)toggle.checked=!desired;
      feedback(error.name==='AbortError'?'The request timed out. Refresh to check its status before trying again.':error instanceof TypeError?'The panel could not be reached. Your change is not confirmed. Check the connection and reload before retrying.':error.message,true);
    }finally{
      clearTimeout(timer);overlay.remove();content.inert=false;page().removeAttribute('aria-busy');controls.forEach(([el,disabled])=>el.disabled=disabled);busy=false;
      if (state) {
        update(state);
        if (data.get('action') === 'disconnect') page().querySelector('[name="token"]').focus();
      }else notificationSummary();
    }
  }
  document.addEventListener('submit',event=>{
    const form=event.target;
    if(!form.closest('.rp-telegram-page'))return;
    event.preventDefault();
    const dialog = form.closest('dialog');
    if (dialog && dialog.open) dialog.close();
    save(form,null,event.submitter);
  });
  document.addEventListener('change',event=>{
    const toggle=event.target.closest('[data-save-toggle]');
    if(toggle)save(toggle.form,toggle);
    else if(event.target.closest('.rp-event-preferences'))notificationSummary();
  });
})();
