(() => {
  'use strict';
  let queue=Promise.resolve(), serial=0;
  // Nova reviews share safe dialog behavior, but use the active workspace's visual language.
  const sections={dashboard:['Dashboard','fa-gauge-high','blue'],peers:['Peers','fa-users','violet'],subscriptions:['Subscriptions','fa-layer-group','violet'],nodes:['Nodes','fa-server','blue'],awg:['AmneziaWG','fa-tower-broadcast','teal'],adguard:['AdGuard','fa-shield-halved','teal'],resellers:['Resellers','fa-handshake','violet'],operations:['Panel Center','fa-stethoscope','blue'],logs:['Activity logs','fa-list-check','amber'],backup:['Backup','fa-database','blue'],settings:['Settings','fa-sliders','violet'],update:['Update Center','fa-code-branch','violet'],account:['Account','fa-user-shield','violet'],telegram:['Telegram','fa-paper-plane','blue'],billing:['Billing','fa-wallet','teal'],security:['Security','fa-lock','amber'],workspace:['Workspace','fa-layer-group','violet']};
  function sectionFor(page=document.body?.dataset.page||''){
    const key=String(page).toLowerCase();
    if(/amnezia|awg/.test(key))return 'awg'; if(/adguard|content.protection/.test(key))return 'adguard';
    if(/subscription/.test(key))return 'subscriptions'; if(/peer|^users$/.test(key))return 'peers';
    if(/nodes?/.test(key))return 'nodes'; if(/operations|health.center/.test(key))return 'operations';
    if(/logs?/.test(key))return 'logs'; if(/backup/.test(key))return 'backup'; if(/update/.test(key))return 'update';
    if(/telegram|bot/.test(key))return 'telegram'; if(/billing|wallet|shop/.test(key))return 'billing'; if(/security/.test(key))return 'security';
    if(/reseller/.test(key))return 'resellers'; if(/settings/.test(key))return 'settings'; if(/index|dashboard/.test(key))return 'dashboard'; return 'workspace';
  }
  function actionFor(title,okText,danger){
    const label=String(title)+' '+String(okText);
    if(/delete|remove|uninstall|clear/.test(label.toLowerCase()))return ['fa-trash-can','Destructive action'];
    if(/restart|reboot/.test(label.toLowerCase()))return ['fa-rotate-right','Restart operation'];
    if(/stop|disable|pause|disconnect|revoke/.test(label.toLowerCase()))return ['fa-stop','Access or service change'];
    if(/restore|rollback|roll back|reset/.test(label.toLowerCase()))return ['fa-clock-rotate-left','Restore or reset'];
    if(/start|enable|activate/.test(label.toLowerCase()))return ['fa-play','Activation'];
    if(/install|update|upgrade/.test(label.toLowerCase()))return ['fa-download','Maintenance'];
    if(/discard|cancel/.test(label.toLowerCase()))return ['fa-xmark','Discard or cancel'];
    return [danger?'fa-triangle-exclamation':'fa-check','Review action'];
  }
  function decorate(dialog,section,title,okText,danger=false){
    if(!dialog)return;const key=sections[section]?section:sectionFor(),[name,icon,color]=sections[key];
    const [actionIcon,actionLabel]=actionFor(title,okText,danger);
    dialog.dataset.novaReview=key;dialog.dataset.reviewColor=color;dialog.dataset.reviewRisk=danger?'danger':'normal';
    // Integrate the section identity into the existing heading. Never append a review card to the footer.
    dialog.querySelectorAll('.nova-review-banner').forEach(el=>el.remove());
    const heading=dialog.querySelector('.panel-confirm-heading,.ag-dialog-head,.awg-review-heading,.ops-confirm__head,.pu-confirm-head,.bk-modal-title-block,.rp-confirm-head');
    if(heading){
      const symbol=heading.querySelector('.panel-dialog-symbol,.ag-dialog-icon,.awg-review-icon,.ops-confirm__icon,.bk-modal-icon');
      if(symbol && !symbol.matches('.ops-confirm__icon')){const glyph=document.createElement('i');glyph.className='fas '+icon;glyph.setAttribute('aria-hidden','true');symbol.replaceChildren(glyph);}
      const kicker=heading.querySelector('.panel-confirm-kicker,.ag-dialog-kicker,.awg-review-heading small');
      if(kicker)kicker.textContent=name.toUpperCase()+' / '+actionLabel.toUpperCase();
      else if(!heading.querySelector('.nova-integrated-kicker')){const label=document.createElement('small');label.className='nova-integrated-kicker';label.textContent=name.toUpperCase()+' / '+actionLabel.toUpperCase();const titleNode=heading.querySelector('h2,h3,strong');if(titleNode)titleNode.before(label);}
    } else {
      let label=dialog.querySelector('.nova-integrated-kicker');if(!label){label=document.createElement('small');label.className='nova-integrated-kicker';dialog.prepend(label);}label.textContent=name.toUpperCase()+' / '+actionLabel.toUpperCase();
    }
  }
  window.WGNovaReview={decorate,sectionFor};
  function show({title='Please confirm',body='',okText='Continue',cancelText='Cancel',value,placeholder='',variant,section}={}) {
    return new Promise(resolve=>{
      const opener=document.activeElement, dialog=document.createElement('dialog'), id='panel-confirm-'+(++serial);
      const root=document.documentElement;const danger=variant==='danger'||(variant!=='normal'&&/\b(delete|remove|revoke|discard|disconnect|reject|cancel order|cancel payment|clear|restore|reset|destroy|disable|rotate|replace)\b/i.test(title+' '+okText+' '+body))||(root.dataset.layout==='nova'&&variant!=='normal'&&/\b(stop|pause|restart)\b/i.test(title+' '+okText+' '+body));
      dialog.className='panel-dialog wg-panel-confirm';dialog.dataset.variant=danger?'danger':'normal';
      dialog.setAttribute('aria-labelledby',id+'-title');dialog.setAttribute('aria-describedby',id+'-body');
      dialog.innerHTML='<form method="dialog"><div class="panel-confirm-heading"><span class="panel-dialog-symbol" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 2.5 20h19L12 3Z M12 9v5m0 3v.1"/></svg></span><div><small class="panel-confirm-kicker"></small><h2></h2></div></div><p></p><label class="panel-dialog-field" hidden><span>Value</span><input autocomplete="off" maxlength="200"></label><footer><button type="button" value="cancel" class="btn secondary"></button><button value="ok" class="btn"></button></footer></form>';
      dialog.querySelector('.panel-confirm-kicker').textContent=(root.dataset.layout==='nova'?'NOVA / ':'')+(danger?'ACTION REVIEW':'CONFIRMATION');
      const heading=dialog.querySelector('h2'),description=dialog.querySelector('p');heading.id=id+'-title';heading.textContent=title;description.id=id+'-body';description.textContent=body;
      const input=dialog.querySelector('input'),field=dialog.querySelector('label');
      if(value!==undefined){field.hidden=false;field.firstElementChild.textContent=title;input.value=value;input.placeholder=placeholder;}
      const no=dialog.querySelector('[value=cancel]'),yes=dialog.querySelector('[value=ok]');no.textContent=cancelText;no.onclick=()=>dialog.close('cancel');yes.textContent=okText;
      dialog.addEventListener('keydown',e=>{if(e.key==='Escape'||e.key==='Enter')e.stopPropagation();});
      dialog.addEventListener('cancel',e=>{e.preventDefault();dialog.close('cancel');});
      dialog.addEventListener('close',()=>{const answer=dialog.returnValue==='ok'?(value===undefined?true:input.value.trim()):(value===undefined?false:null);dialog.remove();if(opener?.isConnected)opener.focus({preventScroll:true});resolve(answer);},{once:true});
      if(root.dataset.layout==='nova')decorate(dialog,section,title==='Please confirm'?body:title,okText,danger);
      document.body.appendChild(dialog);try{dialog.showModal();(value===undefined?no:input).focus();if(value!==undefined)input.select();}catch(e){dialog.remove();resolve(value===undefined?false:null);}
    });
  }
  function enqueue(options){const task=queue.then(()=>show(options));queue=task.catch(()=>{});return task;}
  window.wgConfirm=options=>enqueue(typeof options==='string'?{body:options}:options);
  window.wgPrompt=(title,value='')=>enqueue({title,value,okText:'Save'});
})();
