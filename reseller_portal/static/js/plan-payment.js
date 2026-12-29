(() => {
  'use strict';
  const dialog=document.getElementById('finance-settings'), form=document.getElementById('finance-settings-form');
  if(!dialog||!form)return;
  let source=null, saving=false, currentCurrency=null;
  const message=document.createElement('p');
  message.className='rp-alert';message.hidden=true;message.setAttribute('role','status');
  form.prepend(message);
  document.addEventListener('click',event=>{
    const button=event.target.closest('[data-plan-payment]');
    if(!button||dialog.open)return;
    source=button;message.hidden=true;dialog.showModal();
  });
  const applyCurrency=()=>{if(currentCurrency)document.querySelectorAll('[data-plan-settlement]').forEach(node=>{if(node.textContent!==currentCurrency)node.textContent=currentCurrency;});};
  new MutationObserver(applyCurrency).observe(document.querySelector('.rp-desk'),{childList:true,subtree:true});
  dialog.addEventListener('close',()=>{if(source?.isConnected)source.focus();source=null;});
  form.addEventListener('submit',async event=>{
    event.preventDefault();
    if(saving||!form.reportValidity())return;
    saving=true;
    const save=dialog.querySelector('[type=submit]');save.disabled=true;form.dataset.submitting='true';
    message.hidden=false;message.textContent='Saving payment settings…';
    try{
      const response=await fetch(form.action,{method:'POST',credentials:'same-origin',headers:{'X-Payment-Settings-Dialog':'1','Accept':'application/json'},body:new FormData(form)});
      const result=await response.json().catch(()=>null);
      if(!response.ok||result?.ok!==true)throw Error(result?.error||'Save could not be confirmed. Check your session and current settings before retrying.');
      currentCurrency=result.currency;applyCurrency();
      for(const field of form.elements){
        if(field instanceof HTMLSelectElement){for(const option of field.options)option.defaultSelected=option.selected;}
        else if(field instanceof HTMLInputElement&&(field.type==='checkbox'||field.type==='radio'))field.defaultChecked=field.checked;
        else if(field instanceof HTMLInputElement&&field.type!=='file'||field instanceof HTMLTextAreaElement)field.defaultValue=field.value;
      }
      form.dataset.completed='true';
      const planStatus=source?.closest('.rp-plan-dialog')?.querySelector('[data-plan-status]');
      if(planStatus)planStatus.textContent='Payment settings saved. Your plan draft is unchanged.';
      else if(window.wgToast)window.wgToast('Payment settings saved.','success');
      dialog.close();
    }catch(error){message.textContent=error.message||'Save could not be confirmed.';}
    finally{saving=false;save.disabled=false;delete form.dataset.submitting;}
  });
  dialog.addEventListener('input',()=>{delete form.dataset.completed;});
  dialog.addEventListener('change',()=>{if(dialog.open)delete form.dataset.completed;});
})();
