(() => {
  'use strict';
  const root=document.querySelector('.rb-page');if(!root)return;
  const scopedHeaders=()=>({'Accept':'application/json',...(root.dataset.rbAccount?{'X-Reseller-Account':root.dataset.rbAccount}:{})});
  let generatedFile=null,historyRequest=0;
  const historyList=root.querySelector('.rb-history'),historyStatus=root.querySelector('[data-rb-history-status]');
  async function refreshHistory(){
    const revision=++historyRequest;historyStatus.dataset.error='false';historyStatus.textContent='Refreshing…';
    try{const response=await fetch(root.dataset.historyUrl,{credentials:'same-origin',cache:'no-store',headers:scopedHeaders()});if(!response.ok)throw Error();const data=await response.json();if(revision!==historyRequest)return;if(!Array.isArray(data.items))throw Error();
      const rows=data.items.map(entry=>{const row=document.createElement('div'),time=document.createElement('time'),detail=document.createElement('span');row.className='rb-history-row';time.dateTime=entry.at;time.dataset.rpTime='';time.textContent=window.rpHumanDate?.(entry.at)||entry.at;detail.textContent=entry.details;row.append(time,detail);return row;});
      if(!rows.length){const empty=document.createElement('p');empty.textContent='No backup generation records yet.';rows.push(empty);}historyList.replaceChildren(...rows);historyStatus.textContent='';window.rpRefreshDates?.();
    }catch(_){if(revision===historyRequest){historyStatus.dataset.error='true';historyStatus.textContent='Could not refresh history. Try again.';}}
  }
  root.querySelector('[data-rb-refresh]').addEventListener('click',refreshHistory);
  const tabs=[...document.querySelectorAll('[data-rb-tab]')];
  function selectTab(tab){tabs.forEach(item=>{const active=item===tab;item.setAttribute('aria-selected',String(active));item.tabIndex=active?0:-1;document.getElementById('rb-panel-'+item.dataset.rbTab).hidden=!active;});if(tab.dataset.rbTab==='history')refreshHistory();}
  tabs.forEach((tab,index)=>{tab.onclick=()=>selectTab(tab);tab.onkeydown=e=>{let next;if(e.key==='ArrowRight')next=(index+1)%tabs.length;else if(e.key==='ArrowLeft')next=(index+tabs.length-1)%tabs.length;else if(e.key==='Home')next=0;else if(e.key==='End')next=tabs.length-1;else return;e.preventDefault();selectTab(tabs[next]);tabs[next].focus();};});
  const initial=new URLSearchParams(location.search).get('view');const initialTab=tabs.find(t=>t.dataset.rbTab===initial);if(initialTab)selectTab(initialTab);
  document.querySelectorAll('[data-rb-download]').forEach(button => {
    button.addEventListener('click', async event => {
      event.preventDefault();
      if (button.getAttribute('aria-disabled') === 'true') return;
      const label=button.querySelector('span'),original=label.textContent;
      const status=button.closest('.rb-card,.rb-export').querySelector('.rb-result');
      const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),90000);
      button.setAttribute('aria-disabled','true');button.setAttribute('aria-busy','true');label.textContent='Preparing…';status.textContent='';
      try {
        const response=await fetch(button.href,{credentials:'same-origin',cache:'no-store',signal:controller.signal,headers:scopedHeaders()});
        if(!response.ok)throw Error('Could not prepare this download. Try again.');
        const mime=response.headers.get('Content-Type')||'';
        const expected=button.closest('#rb-panel-export')?'application/json':'application/zip';
        if(!mime.includes(expected))throw Error('Unexpected backup response. Sign in again and retry.');
        const blob=await response.blob(),url=URL.createObjectURL(blob),link=document.createElement('a');
        const filename=(response.headers.get('Content-Disposition')||'').match(/filename="?([A-Za-z0-9_.-]+)"?/i)?.[1];
        link.href=url;link.download=filename||button.download;document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);
        status.dataset.error='false';const created=response.headers.get('X-Backup-Created-At');
        status.textContent=created?`Backup generated · ${window.rpHumanDate?.(created)||created} · ${Math.ceil(blob.size/1024)} KiB. Check your downloads.`:'Download prepared. Check your browser downloads.';
        if(expected==='application/zip'){
          if(response.headers.get('X-Backup-History-Recorded')==='0')status.textContent+=' History could not be recorded; your download is still available.';
          refreshHistory();
          if(document.getElementById('rb-restore')){generatedFile=new File([blob],filename||button.download,{type:'application/zip'});root.querySelector('[data-rb-use-generated]').hidden=false;}
        }
      }catch(error){status.dataset.error='true';status.textContent=error.name==='AbortError'?'Download timed out. Try again.':error.message;}
      finally{clearTimeout(timer);button.removeAttribute('aria-disabled');button.removeAttribute('aria-busy');label.textContent=original;}
    });
  });
  const form=document.getElementById('rb-restore');if(!form)return;
  let busy=false,verifiedFile=null,inspectionController=null,selection=0,inspectionData=null;
  const input=form.querySelector('[type=file]'),button=form.querySelector('button[type=submit]'),status=document.getElementById('rb-result');
  const inspectButton=document.getElementById('rb-inspect-btn'),clearButton=document.getElementById('rb-file-clear'),inspection=document.getElementById('rb-inspection');
  const policy=document.getElementById('rb-policy'),actions=document.getElementById('rb-restore-actions'),complete=document.getElementById('rb-complete');
  const resume=form.querySelector('[value=resume]'),paused=form.querySelector('[value=paused]');
  const valid=()=>input.files[0]&&input.files[0].size>0&&input.files[0].size<=8*1024*1024;
  function node(tag,cls,text){const el=document.createElement(tag);if(cls)el.className=cls;if(text!=null)el.textContent=text;return el;}
  function icon(name){const el=node('i','fas '+name);el.setAttribute('aria-hidden','true');return el;}
  function step(name){const steps=[...form.querySelectorAll('[data-step]')],index=steps.findIndex(x=>x.dataset.step===name);steps.forEach((el,i)=>{el.classList.toggle('is-done',i<index);if(i===index)el.setAttribute('aria-current','step');else el.removeAttribute('aria-current');});}
  function resetReview(){verifiedFile=null;inspectionData=null;inspection.hidden=true;policy.hidden=true;actions.hidden=true;complete.hidden=true;button.disabled=true;resume.disabled=true;paused.checked=true;}
  const updateFile=()=>{
    ++selection;inspectionController?.abort();resetReview();step('file');
    const file=input.files[0];document.getElementById('rb-file-name').textContent=file?.name||'Choose a backup file';
    document.getElementById('rb-file-detail').textContent=file?`${(file.size/1024).toFixed(1)} KiB · Ready for inspection`:'Encrypted ZIP or legacy JSON · up to 8 MiB';
    clearButton.hidden=!file;status.dataset.error=String(!!file&&!valid());status.textContent=file&&!valid()?'Choose a non-empty ZIP or JSON backup (maximum 8 MiB).':'';inspectButton.disabled=!valid()||busy;
  };
  function summary(data){
    const header=node('div','rb-inspect-header');const symbol=node('span','rb-verified-symbol');symbol.append(icon('fa-shield-halved'));const copy=node('div');copy.append(node('strong','rb-verified','Verified for this account'),node('small',null,data.created_at?'Created '+(window.rpHumanDate?.(data.created_at)||data.created_at):'Archive authenticated'));header.append(symbol,copy,node('span','rb-inspect-tag',data.mode==='customer-recovery'?'Recovery archive':'Settings archive'));
    const facts=node('div','rb-recovery-metrics');
    for(const [label,value,glyph,tone] of [['Customers',data.customers,'fa-users','violet'],['Peers',data.peers,'fa-network-wired','blue'],['Subscriptions',data.subscriptions,'fa-layer-group','mint'],['Peers to recreate',data.recreated_peers,'fa-clock-rotate-left','amber']]){if(value==null)continue;const item=node('div','rb-recovery-metric');item.dataset.tone=tone;const badge=node('span');badge.append(icon(glyph));const words=node('div');words.append(node('small',null,label),node('strong',null,String(value)));item.append(badge,words);facts.append(item);}
    const details=node('div','rb-inspect-details');const contents=node('div','rb-inspect-includes');contents.append(node('strong',null,'Archive contents'));for(const field of data.fields||[]){const row=node('span');row.append(icon('fa-check'),document.createTextNode(field));contents.append(row);}details.append(contents);
    if(data.mode==='customer-recovery'){
      const states=node('div','rb-inspect-states');states.append(node('strong',null,'Recovered customer access'));
      for(const [label,count,tone] of [['Previously enabled',data.previously_enabled,'mint'],['Paused or mixed',data.previously_paused,'amber'],['Unknown (older archive)',data.unknown_state,'slate'],['Existing · unchanged',data.existing_customers,'blue']]){if(count==null)continue;const row=node('div');row.dataset.tone=tone;row.append(node('span',null,label),node('b',null,String(count)));states.append(row);}details.append(states);
    }
    const notice=node('p','rb-inspect-note',data.notice||'Settings-only backup: existing customers only.');inspection.replaceChildren(header,facts,details,notice);
  }
  const inspect=async()=>{
    if(!valid()||busy)return;
    const file=input.files[0],revision=++selection;inspectionController?.abort();resetReview();step('inspect');inspectButton.disabled=true;status.textContent='';
    inspection.hidden=false;inspection.dataset.error='false';const loading=node('div','rb-inspect-loading');loading.append(icon('fa-circle-notch'),node('span',null,'Checking archive and customer ownership…'));inspection.replaceChildren(loading);
    const controller=new AbortController();inspectionController=controller;const timer=setTimeout(()=>controller.abort(),90000);
    try{
      const response=await fetch(form.dataset.inspect,{method:'POST',body:new FormData(form),credentials:'same-origin',headers:scopedHeaders(),signal:controller.signal});const data=await response.json().catch(()=>null);
      if(!response.ok||!data?.ok)throw Error(data?.error||data?.message||(response.status===403?'Your account does not have permission to restore this backup.':response.status===401||response.redirected?'Your session expired. Sign in again and select the file.':`Unable to verify this backup (HTTP ${response.status}).`));
      if(revision!==selection)return;verifiedFile=file;inspectionData=data;summary(data);document.getElementById('rb-file-detail').textContent=`${(file.size/1024).toFixed(1)} KiB · Inspection complete`;step('restore');actions.hidden=false;
      if(data.mode==='customer-recovery'){
        policy.hidden=false;const count=Number(data.previously_enabled)||0;const allowed=form.dataset.canResume==='true'&&count>0;resume.disabled=!allowed;
        document.getElementById('rb-resume-detail').textContent=allowed?`${count} customer(s) with recorded enabled state. WireGuard only; current limits and worker checks still apply.`:count?'Administrator must allow access control.':'No fully recreated customers with a recorded enabled state.';
        // Explicit choice defaults to paused; no unexpected network changes.
        paused.checked=true;
      }
      button.disabled=false;
    }catch(error){if(revision!==selection)return;inspection.dataset.error='true';inspection.textContent=error.name==='AbortError'?'Backup check timed out. Retry inspection.':error.message;}
    finally{clearTimeout(timer);if(revision===selection)inspectButton.disabled=!valid()||busy;}
  };
  input.addEventListener('change',updateFile);inspectButton.addEventListener('click',inspect);
  root.querySelector('[data-rb-use-generated]').addEventListener('click',()=>{if(!generatedFile||busy)return;try{const transfer=new DataTransfer();transfer.items.add(generatedFile);input.files=transfer.files;selectTab(tabs.find(t=>t.dataset.rbTab==='restore'));updateFile();inspectButton.focus();}catch(_){selectTab(tabs.find(t=>t.dataset.rbTab==='restore'));status.textContent='Select the downloaded archive to inspect it.';}});
  clearButton.onclick=()=>{if(busy)return;input.value='';updateFile();};
  let progress;
  function showProgress(){
    if(!progress){progress=node('dialog','rb-restore-progress');progress.setAttribute('aria-labelledby','rb-progress-title');progress.innerHTML='<div class="rb-progress-art" aria-hidden="true"><i class="fas fa-box-archive"></i><span></span></div><h2 id="rb-progress-title">Recovering customers</h2><p role="status" aria-live="polite">Validating archive and restoring database records…</p><small>Keep this page open. Activation, if selected, is tracked separately.</small>';progress.addEventListener('cancel',e=>e.preventDefault());document.body.append(progress);}
    progress.showModal();
  }
  form.addEventListener('submit',async event=>{
    event.preventDefault();if(busy||verifiedFile!==input.files[0]||!valid()||!form.reportValidity())return;
    busy=true;button.disabled=true;inspectButton.disabled=true;clearButton.disabled=true;const controller=new AbortController();let timer;let submitted=false;
    const resumeSelected=!policy.hidden&&resume.checked&&!resume.disabled;
    try{
      const accepted=window.wgConfirm?await window.wgConfirm({section:'backup',title:'Restore customers?',body:resumeSelected?'Recover this archive and queue previously enabled customers for activation. Current limits still apply; unknown or paused states stay paused.':'Recover this archive. Recreated customers will remain paused; existing access states and consumed traffic are preserved.',okText:'Restore customers',cancelText:'Cancel'}):false;
      if(!accepted)return;
      const body=new FormData(form);body.set('recovery_policy',resumeSelected?'resume':'paused');input.disabled=true;form.setAttribute('aria-busy','true');paused.disabled=true;resume.disabled=true;showProgress();status.textContent='';submitted=true;
      timer=setTimeout(()=>controller.abort(),120000);
      const response=await fetch(form.action,{method:'POST',body,credentials:'same-origin',headers:scopedHeaders(),signal:controller.signal});const data=await response.json().catch(()=>null);
      if(!response.ok||!data?.ok)throw Error(data?.error||data?.message||'Restore could not be confirmed. Check your customers before retrying.');
      status.dataset.error='false';const queued=Number(data.activation_queued)||0,skipped=Number(data.activation_skipped)||0;
      status.textContent=`Recovery completed for ${data.restored} customers. ${queued?`${queued} activation request(s) queued; check Operations for confirmation.`:'Recreated customers remain paused until activated.'}${skipped?` ${skipped} could not be queued.`:''}${data.activation_note?' '+data.activation_note:''}`;
      complete.hidden=false;document.getElementById('rb-operations-link').hidden=!queued;
    }catch(error){status.dataset.error='true';status.textContent=error.name==='AbortError'?'Recovery result is unknown. Check customer lists and Operations before retrying.':error.message||'Restore could not be confirmed. Check customers before retrying.';}
    finally{clearTimeout(timer);progress?.close();busy=false;form.removeAttribute('aria-busy');input.disabled=false;clearButton.disabled=false;paused.disabled=false;inspectButton.disabled=!valid();
      if(submitted){verifiedFile=null;button.disabled=true;policy.hidden=true;actions.hidden=true;}else{button.disabled=!valid()||verifiedFile!==input.files[0];resume.disabled=form.dataset.canResume!=='true'||!(Number(inspectionData?.previously_enabled)>0);}
    }
  });
})();
