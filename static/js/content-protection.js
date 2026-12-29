(() => {
  'use strict';
  const root=document.getElementById('content-protection');if(!root)return;
  const $=s=>root.querySelector(s), $$=s=>[...root.querySelectorAll(s)];
  // Fail closed before binding events or issuing host requests if an older
  // server-side template is paired with this script. Never silently skip a
  // required control: confirmation and rollback depend on the complete UI.
  const uiRevision='11.10';
  const requiredIds=[
    "ag117-transition", "ag117-worker-card", "ag117-worker-title", "ag115-worker", "ag115-worker-label", "ag116-worker-dialog", "ag116-worker-close", "ag116-worker-state", "ag116-worker-check", "ag116-worker-restart", "ag114-search", "ag114-pager", "ag114-count", "ag114-prev", "ag114-next",
    "ag111-sync-text", "ag111-installed", "ag111-compatible", "ag11-master", "ag11-master-label", "ag105-library-info", "ag-doh-details", "ag105-guide-empty", "ag105-guide-dialog", "ag-engine-update-notice", "ag105-engine-detail", "ag105-engine-title", "ag105-engine-setup",
    "ag-category-results", "ag-category-search", "ag-change-card", "ag-change-info", "ag-change-title", "ag-clear-file", "ag-diagnostics-empty", "ag-doh-auto",
    "ag-doh-auto-row", "ag-doh-builtins", "ag-doh-candidate", "ag-doh-custom", "ag-doh-default", "ag-doh-editor", "ag-doh-exceptions", "ag-doh-extended",
    "ag-doh-extended-ips", "ag-doh-feedback", "ag-doh-fetched", "ag-doh-hosts", "ag-doh-refresh", "ag-doh-review", "ag-doh-review-text", "ag-doh-review-title",
    "ag-doh-running", "ag-doh-save", "ag-doh-state", "ag-doh-unavailable", "ag-doh-use", "ag-doh-v4", "ag-doh-v6", "ag-domain-result",
    "ag-file-disclosure", "ag-file-indicator", "ag-import-cancel", "ag-import-chips", "ag-import-close", "ag-import-title", "ag-library-feedback", "ag-library-grid",
    "ag-library-search", "ag-loading", "ag-loading-time", "ag-loading-title", "ag-loading-text", "ag-operation-stages", "ag-operation-dismiss", "ag-new-list", "ag-running", "ag-running-info", "ag-running-title",
    "ag-selected-count", "ag-setup-capability", "ag-setup-close", "ag-setup-copy", "ag-setup-details", "ag-setup-dialog", "ag-setup-dns", "ag-setup-download",
    "ag-setup-host", "ag-setup-log", "ag-setup-log-state", "ag-setup-note", "ag-setup-open", "ag-setup-refresh", "ag-setup-remote", "ag-setup-remove",
    "ag-setup-required", "ag-setup-start", "ag-setup-state", "ag-tab-library", "ag-tab-protection", "ag7-add", "ag7-admin-close", "ag7-admin-dialog",
    "ag7-admin-title", "ag7-disable", "ag7-draft", "ag7-engine", "ag7-interfaces", "ag7-policies", "ag7-policy-rows", "ag7-resume",
    "ag106-activation", "ag106-activation-title", "ag106-activation-text", "ag106-create-assign", "ag106-definition-cancel", "ag8-category-picks", "ag8-custom", "ag8-definition-close", "ag8-definition-dialog", "ag8-definition-error", "ag8-definition-feedback", "ag8-definition-form", "ag8-definition-save",
    "ag8-definition-title", "ag8-definitions", "ag8-doh", "ag8-dot", "ag8-edit-members", "ag8-edit-profile", "ag8-name", "ag8-persist",
    "ag104-go-policies", "ag102-reset-settings", "ag8-dot-current", "ag8-doh-current", "ag8-persist-current", "ag8-preset", "ag8-refresh-definitions", "ag8-settings-status", "ag8-stage-settings", "cp-advanced", "cp-allow-input", "cp-block-input", "cp-categories",
    "cp-config", "cp-counters", "cp-customer-override", "cp-deadline", "cp-devices", "cp-diagnostic-result", "cp-diagnostics", "cp-dialog",
    "cp-dialog-accept", "cp-dialog-host", "cp-dialog-policy-choices", "cp-dialog-summary", "cp-dialog-text", "cp-dialog-title", "cp-draft-state", "cp-error",
    "cp-error-command", "cp-error-text", "cp-firewall-steps", "cp-go-library", "cp-host-button", "cp-host-hint", "cp-host-menu", "cp-import-category",
    "cp-import-domains", "cp-import-draft", "cp-import-file", "cp-import-mode", "cp-import-mode-help", "cp-import-mode-row", "cp-import-name", "cp-import-name-row",
    "cp-import-result", "cp-import-save", "cp-import-save-label", "cp-import-stage", "cp-install-steps", "cp-interface-count", "cp-list-import", "cp-load-peers",
    "cp-message", "cp-name", "cp-new-profile", "cp-override-row", "cp-peer-editor", "cp-peer-inventory", "cp-peer-results", "cp-peer-search",
    "cp-pending", "cp-persist", "cp-policy-lists", "cp-profile-count", "cp-profiles", "cp-recommended", "cp-recommended-row", "cp-recommended-source",
    "cp-remove-profile", "cp-restrict-doh", "cp-restrict-dot", "cp-select-all", "cp-selected-peers", "cp-setup", "cp-setup-help", "cp-setup-title",
    "cp-state", "cp-stop", "cp-target", "cp-test", "cp-test-domain", "cp-test-profile", "cp-update-lists",
    "cp-verify-active", "cp-verify-result",
  ];
  const requiredSelectors=[".ag-nav", ".ag-actions", ".ag-host-control", ".ag-log-tools", ".ag-mode-step", ".ag-off", ".ag-setup-status", ".ag-target-step", ".ag7-draft-tools", "#ag-diagnostics-empty h2", "#ag-diagnostics-empty p", "#cp-list-import .ag-list-fields", "[data-cp-action=apply]", "input[name=cp-preset]", "#ag-panel-protection", "#ag-panel-library", "#ag-panel-enforcement", "#ag-panel-diagnostics", "#ag-panel-settings"];
  const missing=[...requiredIds.filter(id=>!$('#'+id)),...requiredSelectors.filter(selector=>!$(selector))];
  const actualRevision=$('.ag-console')?.dataset.agUiRevision||'legacy';
  if(actualRevision!==uiRevision||missing.length){
    const warning=document.createElement('div');warning.className='ag-error';warning.setAttribute('role','alert');
    warning.style.cssText='padding:14px;margin:12px 0;border:1px solid #b86d76;border-radius:8px;';
    const title=document.createElement('strong');title.textContent='AdGuard interface update incomplete';
    const detail=document.createElement('p');detail.textContent='The server is serving mismatched AdGuard files. Install the complete 11.10 update, restart the web panel and refresh this page. No new protection operation was started.';
    warning.append(title,detail);root.prepend(warning);
    $$('button,input,select,textarea').forEach(el=>{el.disabled=true;});
    console.error('[AdGuard] UI compatibility mismatch', {expected:uiRevision,actual:actualRevision,missing});
    return;
  }


  const transition=document.getElementById('ag117-transition');
  let transitionTimer=null;
  function transitionState(phase,direction,title,detail,review=false){
    if(!transition)return;
    clearTimeout(transitionTimer);transition.hidden=false;transition.dataset.phase=phase;transition.dataset.direction=direction;
    transition.querySelector('#ag117-transition-title').textContent=title;
    transition.querySelector('#ag117-transition-detail').textContent=detail;
    transition.querySelector('#ag117-transition-close').hidden=phase==='working';
    transition.querySelector('#ag117-transition-review').hidden=!review;
    if(document.documentElement.dataset.layout==='nova'){
      const box=$('#ag-loading');
      if(box){
        if(phase==='working'&&box.hidden){box.hidden=false;box.dataset.state='working';$('#ag-loading-title').textContent=title;$('#ag-loading-text').textContent=detail;$('#ag-operation-dismiss').hidden=true;$('#ag-operation-stages').hidden=true;$('#ag-operation-details').hidden=true;$('#ag-loading-time').textContent='Starting';}
        if(phase==='error'||phase==='verify'){box.hidden=false;box.dataset.state='review';$('#ag-loading-title').textContent=title;$('#ag-loading-text').textContent=detail;$('#ag-operation-dismiss').hidden=false;$('#ag-operation-stages').hidden=true;}
        if(phase==='done'&&!box.hidden){box.dataset.state='completed';$('#ag-loading-title').textContent=title;$('#ag-loading-text').textContent=detail;}
        if($('#ag-operation-review'))$('#ag-operation-review').hidden=!review;
      }
    }
    if(phase==='done')transitionTimer=setTimeout(()=>{transition.hidden=true;},4500);
  }
  transition?.querySelector('#ag117-transition-close').addEventListener('click',()=>{clearTimeout(transitionTimer);transition.hidden=true;});
  $('#ag-operation-review')?.addEventListener('click',()=>transition?.querySelector('#ag117-transition-review').click());
  let masterIntent=null,masterAsking=false;
  transition?.querySelector('#ag117-transition-review').addEventListener('click',()=>{showView('protection');$('#cp-pending').scrollIntoView({block:'nearest'});});
  const empty=(rev=null,enhanced=true)=>({doh_revision:rev,name:'Security protection',preset:'security',interfaces:[],blocked:[],allowed:[],scope:'interface',peers:[],categories:[],category_revisions:{},restrict_dot:true,restrict_doh:enhanced});
  let status=null,profiles=[empty()],index=0,busy=false,dirty=false,checked=false,initialized=false,target='local',peerCandidates=[],peerLoading=false,peerLabels={},peerMeta={},peerUnavailable=[],peerErrors=[],peerLoaded=false,importChips=[];
  const msg=(t,state='')=>{const el=$('#cp-message');el.textContent=t;el.dataset.state=state;el.hidden=!state&&['Ready','Not enabled','Confirmed by administrator','Host ready','Protection disabled'].includes(t);};
  const notify=(text,type='info')=>{if(typeof window.toast==='function')window.toast(text,type,{title:'AdGuard',duration:4500});};
  function ask(title,text,accept='Continue',summary=[],policyChoices=[],purpose=''){
    const dialog=$('#cp-dialog');if(dialog.open)return Promise.resolve(false);dialog.classList.toggle('ag105-endpoint-confirm',/endpoint update/i.test(title));
    const panel=$('#cp-dialog-summary');panel.replaceChildren();panel.hidden=!summary.length;for(const [label,value] of summary){const row=document.createElement('div'),l=document.createElement('span'),v=document.createElement('strong');l.textContent=label;v.textContent=value;row.append(l,v);panel.append(row);}
    $('#cp-dialog-host').textContent='Server · '+($('#cp-target').selectedOptions[0]?.textContent||target);$('#cp-dialog-host').hidden=summary.some(x=>x[0]==='Server');dialog.dataset.purpose=purpose;dialog.dataset.tone=purpose==='maintenance'?'maintenance':/disable|turn protection off|remove|delete|uninstall|roll back|discard/i.test(title)?'warning':'normal';$('#cp-dialog-title').textContent=title;$('#cp-dialog-text').textContent=text;$('#cp-dialog-accept').textContent=accept;

    const choices=$('#cp-dialog-policy-choices'),acceptButton=$('#cp-dialog-accept');choices.replaceChildren();choices.hidden=!policyChoices.length;acceptButton.disabled=!!policyChoices.length;
    const selectors=[];for(const policy of policyChoices){const row=document.createElement('label'),label=document.createElement('strong'),sel=document.createElement('select');row.className='ag-policy-choice';label.textContent=policy.name+' · '+policy.interfaces.map(name=>{const counts=status?.reseller_interfaces?.[name];return counts?.conflict?name+' (ownership conflict — resolve in Resellers)':counts?.owner?name+' (dedicated reseller: '+counts.owner+')':name;}).join(', '); sel.className='input';for(const [value,name] of [['','Choose who can customize protection'],['mandatory','Mandatory · administrator controls all customers'],['override','Default · allow authorized customer overrides']]){const o=document.createElement('option');o.value=value;o.textContent=name;sel.append(o);}row.append(label,sel);choices.append(row);selectors.push(sel);sel.addEventListener('change',()=>{acceptButton.disabled=selectors.some(x=>!x.value);});}
    dialog.returnValue='cancel';return new Promise(resolve=>{dialog.addEventListener('close',()=>{const approved=dialog.returnValue==='accept'&&selectors.every(x=>x.value);if(approved)policyChoices.forEach((policy,i)=>{policy.allow_customer_override=selectors[i].value==='override';});choices.hidden=true;acceptButton.disabled=false;resolve(approved);},{once:true});dialog.showModal();if(purpose==='maintenance')dialog.querySelector('button[value=cancel]')?.focus();});
  }
  async function readJSON(response){
    const type=response.headers.get('content-type')||'';
    if(!/\b(?:application\/json|[^;]+\+json)\b/i.test(type)){
      if(response.redirected||response.status===401)throw Error('Session expired (HTTP '+response.status+'). Sign in again, then refresh status.');
      if(response.status===403)throw Error('Access denied (HTTP 403). Verify the admin session, reverse proxy and CSRF configuration.');
      if(response.status===502||response.status===503||response.status===504)throw Error('Panel or proxy unavailable (HTTP '+response.status+'). Refresh status; a deployment may still be running.');
      throw Error('The panel returned a non-JSON response (HTTP '+response.status+'). Check panel logs and refresh status.');
    }
    try{return await response.json();}catch(e){throw Error('The panel returned invalid JSON. Check panel logs and refresh status.');}
  }
  let engineUpgradeRequired=false, engineVersionNote="", controllerPackageState="unknown";
  let view='protection', operation='Checking host', operationStarted=0;
  function showView(name){
    if(!['protection','library','enforcement','diagnostics','settings'].includes(name))return;
    view=name;
    $$('[data-ag-tab]').forEach(b=>{const on=b.dataset.agTab===name;b.setAttribute('aria-selected',String(on));b.tabIndex=on?0:-1;});
    for(const n of ['protection','library','enforcement','diagnostics','settings'])$('#ag-panel-'+n).hidden=n!==name;
  }
  $$('[data-ag-tab]').forEach(b=>b.addEventListener('click',()=>showView(b.dataset.agTab)));
  $('.ag-nav').addEventListener('keydown',e=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return;e.preventDefault();const tabs=$$('[data-ag-tab]'),i=tabs.findIndex(x=>x.dataset.agTab===view);const n=e.key==='Home'?0:e.key==='End'?tabs.length-1:(i+(e.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;showView(tabs[n].dataset.agTab);tabs[n].focus();});
  $('#cp-go-library').addEventListener('click',()=>{if($('#ag7-admin-dialog').open)$('#ag7-admin-dialog').close();showView('library');$('#ag-tab-library').focus();});
  function openImport(category){
    if(busy||peerLoading||!status?.ready||status.pending_until)return;
    showView('library');importChips=[];$('#cp-import-domains').value='';$('#cp-import-file').value='';$('#cp-import-name').value='';$('#cp-import-category').value=category;$('#cp-import-category').dispatchEvent(new Event('change'));renderImportChips();$('#cp-import-result').textContent='';$('#ag-file-disclosure').open=false;$('#cp-list-import').showModal();
  }
  $('#ag-new-list').addEventListener('click',()=>openImport('new'));
  async function closeImport(){if(busy||peerLoading)return;const draft=importChips.length||$('#cp-import-domains').value.trim()||$('#cp-import-file').files.length||$('#cp-import-name').value.trim();if(draft&&!await ask('Discard list draft?','Unsaved entries will be lost.','Discard draft'))return;$('#cp-list-import').close();}$('#ag-import-close').addEventListener('click',closeImport);$('#ag-import-cancel').addEventListener('click',closeImport);$('#cp-list-import').addEventListener('cancel',e=>{e.preventDefault();closeImport();});
  function loading(label){operation=label;}
  let loadingTimer=null, silentStatus=false;
  function syncLoading(){
    const d=$('#ag-loading');
    if(busy&&!silentStatus&&!liveOperation){
      $('#ag-loading-title').textContent=operation;$('#ag-loading-text').textContent='Waiting for the selected server. Do not retry while work is running.';
      $('#ag-operation-stages').hidden=true;$('#ag-operation-dismiss').hidden=true;if($('#ag-operation-details'))$('#ag-operation-details').hidden=true;d.dataset.state=status?'working':'checking';
      if(!status){d.hidden=false;operationStarted=Date.now();$('#ag-loading-time').textContent='Checking';}
      if(!loadingTimer){operationStarted=Date.now();loadingTimer=setTimeout(()=>{if(busy)d.hidden=false;},350);}
    }else if(!busy&&!liveOperation){clearTimeout(loadingTimer);loadingTimer=null;d.hidden=true;}
    else if(!busy){clearTimeout(loadingTimer);loadingTimer=null;}
  }
  function showOperation(o,worker){
    if(!liveOperation||liveOperation.id!==o.id)$('#ag-operation-details').open=false;
    liveOperation=o;
    if($('#ag-operation-review'))$('#ag-operation-review').hidden=true;
    const d=$('#ag-loading'),isActive=['queued','running'].includes(o.state)||resultPending;
    clearTimeout(loadingTimer);loadingTimer=null;d.hidden=false;d.dataset.state=isActive?'working':o.state==='completed'?'completed':'review';
    operationStarted=Number.isFinite(o.created)?o.created*1000:Date.now();
    const label=o.state==='completed'?(resultPending?'Refreshing host result':'Controller reported completion'):o.state==='review'?'Operation needs review':o.state==='rejected'?'Request not submitted':o.stage==='queued'?'Waiting for protection worker':o.stage==='authorization'?'Checking authorization':'Controller processing';
    loading(label);$('#ag-loading-title').textContent=label;$('#ag-loading-text').textContent=o.state==='queued'&&(worker?.state&&worker.state!=='ready'||worker?.ready===false)?'Worker unavailable. Waiting request expires if not started.':o.message;
    $('#ag-operation-dismiss').hidden=isActive;$('#ag-operation-stages').hidden=!isActive;
    const detail=$('#ag-operation-details');
    const timeout=/AdGuard configuration check exceeded (\d+) seconds/i.exec(o.message||'');
    const review=d.dataset.state==='review';
    const log=[o.phase?'Step: '+o.phase:'',o.stage?'Stage: '+o.stage:'',o.updated?'Updated: '+new Date(o.updated*1000).toLocaleTimeString():''];
    if(review&&timeout){
      $('#ag-loading-title').textContent='Configuration check timed out';
      $('#ag-loading-text').textContent='Validation stopped after '+timeout[1]+'s. Check host resources and combined list size before retrying.';
      log.push(o.message.slice(timeout.index),'Host resources: free -h && uptime');
    }else if(review&&/Low memory\./.test(o.message||'')){
      $('#ag-loading-title').textContent='Insufficient memory for this policy';
      $('#ag-loading-text').textContent=o.message.slice(o.message.indexOf('Low memory.')+11).trim();
      log.push('Host resources: free -h && vmstat 1 5');
    }else if(review){
      const port=/resolver (105[3-6]) could not start/i.exec(o.message||'');
      log.push(port?'sudo journalctl -u wgpanel-content-resolver@'+port[1]+'.service -n 40 --no-pager':'sudo /usr/bin/python3 /usr/local/lib/wgpanel-content-protection/engine.py preflight --network');
    }
    detail.hidden=false;
    $('#ag-operation-log').textContent=log.filter(Boolean).join('\n');
    if(isActive&&o.stage==='host'&&o.phase){
      $('#ag-loading-title').textContent=o.message;
      $('#ag-loading-text').textContent='You can leave this page and return to check progress.';
    }
    const rank=o.stage==='reported'?3:o.stage==='queued'?0:o.stage==='authorization'?1:2;
    for(const node of $$('#ag-operation-stages [data-stage]'))node.dataset.state=Number(node.dataset.stage)<rank?'done':Number(node.dataset.stage)===rank?'current':'waiting';
    $('#ag-loading-time').textContent='Elapsed '+Math.max(0,Math.floor(((isActive?Date.now():o.updated*1000)-operationStarted)/1000))+'s';
    refreshPolicyStates();
  }
  function bindOperationDetails(panel){
    if(!panel)return;
    const summary=panel.querySelector('summary');
    function back(){panel.open=false;summary.focus();}
    panel.addEventListener('toggle',()=>{
      summary.firstElementChild.hidden=panel.open;
      summary.lastElementChild.hidden=!panel.open;
    });
    panel.querySelector('.ag-close-details').onclick=back;
    document.addEventListener('keydown',event=>{
      if(event.key==='Escape'&&panel.open&&!panel.hidden){event.preventDefault();back();}
    });
    document.addEventListener('click',event=>{
      if(panel.open&&!panel.contains(event.target))panel.open=false;
    });
  }
  bindOperationDetails($('#ag-operation-details'));
  $('#ag-operation-dismiss').onclick=()=>{if(resultPending||liveOperation&&['queued','running'].includes(liveOperation.state))return;try{if(operationScope)sessionStorage.removeItem('wg.adguard.operation.'+operationScope.host);}catch(_){}liveOperation=null;operationScope=null;$('#ag-loading').hidden=true;if(transition&&document.documentElement.dataset.layout==='nova')transition.hidden=true;refreshPolicyStates();};
  setInterval(()=>{if(!$('#ag-loading').hidden&&(!liveOperation||resultPending||['queued','running'].includes(liveOperation.state)))$('#ag-loading-time').textContent='Elapsed '+Math.max(0,Math.floor((Date.now()-operationStarted)/1000))+'s';},1000);
    const p=()=>profiles[index];
  const headers=()=>({'Accept':'application/json','Content-Type':'application/json',...(window.csrfHeaders?.(true)||{})});
  const configured=()=>status?.master_control===true&&status.master_enabled===false&&!status.pending_until?(status.paused_profiles||[]):(status?.profiles||[]);
  const paused=()=>status?.master_control===true&&status.master_enabled===false&&!status.pending_until;
  const policyPayload=x=>({name:x.name,preset:x.preset,interfaces:x.interfaces,blocked:x.blocked,allowed:x.allowed,scope:x.scope||'interface',peers:x.peers||[],categories:x.categories||[],category_revisions:x.category_revisions||{},restrict_dot:!!x.restrict_dot,restrict_doh:!!x.restrict_doh,...(x.restrict_doh&&x.doh_revision?{doh_revision:x.doh_revision}:{}),allow_customer_override:!!x.allow_customer_override});
  const payload=(rows=profiles)=>({profiles:rows.map(policyPayload),persist:$('#cp-persist').checked,revision:status?.revision,pending_id:status?.pending_id});
  const change=()=>{dirty=true;checked=false;controls();};
  const resetPeers=()=>{peerCandidates=[];peerLabels={};peerMeta={};peerUnavailable=[];peerErrors=[];peerLoaded=false;};
  const valid=()=>profiles.length>0&&profiles.every(x=>x.name.trim()&&x.interfaces.length&&(x.preset!=='custom'||x.categories?.length||x.blocked.length)&&(x.scope!=='peer'||(x.peers.length&&x.interfaces.every(n=>x.peers.some(y=>y.interface===n)))))&&new Set(profiles.map(x=>x.name.trim().toLowerCase())).size===profiles.length;
  const managerDialog=$('#ag7-admin-dialog');
  function editorTab(which){const members=which==='members';$('.ag-mode-step').hidden=members;$('.ag-target-step').hidden=!members;$('.ag7-draft-tools').hidden=members;$('#ag8-edit-members').setAttribute('aria-pressed',String(members));$('#ag8-edit-profile').setAttribute('aria-pressed',String(!members));}
  function openManager(title,which='members'){$('#ag7-admin-title').textContent=title;editorTab(which);if(!managerDialog.open)managerDialog.showModal();managerDialog.scrollTop=0;}
  $('#ag8-edit-members').onclick=()=>editorTab('members');$('#ag8-edit-profile').onclick=()=>editorTab('profile');
  const defDialog=$('#ag8-definition-dialog');let definitions=[],defSequence=0,defBusy=false,editingDefinition=null,definitionState='loading';
  async function definitionRequest(body,host=target){const response=await fetch('/api/content-protection/policy-definitions?node='+encodeURIComponent(host),{method:body?'POST':'GET',headers:headers(),credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(15000),...(body?{body:JSON.stringify(body)}:{})});if(response.status===404||response.status===405)throw Error('Policy API unavailable (HTTP '+response.status+'). Install the matching backend route files and restart the panel.');const data=await readJSON(response);if(!response.ok||!data.ok)throw Error(data.error||'Saved profiles unavailable');return data;}
  const samePolicyName=(a,b)=>String(a.name||'').trim().toLowerCase()===String(b.name||'').trim().toLowerCase();
  const sameDefinition=(a,b)=>a.preset===b.preset&&JSON.stringify([...(a.categories||[])].sort())===JSON.stringify([...(b.categories||[])].sort());
  const policyKey=x=>String(x?.name||'').trim().toLowerCase();
  const stableValue=x=>Array.isArray(x)?x.map(stableValue):x&&typeof x==='object'?Object.fromEntries(Object.keys(x).sort().map(k=>[k,stableValue(x[k])])):x;
  const policyFingerprint=x=>{
    const v=policyPayload(x);
    for(const k of ['interfaces','blocked','allowed','categories'])v[k]=[...(v[k]||[])].sort();
    v.peers=v.peers.map(y=>({interface:y.interface,public_key:y.public_key})).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
    return JSON.stringify(stableValue(v));
  };
  const samePolicy=(a,b)=>!!a&&!!b&&policyFingerprint(a)===policyFingerprint(b);
  let liveOperation=null, operationScope=null, resultPending=false;
  const individuallyPaused=()=>status?.individual_paused||[];
  const isIndividualPaused=row=>individuallyPaused().some(x=>samePolicyName(x,row));
  const displayedPolicies=()=>{
    const rows=dirty?[...profiles]:[...configured()];
    for(const x of configured())if(!rows.some(y=>samePolicyName(x,y)))rows.push(x);
    for(const x of individuallyPaused())if(!rows.some(y=>samePolicyName(x,y)))rows.push(x);
    return rows;
  };
  function rowState(row){
    const key=policyKey(row),running=configured().find(x=>policyKey(x)===key),draft=profiles.find(x=>policyKey(x)===key);
    const scope=operationScope?.id===liveOperation?.id?operationScope:null;
    const affected=scope?.remove.includes(key)||scope?.change.includes(key);
    if(liveOperation&&affected&&resultPending)return ['Refreshing','blue',true];
    if(liveOperation&&affected&&['queued','running'].includes(liveOperation.state)){
      const label=liveOperation.state==='queued'?'Queued':(scope.remove.includes(key)||liveOperation.action==='policy-discard')?'Removing':['master-pause','policy-pause'].includes(liveOperation.action)?'Pausing':['master-resume','policy-resume'].includes(liveOperation.action)?'Resuming':'Applying';
      return [label,'blue',true];
    }
    if(liveOperation&&affected&&['review','rejected'].includes(liveOperation.state))return ['Needs review','amber',false];
    if(status?.pending_until)return ['Recovery required','amber',false];
    if(isIndividualPaused(row))return ['Paused','blue',false];
    if(dirty&&(!running||!draft||!samePolicy(running,draft)))return [running&&!draft?'Removal draft':'Draft','amber',false];
    if(!status)return ['Unknown','amber',false];
    return paused()?['Paused','blue',false]:status.observed?['Active','mint',false]:['Unverified','amber',false];
  }
  function statusBadge(cell,row){
    const [label,tone,working]=rowState(row);
    cell.dataset.tone=tone;cell.dataset.policyKey=policyKey(row);
    const badge=document.createElement('span');badge.className='ag-policy-status';badge.dataset.tone=tone;
    if(working){const spin=document.createElement('span');spin.className='ag-status-spinner';spin.setAttribute('aria-hidden','true');badge.append(spin);}
    const text=document.createElement('span');text.textContent=label;badge.append(text);const previous=cell.querySelector('.ag-policy-status');if(previous)previous.replaceWith(badge);else cell.replaceChildren(badge);
  }
  function refreshPolicyStates(){for(const cell of $$('#ag7-policy-rows [data-policy-key]')){const row=displayedPolicies().find(x=>policyKey(x)===cell.dataset.policyKey);if(row)statusBadge(cell,row);}}
  function storeScope(scope){
    operationScope=scope;
    try{if(scope)sessionStorage.setItem('wg.adguard.operation.'+scope.host,JSON.stringify(scope));}catch(_){}
  }
  function restoreScope(host,id){
    try{const x=JSON.parse(sessionStorage.getItem('wg.adguard.operation.'+host)||'null');if(x?.id===id&&x.host===host&&Array.isArray(x.change)&&Array.isArray(x.remove))return x;}catch(_){}
    return null;
  }
  function scopeFor(id,host,action,body){
    const before=configured(), after=body.profiles||[], changes=[],remove=[];
    if(action==='apply'){
      for(const row of after){const old=before.find(x=>samePolicyName(x,row));if(!samePolicy(old,row)||body.persist!==Boolean(paused()?status?.paused_persist:status?.persist))changes.push(policyKey(row));}
      for(const row of before)if(!after.some(y=>samePolicyName(row,y)))remove.push(policyKey(row));
    }else if(['disable','clear-paused'].includes(action))remove.push(...before.map(policyKey));
    else if(action.startsWith('policy-'))changes.push(policyKey({name:body.name}));
    else changes.push(...before.map(policyKey));
    return {id,host,change:[...new Set(changes)],remove:[...new Set(remove)],action};
  }
  function checkReportedRemoval(data){
    const names=(data.master_control===true&&data.master_enabled===false&&!data.pending_until?data.paused_profiles:data.profiles)||[];
    if(operationScope?.action?.startsWith('policy-')){
      const keys=operationScope.change;
      for(const key of keys){
        const active=(data.profiles||[]).some(x=>policyKey(x)===key);
        const saved=(data.individual_paused||[]).some(x=>policyKey(x)===key);
        if(operationScope.action==='policy-pause'&&(!saved||active)||operationScope.action==='policy-resume'&&(!active||saved||!data.observed)||operationScope.action==='policy-discard'&&saved)throw Object.assign(Error('Controller result does not confirm the requested policy state. Review host status.'),{terminalOperation:true});
      }
    }
    if(operationScope?.remove.some(key=>names.some(x=>policyKey(x)===key)))throw Object.assign(Error('Controller response does not confirm the requested removal. Review host status.'),{terminalOperation:true});
  }
  function canAssign(d){return !(defBusy||busy||peerLoading||!status?.ready||engineOutdated()||status?.version!==5||status?.master_control!==true||status.pending_until||dirty||isIndividualPaused(d)||(configured().length+individuallyPaused().length>=4&&!configured().some(x=>samePolicyName(x,d))));}
  function assignDefinition(d){if(!canAssign(d))return;const next={...empty(status.doh_library?.default_revision,status.enhanced_dns===true),name:d.name,preset:d.preset,categories:[...d.categories]};for(const id of next.categories){const c=(status.category_catalog||[]).find(x=>x.id===id&&x.available);if(!c){$('#ag8-definition-feedback').textContent='Install all selected blocklists on this host before assigning.';return;}next.category_revisions[id]=c.digest;}const existing=configured().findIndex(x=>samePolicyName(x,d));if(existing>=0){index=existing;const current=profiles[index];profiles[index]={...current,preset:next.preset,categories:next.categories,category_revisions:next.category_revisions};}else if(!configured().length){profiles=[next];index=0;}else{profiles.push(next);index=profiles.length-1;}resetPeers();renderEditor();change();openManager('Manage targets · '+d.name,existing>=0?'profile':'members');}
  function renderDefinitions(){const body=$('#ag8-definitions');body.replaceChildren();const unassigned=definitions.filter(d=>!displayedPolicies().some(x=>samePolicyName(x,d)));const emptyRow=$('#ag104-empty-row');if(emptyRow)emptyRow.hidden=unassigned.length>0;for(const d of unassigned){const tr=document.createElement('tr');for(const text of [d.name,'—',d.preset[0].toUpperCase()+d.preset.slice(1),configured().some(x=>x.name.trim().toLowerCase()===d.name.toLowerCase())?'Saved definition':'Unassigned']){const td=document.createElement('td');td.textContent=text;tr.append(td);}tr.className='ag104-definition-row';const td=document.createElement('td'),tools=document.createElement('div');tools.className='ag7-row-tools';const assign=document.createElement('button');assign.type='button';assign.className='btn ag7-row-action ag106-assign';assign.textContent='Manage targets';assign.disabled=!canAssign(d);assign.onclick=()=>assignDefinition(d);const remove=document.createElement('button');remove.type='button';remove.className='btn secondary ag7-row-action ag106-icon-action';remove.innerHTML='<svg class="ag-v5-action-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 10v7M14 10v7"/></svg>';remove.title='Remove saved definition';remove.setAttribute('aria-label',remove.title);remove.classList.add('ag-destructive-action');remove.disabled=defBusy||busy||!d.revision;remove.onclick=async()=>{if(defBusy||busy)return;const host=target;if(!await ask('Remove policy?','The saved policy will be deleted from this server. Running protection is unchanged.','Remove policy',[['Policy',d.name]],[],'policy-removal'))return;if(defBusy||busy||host!==target)return;defBusy=true;renderManager();try{await definitionRequest({action:'delete',id:d.id,revision:d.revision},host);if(host===target)await loadDefinitions();}catch(e){$('#ag8-definition-feedback').textContent=e.message;}finally{defBusy=false;renderManager();}};const edit=document.createElement('button');edit.type='button';edit.className='btn secondary ag7-row-action ag106-icon-action';edit.innerHTML='<svg class="ag-v5-action-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 16v4h4L20 8l-4-4L4 16Z M13 7l4 4"/></svg>';edit.title='Edit saved definition';edit.setAttribute('aria-label',edit.title);edit.disabled=defBusy||busy||!d.revision;edit.onclick=()=>newDefinition(d);tools.append(assign,edit,remove);td.append(tools);tr.append(td);body.append(tr);}}
  async function loadDefinitions(){const seq=++defSequence,host=target;definitionState='loading';$('#ag7-add').disabled=true;try{const d=await definitionRequest(null,host);if(seq!==defSequence||host!==target)return;definitions=Array.isArray(d.definitions)?d.definitions:[];definitionState='ready';$('#ag8-definition-feedback').textContent=definitions.length?'':'';renderManager();}catch(e){if(seq===defSequence&&host===target){definitions=[];definitionState='error';$('#ag8-definition-feedback').textContent=e.message;renderManager();}}}
  const picks=()=>Array.from(defDialog.querySelectorAll('#ag8-category-picks input'));
  function updateProfileNote(){
    const profile=$('#ag8-preset').value;
    const selected=picks().filter(el=>el.checked);
    const count=selected.reduce((sum,el)=>sum+Number(status?.category_catalog?.find(c=>c.id===el.value)?.count||0),0);
    const note=defDialog.querySelector('.ag-profile-note');
    note.textContent=profile==='family'?'Upstream DNS filters adult content and malware without local blocklists.':
      profile==='security'?'Upstream DNS filters known malware and phishing without local blocklists.':
      selected.length?selected.length+' selected · '+count.toLocaleString()+' entries before merging. Only checked lists apply.':'Choose one or more installed lists.';
  }
  defDialog.querySelector('#ag8-category-picks').addEventListener('change',updateProfileNote);
  function newDefinition(d=null){if(defBusy||busy||definitionState!=='ready')return;editingDefinition=d;$('#ag8-definition-title').textContent=d?'Edit saved definition':'New protection policy';$('#ag8-definition-save').textContent=d?'Save revision':'Save only';$('#ag106-create-assign').hidden=!!d;$('#ag106-create-assign').disabled=!status?.ready||!!status?.pending_until||dirty||(status?.profiles||[]).length>=4;$('#ag8-name').readOnly=!!d;$('#ag8-name').value=d?.name||'';$('#ag8-preset').value=d?.preset||'security';syncDefinitionProfile();$('#ag8-definition-error').textContent='';const box=$('#ag8-category-picks');box.replaceChildren();for(const c of (status?.category_catalog||[]).filter(x=>x.available)){const l=document.createElement('label'),i=document.createElement('input');i.type='checkbox';i.value=c.id;i.checked=!!d?.categories?.includes(c.id);l.append(i,document.createTextNode(c.label||c.name||c.id));box.append(l);}for(const id of d?.categories||[]){if([...box.querySelectorAll('input')].some(i=>i.value===id))continue;const l=document.createElement('label'),i=document.createElement('input');i.type='checkbox';i.value=id;i.checked=true;l.append(i,document.createTextNode(id+' · not installed'));box.append(l);}if(!box.children.length)box.textContent='No installed lists. Use Blocklists first.';updateProfileNote();defDialog.showModal();}
  $('#ag8-definition-close').onclick=$('#ag106-definition-cancel').onclick=()=>{if(!defBusy)defDialog.close();};function syncDefinitionProfile(){updateProfileNote();const value=$('#ag8-preset').value;$('#ag8-custom').hidden=value!=='custom';$$('[data-ag104-profile]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.ag104Profile===value)));} $('#ag8-preset').onchange=syncDefinitionProfile;$$('[data-ag104-profile]').forEach(b=>b.onclick=()=>{$('#ag8-preset').value=b.dataset.ag104Profile;syncDefinitionProfile();});$('#ag8-refresh-definitions').onclick=loadDefinitions;
  $('#ag8-definition-form').onsubmit=async e=>{e.preventDefault();if(defBusy)return;const host=target,pr=$('#ag8-preset').value,assignAfter=!editingDefinition&&e.submitter?.id==='ag106-create-assign',savedName=$('#ag8-name').value.trim();let savedId=null;defBusy=true;$('#ag8-definition-save').disabled=true;$('#ag106-create-assign').disabled=true;$('#ag8-definition-error').textContent='';try{const result=await definitionRequest({...(editingDefinition?{action:'update',id:editingDefinition.id,revision:editingDefinition.revision}:{}),name:$('#ag8-name').value,preset:pr,categories:pr==='custom'?$$('#ag8-category-picks input:checked').map(i=>i.value):[]},host);savedId=result.definition?.id||null;defDialog.close();if(host===target)await loadDefinitions();}catch(err){$('#ag8-definition-error').textContent=err.message;}finally{defBusy=false;$('#ag8-definition-save').disabled=false;$('#ag106-create-assign').disabled=false;renderManager();if(assignAfter&&savedId&&host===target&&definitionState==='ready'){const d=definitions.find(x=>x.id===savedId&&x.name===savedName);if(d)assignDefinition(d);}}};
  const settingIds=['ag8-dot','ag8-doh','ag8-persist'];
  function currentSettingStates(){
    const list=configured(),describe=k=>!status?'Unknown':!list.length?'No deployed policies':list.every(x=>!!x[k]===!!list[0][k])?(list[0][k]?'On':'Off'):'Mixed';
    return [describe('restrict_dot'),describe('restrict_doh'),status?((paused()?status.paused_persist:status.persist)?'On':'Off'):'Unknown'];
  }
  function settingsStatus(){
    const list=configured(),current=currentSettingStates();
    // "keep" is internal only: unchanged settings must not overwrite mixed
    // deployments. A return to the actual uniform value cancels that edit.
    settingIds.forEach((id,i)=>{const field=$('#'+id);if(field.value===current[i].toLowerCase())field.value='keep';});
    const blocked=busy||peerLoading||dirty||!status?.ready||!!status.pending_until||!list.length;
    const changed=settingIds.some(id=>$('#'+id).value!=='keep');
    settingIds.forEach((id,i)=>{
      const value=$('#'+id).value,selected=value==='keep'?current[i].toLowerCase():value;$('#'+id+'-current').textContent=current[i];
      $$(`[data-setting="${id}"] button`).forEach(button=>{button.setAttribute('aria-pressed',String(button.dataset.value===selected));button.disabled=blocked||(id==='ag8-doh'&&button.dataset.value==='on'&&status?.enhanced_dns!==true);});
    });
    $('#ag8-settings-status').textContent=!status?'Checking selected host…':!status.ready?'Host engine is not ready.':status.pending_until?'Resolve the pending deployment first.':!list.length?'No assigned policies yet. Create and assign a policy first.':dirty?'Finish or discard the existing policy changes first.':changed?'Changes will be staged for review and verification.':current.includes('Mixed')?'Mixed settings remain unchanged unless you choose On or Off.':'No pending settings changes.';
    $('#ag102-reset-settings').disabled=!changed||busy;
    $('#ag8-stage-settings').disabled=blocked||!changed;
  }
  $$('[data-setting] button').forEach(button=>button.onclick=()=>{if(button.disabled)return;const id=button.closest('[data-setting]').dataset.setting;$('#'+id).value=button.dataset.value===currentSettingStates()[settingIds.indexOf(id)].toLowerCase()?'keep':button.dataset.value;settingsStatus();});
  $('#ag102-reset-settings').onclick=()=>{settingIds.forEach(id=>$('#'+id).value='keep');settingsStatus();};
  $('#ag8-stage-settings').onclick=()=>{if($('#ag8-stage-settings').disabled)return;const dot=$('#ag8-dot').value,doh=$('#ag8-doh').value,persist=$('#ag8-persist').value;if(dot===doh&&doh===persist&&persist==='keep')return;if(doh==='on'&&status.enhanced_dns!==true){$('#ag8-settings-status').textContent='Host engine update required for Secure DNS.';return;}for(const row of profiles){if(dot!=='keep')row.restrict_dot=dot==='on';if(doh!=='keep'){row.restrict_doh=doh==='on';if(row.restrict_doh&&!row.doh_revision)row.doh_revision=status.doh_library?.default_revision||null;}}if(persist!=='keep')$('#cp-persist').checked=persist==='on';for(const id of ['ag8-dot','ag8-doh','ag8-persist'])$('#'+id).value='keep';settingsStatus();renderEditor();change();showView('protection');openManager('Review host settings');};

  $('#ag7-admin-close').onclick=()=>managerDialog.close();
  $('#ag7-add').onclick=()=>newDefinition();$('#ag104-go-policies').onclick=()=>showView('protection');
  $('#ag7-resume').onclick=()=>openManager('Review protection draft');
  $('#ag7-disable').onclick=()=>$('#cp-stop').click();
  function engineOutdated(){return Boolean(engineUpgradeRequired||status?.engine_update_required||(status?.ready&&['master_control','delegated_assign','delegated_interface_overrides','delegated_custom_builtin'].some(k=>status[k]!==true)));}
  let policyPage=0;
  const policyPageSize=10;
  function paginatePolicies(){
    const running=$('#ag7-policy-rows'), saved=$('#ag8-definitions');
    running.querySelector('#ag114-no-match')?.remove();
    const rows=[...running.querySelectorAll('tr:not(#ag104-empty-row)'),...saved.querySelectorAll('tr')];
    const q=$('#ag114-search').value.trim().toLowerCase();
    const matching=rows.filter(row=>[...row.cells].slice(0,4).some(cell=>cell.textContent.toLowerCase().includes(q)));
    const pages=Math.max(1,Math.ceil(matching.length/policyPageSize));policyPage=Math.max(0,Math.min(policyPage,pages-1));
    const shown=new Set(matching.slice(policyPage*policyPageSize,(policyPage+1)*policyPageSize));
    rows.forEach(row=>row.hidden=!shown.has(row));
    const empty=running.querySelector('#ag104-empty-row');if(empty)empty.hidden=rows.length>0;
    if(rows.length&&!matching.length){const tr=document.createElement('tr');tr.id='ag114-no-match';const td=document.createElement('td');td.colSpan=5;td.className='ag7-empty';td.textContent='No matching policies.';tr.append(td);running.append(tr);}
    $('#ag114-pager').hidden=pages<=1;
    $('#ag114-count').textContent=matching.length?`${policyPage*policyPageSize+1}–${Math.min(matching.length,(policyPage+1)*policyPageSize)} of ${matching.length}`:'0 policies';
    $('#ag114-prev').disabled=policyPage===0;$('#ag114-next').disabled=policyPage>=pages-1;
  }
  $('#ag114-search').addEventListener('input',()=>{policyPage=0;paginatePolicies();});
  $('#ag114-prev').onclick=()=>{policyPage--;paginatePolicies();};
  $('#ag114-next').onclick=()=>{policyPage++;paginatePolicies();};
  function policyBlockReason(row,policyPaused){
    if(busy||peerLoading)return 'Another operation is running';
    if(!status?.ready)return 'Controller is not ready';
    if(status.pending_until)return 'Resolve pending recovery first';
    if(dirty||dohDirty)return 'Save or discard policy changes first';
    if(paused())return 'Turn on host protection first';
    if(status.individual_policy_reasons&&Object.hasOwn(status.individual_policy_reasons,row.name))return status.individual_policy_reasons[row.name];
    if(status.individual_policy_locked||(!policyPaused&&row.allow_customer_override))return 'Update the host controller or review delegated assignments';
    if(!policyPaused&&!status.observed)return 'Refresh host health before pausing';
    return '';
  }
  function renderManager(){
    const running=status?.profiles||[],ready=status?.ready===true&&status?.version===5,pending=!!status?.pending_until,locked=busy||peerLoading||!ready||pending;
    $('#ag7-engine').textContent=engineOutdated()?'Update required':!status?'Unknown':ready?'Controller ready':'Setup required';$('#ag7-engine').dataset.tone=engineOutdated()?'amber':ready?'mint':'blue';
    const summaryEngine=$('#ag-summary-engine');if(summaryEngine){const engine=$('#ag7-engine'),update=ready&&target==='local'&&controllerPackageState==='different'&&!engineOutdated();const label=update?'Controller update needed':engine.textContent;if(summaryEngine.textContent!==label)summaryEngine.textContent=label;summaryEngine.dataset.tone=update?'amber':engine.dataset.tone;}
    const activation=$('#ag106-activation');activation.hidden=!ready||pending||!paused();$('#ag106-activation-title').textContent='Protection is off';$('#ag106-activation-text').textContent='Policy assignments can be saved while protection is off. Use the master switch to start filtering.';
    $('#ag7-interfaces').textContent=status&&(!running.length||status.observed)?new Set(running.flatMap(x=>x.interfaces||[])).size:'—';
    $('#ag7-policies').textContent=status?running.length:'—';
    $('#ag7-add').disabled=busy||peerLoading||defBusy||definitionState!=='ready';settingsStatus();renderDefinitions();
    $('#ag7-resume').hidden=!dirty;$('#ag7-resume').disabled=locked;
    $('#ag7-disable').hidden=true;$('#ag7-disable').disabled=busy||peerLoading;
    $('#ag7-draft').textContent=dirty?'Unapplied changes · Open the policy to apply.':pending?'Temporary deployment · Recovery required.':'';
    const body=$('#ag7-policy-rows');body.replaceChildren();
    const cell=(tr,text)=>{const td=document.createElement('td');td.textContent=text;tr.append(td);return td;};
    const rows=displayedPolicies();
    if(!rows.length){const tr=document.createElement('tr');tr.id='ag104-empty-row';tr.hidden=definitions.length>0;const td=cell(tr,definitionState==='error'?'Saved profiles could not be loaded.':definitionState==='loading'?'Checking saved profiles…':status?'No policies yet. Create a policy to get started.':busy?'Checking host protection…':'Host status unavailable. Refresh to check.');td.colSpan=5;td.className='ag7-empty';body.append(tr);}
    rows.forEach(row=>{const i=profiles.findIndex(x=>samePolicyName(x,row));const tr=document.createElement('tr');cell(tr,row.name||'Unnamed policy');cell(tr,(row.scope==='peer'?`${row.peers?.length||0} configurations · `:'')+(row.interfaces||[]).join(', ')||'No targets');cell(tr,row.preset?row.preset[0].toUpperCase()+row.preset.slice(1):'—');const st=cell(tr,'');statusBadge(st,row);const td=cell(tr,'');const b=document.createElement('button');b.type='button';b.className='btn secondary ag7-row-action';b.textContent='Manage targets';b.disabled=locked||i<0;b.onclick=()=>{if(i<0)return;index=i;resetPeers();renderEditor();openManager('Manage targets · '+row.name);if(p().scope==='peer'&&inventoryInterfaces().length)void loadPeers();};const tools=document.createElement('div');tools.className='ag7-row-tools';tools.append(b);const edit=document.createElement('button');edit.type='button';edit.className='btn secondary ag106-icon-action';edit.title='Edit deployed policy';edit.setAttribute('aria-label',edit.title);edit.innerHTML='<svg class="ag-v5-action-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 16v4h4L20 8l-4-4L4 16Z M13 7l4 4"/></svg>';edit.disabled=locked||i<0;edit.onclick=()=>{if(i<0)return;index=i;resetPeers();renderEditor();openManager('Edit policy · '+row.name,'profile');};tools.append(edit);
    const removePolicy=document.createElement('button');
    removePolicy.type='button';removePolicy.className='btn secondary ag7-row-action ag106-icon-action ag-destructive-action';
    removePolicy.title='Remove protection policy';removePolicy.setAttribute('aria-label','Remove protection policy '+(row.name||''));
    removePolicy.innerHTML='<svg class="ag-v5-action-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 10v7M14 10v7"/></svg>';
    removePolicy.disabled=locked||defBusy||definitionState!=='ready'||(!isIndividualPaused(row)&&i<0);
    removePolicy.onclick=()=>void removePolicyRow(row);
    const policyPaused=isIndividualPaused(row);
    if(status?.individual_policy_control===true&&(policyPaused||configured().some(x=>samePolicyName(x,row)))){
      const toggle=document.createElement('button');toggle.type='button';toggle.className='btn secondary ag7-policy-toggle';toggle.title=policyPaused?'Resume this policy':'Pause this policy';toggle.setAttribute('aria-label',toggle.title+' '+row.name);
      const path=policyPaused?'M8 5v14l11-7z':'M9 5H6v14h3z M18 5h-3v14h3z';
      toggle.innerHTML='<svg class="ag-v5-action-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><path d="'+path+'"/></svg><span>'+ (policyPaused?'Resume':'Pause')+'</span>';
      const reason=policyBlockReason(row,policyPaused);
      toggle.disabled=!!reason;
      if(reason)toggle.title=reason;
      toggle.onclick=()=>void changeIndividualPolicy(row,policyPaused?'policy-resume':'policy-pause');
      tools.append(toggle);
      if(reason){const why=document.createElement('small');why.className='ag-policy-block-reason';why.textContent=reason;td.append(why);}
    }
    tools.append(removePolicy);
    const def=definitions.find(d=>samePolicyName(row,d));if(def){const saved=document.createElement('button');saved.type='button';saved.className='btn secondary ag106-icon-action';saved.title='Edit saved profile (does not change deployment)';saved.setAttribute('aria-label',saved.title);saved.innerHTML='<svg class="ag-v5-action-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 3 8l9 5 9-5-9-5ZM3 12l9 5 9-5M3 16l9 5 9-5"/></svg>';saved.disabled=locked||defBusy;saved.onclick=()=>newDefinition(def);tools.append(saved);if(!sameDefinition(row,def)){const use=document.createElement('button');use.type='button';use.className='btn secondary ag7-row-action';use.textContent='Review saved profile';use.disabled=!canAssign(def);use.onclick=()=>assignDefinition(def);tools.append(use);const note=document.createElement('small');note.className='cp-help';note.textContent='Saved profile differs';st.append(document.createElement('br'),note);}}td.append(tools);body.append(tr);});
    paginatePolicies();
    if(pending&&managerDialog.open)managerDialog.close();
  }
  function controls(){
    const pending=Boolean(status?.pending_until), ready=status?.ready===true&&status?.version===5;
    const outdated=engineOutdated();
    const master=$('#ag11-master'),masterLabel=$('#ag11-master-label'),masterBox=master.closest('label');
    const known=typeof status?.master_enabled==='boolean', unavailable=!ready||!known||status?.master_control!==true||(outdated&&status.master_enabled!==true);
    master.checked=known&&status.master_enabled===true;master.disabled=busy||masterAsking||peerLoading||dirty||dohDirty||pending||unavailable;
    const masterState=masterIntent!==null?'working':pending?'verify':unavailable?'unknown':master.checked?'on':'off';
    masterBox.dataset.state=masterState;masterBox.setAttribute('aria-busy',String(masterIntent!==null));
    masterLabel.textContent=masterIntent!==null?(masterIntent?'Turning on…':'Turning off…'):pending?'Recovery pending':unavailable?'Unavailable':master.checked?'On':'Off';
    master.title=outdated&&status?.master_enabled!==true?'Update the host engine before resuming protection.':pending?'Resolve the pending deployment first.':!known?'Host protection state is unknown.':dirty||dohDirty?'Save or discard pending changes first.':'';
    const differs=(target==='local'&&controllerPackageState==='different')||(ready&&status?.automatic_activation!==true);
    $('#ag-engine-update-notice').hidden=!outdated&&!differs;
    $('#ag105-engine-title').textContent=outdated?'Engine update required':'Controller differs from panel package';
    $('#ag105-engine-detail').textContent=($('#cp-target').selectedOptions[0]?.textContent||target)+' · '+(outdated?(engineVersionNote||'Required protection capabilities are missing.'):'The controller needs this release for automatic application and expanded blocklists. Existing protection may still be running.')+' '+(target==='local'?'Review setup pauses active filtering after confirmation; resume it manually after maintenance.':'Review setup pauses active filtering after confirmation; update from the selected node terminal.')+(workerInfo&&workerInfo.ready!==true?' Worker readiness must be restored first.':'');
    $('#ag105-engine-setup').disabled=busy||peerLoading;$('#ag105-engine-setup').textContent=outdated&&target==='local'?'Update engine':'Review setup';
    if(outdated&&!status?.profiles?.length&&status?.master_enabled!==false){$('#cp-state').textContent='Update required';$('#cp-state').dataset.state='warn';}
    $('#cp-target').disabled=busy||peerLoading;$('#cp-host-button').disabled=busy||peerLoading;
    $('#cp-import-save').disabled=busy||peerLoading||!ready||pending;
    $('#cp-list-import .ag-list-fields').inert=busy;
    $('#ag-doh-editor').inert=busy;
    $('#cp-pending').inert=busy;
    $('#cp-recommended').disabled=busy||peerLoading||!ready||pending||status?.named_lists!==true;
    syncHost();
    dohControls();
    $('#cp-draft-state').hidden=!dirty&&!checked&&!pending;$('#cp-draft-state').textContent=pending?'Recovery required':dirty?(checked?'Ready to apply':'Unsaved changes'):checked?'Settings checked':'';
    const running=status?.profiles||[], mode=x=>x.preset==='custom'?'Custom':x.preset==='family'?'Family':'Security';
    $('#ag-running-title').textContent=!status?'Status unavailable':pending?'Temporary protection':running.length?(status.observed?running.map(mode).join(' · '):'Protection degraded'):'Protection off';
    $('#ag-running-info').textContent=running.length?running.map(x=>(running.length>1?mode(x)+' · ':'')+x.interfaces.join(', ')+(x.restrict_doh?' · Secure DNS restrictions':'')).join(' | '):'Choose protection to get started.';
    $('#ag-change-card').hidden=!dirty;$('#ag-running').classList.toggle('ag-has-changes',dirty);
    $('#ag-change-title').textContent=dirty?(checked?'Ready to apply':'Not applied'):'No changes';
    $('#ag-change-info').textContent=dirty?(!valid()?'Choose interfaces and, for Custom, at least one installed blocklist.':'Selected: '+profiles.map(x=>mode(x)+' · '+(x.interfaces.join(', ')||'No interfaces')).join(' | ')):'';
    $('#ag-new-list').disabled=busy||peerLoading||!ready||pending;
    for(const b of $$('#ag-library-grid button'))b.disabled=busy||peerLoading||!ready||pending;
    $('#ag-diagnostics-empty').hidden=Boolean(status?.observed);$('#ag-diagnostics-empty h2').textContent=running.length?'Running resolver unavailable':'No running protection';$('#ag-diagnostics-empty p').textContent=running.length?'Refresh server status and check the resolver before testing.':'Enable protection before testing a resolver.';
    $('[data-cp-action=apply]').innerHTML='<i class="fa-solid fa-shield-halved" aria-hidden="true"></i> '+(paused()?'Save assignments':'Apply changes');
    $('#cp-test').disabled=busy||peerLoading||!status?.observed||!status?.profiles?.length;
    $('#cp-counters').disabled=busy||peerLoading||!status?.observed;
    for(const id of ['#cp-verify-active']) $(id).disabled=busy||peerLoading||!status?.observed;
    $('#cp-load-peers').disabled=busy||peerLoading||!inventoryInterfaces().length;
    $('#cp-config').disabled=busy||peerLoading||!ready||pending;
    $('#cp-config').hidden=!ready||pending;
    $('#ag-running').hidden=Boolean(pending);
    $('#cp-policy-lists').hidden=!ready;
    $('#ag-selected-count').textContent=p().categories?.length?`${p().categories.length} selected`:'';
    if(p().preset==='custom'||p().categories?.length)$('#cp-policy-lists').open=true;
    $('#cp-advanced').classList.toggle('ag-custom-rules',p().preset==='custom');
    $('.ag-actions').hidden=pending;
    $('#cp-update-lists').hidden=!(status?.category_catalog||[]).some(c=>c.available&&p().categories.includes(c.id)&&p().category_revisions[c.id]!==c.digest);
    $('#cp-advanced').hidden=!ready||!(p().blocked?.length||p().allowed?.length);$('#ag-setup-dns').hidden=!!status?.doh_library&&!status.doh_library.error;$('#ag-setup-open').disabled=busy||peerLoading;
    $('#cp-select-all').disabled=!$$('[data-cp-device]').some(x=>!x.disabled&&!x.checked);
    $('#cp-setup').hidden=ready||busy||!status;
    $('#cp-diagnostics').hidden=!status?.observed;
    for(const b of $$('[data-ag-domain]'))b.disabled=busy||peerLoading||!status?.observed;
    $('[data-cp-action=apply]').hidden=!ready;
    $('#cp-pending').hidden=!pending;
    $('.ag-off').classList.toggle('ag-is-off',Boolean(status?.ready&&!status?.profiles?.length&&!pending));
    $('#cp-new-profile').disabled=busy||peerLoading||pending||profiles.length>=4;
    $('#cp-remove-profile').disabled=busy||peerLoading||pending||(!configured().length&&profiles.length===1&&!dirty);
    $('#cp-stop').hidden=true;
    for(const b of $$('[data-cp-action]')){
      const a=b.dataset.cpAction;
      b.disabled=busy||peerLoading||(a==='disable'&&!status?.profiles?.length&&!pending)||((a==='apply'||a==='prepare')&&(!ready||pending||!valid()||status?.master_control!==true))||(a==='rollback'&&!pending);
    }
    syncLoading();renderManager();
  }
  function chips(key){
    const el=$('#cp-'+key);el.replaceChildren();
    for(const n of p()[key]){
      const b=document.createElement('button');b.type='button';b.className='cp-chip';b.textContent=n+' ×';b.setAttribute('aria-label','Remove '+n);b.addEventListener('click',()=>{p()[key]=p()[key].filter(x=>x!==n);chips(key);change();});el.append(b);
    }
  }
  function profileTabs(){
    const el=$('#cp-profiles');el.replaceChildren();
    profiles.forEach((row,i)=>{const b=document.createElement('button');b.type='button';b.className='cp-chip';const generic=/^(Security|Family|Custom) protection$/i.test(row.name.trim());b.textContent=(generic?row.preset[0].toUpperCase()+row.preset.slice(1):row.name.trim()||'Unnamed policy')+(row.interfaces.length?' · '+row.interfaces.length:'');b.setAttribute('aria-pressed',String(i===index));b.addEventListener('click',()=>{if(peerLoading)return;index=i;resetPeers();renderEditor();if(p().scope==='peer'&&inventoryInterfaces().length)loadPeers();});el.append(b);});
  }
  function renderEditor(){
    profileTabs();renderCategories();if(p().blocked?.length||p().allowed?.length)$('#cp-advanced').open=true;$('#cp-restrict-dot').checked=!!p().restrict_dot;$('#cp-restrict-doh').checked=!!p().restrict_doh;$('#cp-customer-override').checked=!!p().allow_customer_override;$('#cp-override-row').hidden=p().scope==='peer';$('#cp-name').value=p().name;$$('input[name="cp-scope"]').forEach(e=>e.checked=e.value===(p().scope||'interface'));$('#cp-peer-editor').hidden=p().scope!=='peer';$('#cp-devices').hidden=p().scope==='peer';$('#cp-select-all').parentElement.hidden=p().scope==='peer';$$('input[name="cp-preset"]').forEach(e=>e.checked=e.value===p().preset);
    const el=$('#cp-devices');el.replaceChildren();
    for(const protocol of ['WG','AWG']){
      const group=document.createElement('section'),heading=document.createElement('div'),items=document.createElement('div');group.className='ag-interface-group';heading.className='ag-interface-heading';heading.textContent=protocol==='WG'?'WireGuard':'AmneziaWG';items.className='cp-chips';group.append(heading,items);el.append(group);
      const devices=(status?.devices||[]).filter(d=>d.protocol===protocol);
      if(!devices.length){const note=document.createElement('small');note.className='cp-help';note.textContent='No available interfaces';items.append(note);}
      for(const d of devices){
        const l=document.createElement('label');l.className='cp-chip cp-device';const i=document.createElement('input');i.type='checkbox';i.setAttribute('role','switch');i.value=d.name;i.dataset.cpDevice='1';i.checked=p().interfaces.includes(d.name);
        const other=profiles.find((r,j)=>j!==index&&r.interfaces.includes(d.name)&&((p().scope==='interface'&&r.scope==='interface')||(p().scope==='peer'&&r.scope==='interface'&&!r.allow_customer_override)||(p().scope==='interface'&&r.scope==='peer'&&!p().allow_customer_override))); i.disabled=Boolean(other);
        i.addEventListener('change',()=>{p().interfaces=i.checked?[...p().interfaces,d.name]:p().interfaces.filter(n=>n!==d.name);p().peers=p().peers.filter(x=>p().interfaces.includes(x.interface));resetPeers();profileTabs();renderPeers();change();if(p().scope==='peer'&&inventoryInterfaces().length)loadPeers();});
        const t=document.createElement('span');t.textContent=`${d.name} · ${d.families.map(f=>f==='inet'?'IPv4':'IPv6').join('/')}${status?.reseller_interfaces?.[d.name]?.conflict?' · Ownership conflict':status?.reseller_interfaces?.[d.name]?.owner?' · '+status.reseller_interfaces[d.name].owner:''}${other?' · '+other.name:''}`;l.append(i,t);items.append(l);
      }
    }
    const missing=p().interfaces.filter(n=>!(status?.devices||[]).some(d=>d.name===n));
    for(const n of missing){const b=document.createElement('button');b.type='button';b.className='cp-chip';b.textContent=n+' · unavailable ×';b.addEventListener('click',()=>{p().interfaces=p().interfaces.filter(x=>x!==n);p().peers=p().peers.filter(x=>x.interface!==n);renderEditor();change();});el.append(b);}
    renderPeers();chips('blocked');chips('allowed');$('#cp-block-input').value='';$('#cp-allow-input').value='';controls();
  }
  function display(s,force=false){
    if(status?.revision!==s.revision&&dirty){force=true;msg('Host configuration changed; unapplied edits were reset.','warn');}
    checked=false;status=s;const state=$('#cp-state'),active=Boolean(s.profiles?.length);
    state.textContent=s.pending_until?'Awaiting verification':active?(s.observed?'Active':'Degraded / restoring'):s.ready?(s.master_enabled?'On · no policies':'Off'):'Setup required';state.dataset.state=s.pending_until?'warn':active?(s.observed?'good':'warn'):'';
    $('#cp-setup').hidden=Boolean(s.ready);
    const conflict=/NAT|firewall|protection table/i.test(s.reason||'');
    $('#cp-setup-title').textContent=conflict?'Firewall compatibility review required':'AdGuard setup required';
    $('#cp-setup-help').textContent=conflict?'Existing NAT rules need review before protection can be enabled.':'Install or update the host engine, then refresh status.';
    $('#cp-install-steps').hidden=conflict;$('#cp-firewall-steps').hidden=!conflict;
    $('#cp-profile-count').textContent=s.observed?String(s.profiles?.length||0):active?'—':'0';$('#cp-interface-count').textContent=s.observed?String(new Set((s.profiles||[]).flatMap(x=>x.interfaces||[])).size):active?'—':'0';$('#cp-host-hint').textContent=s.persist?'Reboot restore on':'Reboot restore off';
    if(!dirty||force){profiles=configured().length?configured().map(x=>({...x,interfaces:[...x.interfaces],blocked:[...x.blocked],allowed:[...x.allowed],scope:x.scope||'interface',peers:[...(x.peers||[])],categories:[...(x.categories||[])],category_revisions:{...(x.category_revisions||{})},restrict_dot:!!x.restrict_dot,restrict_doh:!!x.restrict_doh,allow_customer_override:!!x.allow_customer_override})):[empty(s.doh_library?.default_revision,s.enhanced_dns===true)];index=0;resetPeers();$('#cp-persist').checked=configured().length?Boolean(paused()?s.paused_persist:s.persist):true;dirty=false;checked=false;}
    $('#cp-verify-result').textContent=s.pending_until?'Recovery pending. Update the controller after rollback.':'No pending deployment.';
    if(s.pending_until)updateDeadline();
    renderDoh();renderEditor();renderDiagnostics();
    const message=s.message==='Workspace protection disabled; no active overrides'
      ?'Workspace overrides disabled; host-wide interface protection may still apply.':s.message;
    msg(s.ready?(message||'Ready'):s.reason||'Host setup required',s.ready?'':'warn');
  }
  let workerInfo=null,workerWorking=false,workerAfter=null;
  function showWorker(info){
    workerInfo=info;
    const node=$('#ag115-worker');
    const label=info?.ready?'Worker ready':info?.code==='version_mismatch'?'Worker update required':'Worker unverified';
    const tone=info?.ready?'good':'warn';
    if(node.dataset.state!==tone)node.dataset.state=tone;
    if($('#ag115-worker-label').textContent!==label)$('#ag115-worker-label').textContent=label;
    node.title=info?.ready?'Provisioning worker '+(info.release||'')+' is compatible. Click for details.':(info?.reason||'Worker status unavailable.')+' Click to review maintenance.';
  }
  const workerDialog=$('#ag116-worker-dialog');
  function workerDialogState(message,phase){
    const code=workerInfo?.code;
    const copy={version_mismatch:['Restart required','The running service does not match the installed code.'],stale:['Heartbeat stale','The service has not reported recent progress. Check or restart when idle.'],starting:['Service starting','Waiting for provisioning readiness.'],unavailable:['Status unverified','No compatible worker heartbeat has been received.'],mixed_workers:['Service conflict','Multiple worker processes reported different identities. Review the service configuration.']};
    const [title,detail]=workerInfo?.ready?['Worker ready','Compatible runtime verified'+(workerInfo.release?' · '+workerInfo.release:'')+'.']:(copy[code]||['Status unverified','Check the service before proceeding.']);
    const tone=phase||(workerInfo?.ready?'done':'warn');
    $('#ag117-worker-card').dataset.phase=tone;
    $('#ag117-worker-title').textContent=phase==='working'?'Service maintenance':phase==='error'?'Maintenance needs attention':title;
    $('#ag116-worker-state').textContent=message||detail;
    $('#ag116-worker-restart').disabled=workerWorking||!workerInfo||workerInfo.ready===true||workerAfter!==null;
    $('#ag116-worker-check').disabled=workerWorking;
    $('#ag116-worker-close').disabled=workerWorking;
  }
  async function workerRead(){
    const suffix=workerAfter===null?'':'?after='+encodeURIComponent(workerAfter);
    const response=await fetch('/api/content-protection/worker-maintenance'+suffix,{headers:headers(),credentials:'same-origin',cache:'no-store'});
    const data=await readJSON(response);if(!response.ok||!data.ok||!data.worker)throw Error(data.error||'Worker status unavailable');
    showWorker(data.worker);if(data.worker.ready)workerAfter=null;return data.worker;
  }
  async function checkWorker(){
    if(workerWorking)return;workerWorking=true;workerDialogState('Checking worker…','working');
    try{await workerRead();workerDialogState();}catch(e){workerInfo=null;workerDialogState(e.message,'error');}finally{workerWorking=false;$('#ag116-worker-check').disabled=false;$('#ag116-worker-close').disabled=false;$('#ag116-worker-restart').disabled=!workerInfo||workerInfo.ready===true||workerAfter!==null;}
  }
  $('#ag115-worker').onclick=()=>{if(busy||peerLoading||root.querySelector('dialog[open]'))return;workerDialog.showModal();void checkWorker();};
  $('#ag116-worker-close').onclick=()=>{if(!workerWorking)workerDialog.close();};
  workerDialog.addEventListener('cancel',e=>{if(workerWorking)e.preventDefault();});
  $('#ag116-worker-check').onclick=()=>void checkWorker();
  $('#ag116-worker-restart').onclick=async()=>{
    if(workerWorking||!workerInfo||workerInfo.ready||workerAfter!==null)return;
    workerWorking=true;workerDialogState('Restarting provisioning worker…','working');
    let accepted=false;
    try{
      const response=await fetch('/api/content-protection/worker-maintenance',{method:'POST',headers:headers(),credentials:'same-origin',body:JSON.stringify({confirm:true})});
      const data=await readJSON(response);if(!response.ok||!data.ok)throw Error(data.error||'Restart was not accepted.');
      accepted=true;workerAfter=data.restarted?data.started_at:null;
      for(let i=0;i<30;i++){
        const info=await workerRead();if(info.ready){workerDialogState('Worker ready · compatible runtime verified.');notify('Provisioning worker ready.','success');return;}
        workerDialogState('Waiting for fresh worker heartbeats…','working');await new Promise(r=>setTimeout(r,2000));
      }
      workerDialogState('Restart requested, but readiness is not yet verified. Use Check status or inspect the service journal.');
    }catch(e){workerDialogState(e.message+' Check status before attempting another restart.','error');if(!accepted)workerInfo=null;}
    finally{workerWorking=false;$('#ag116-worker-close').disabled=false;$('#ag116-worker-check').disabled=false;$('#ag116-worker-restart').disabled=!workerInfo||workerInfo.ready===true||workerAfter!==null;}
  };
  const durableActions=new Set(['apply','master-pause','master-resume','disable','rollback','confirm','clear-paused','policy-pause','policy-resume','policy-discard']);
  const activeOperation=o=>o&&['queued','running'].includes(o.state);
  async function operationRead(query){
    const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),15000);
    try{
      const r=await fetch('/api/content-protection/operations?'+query,{credentials:'same-origin',headers:headers(),cache:'no-store',signal:controller.signal});
      const d=await readJSON(r);if(!r.ok||!d.ok)throw Object.assign(Error(d.error||'Protection operation status unavailable.'),{terminalOperation:r.status===401||r.status===403});return d;
    }finally{clearTimeout(timer);}
  }
  async function followOperation(id,host){
    let missing=0,failures=0;
    for(;;){
      try{
        const d=await operationRead('id='+encodeURIComponent(id));
        if(!d.operation){if(++missing>=8)throw Object.assign(Error('Operation was not found. Refresh host status before submitting again.'),{terminalOperation:true});}
        else {
          const o=d.operation;missing=0;
          if(o.host!==host||o.id!==id)throw Object.assign(Error('Operation identity does not match the request.'),{terminalOperation:true});
          resultPending=o.state==='completed';showOperation(o,d.worker);if(activeOperation(o))failures=0;
          if(masterIntent!==null&&activeOperation(o))transitionState('working',masterIntent?'on':'off',$('#ag-loading-title').textContent,o.message);
          if(!activeOperation(o)){
            if(o.state!=='completed')throw Object.assign(Error(o.message),{terminalOperation:true});
            const r=await fetch('/api/content-protection/status?node='+encodeURIComponent(host),{headers:headers(),credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(240000)});
            const data=await readJSON(r);if(!r.ok||!data.ok||data.version!==5)throw Object.assign(Error('Controller completed, but host status is unavailable. Refresh before retrying.'),{terminalOperation:true});
            checkReportedRemoval(data);
            resultPending=false;showOperation(o,d.worker);
            $('#ag-loading-title').textContent='Operation completed';$('#ag-loading-text').textContent=o.message==='Policy and saved definition removed. Host status confirmed.'?'Policy removed. Host status refreshed.':'Host status refreshed. Review the current protection below.';
            return {response:r,data};
          }
        }
      }catch(e){if(e.terminalOperation||missing>=8)throw e;if(liveOperation?.state==='completed'&&++failures>=3)throw Object.assign(Error('Controller completed, but host status could not be refreshed. Review host status before retrying.'),{terminalOperation:true});if(liveOperation?.state!=='completed'&&++failures>=5){$('#ag-loading').hidden=false;$('#ag-loading-title').textContent='Waiting for operation status';$('#ag-loading-text').textContent='Connection unavailable. The queued work is not cancelled. Refresh to recover tracking; do not retry.';if(masterIntent!==null)transitionState('working',masterIntent?'on':'off','Waiting for operation status','Refresh to recover tracking; do not retry.');}}
      await new Promise(resolve=>setTimeout(resolve,document.hidden?6000:2000));
    }
  }
  async function submitOperation(action,body=payload()){
    const host=target,id=Array.from(crypto.getRandomValues(new Uint8Array(16)),v=>v.toString(16).padStart(2,'0')).join('');
    liveOperation=null;storeScope(scopeFor(id,host,action,body));
    try{
      const r=await fetch('/api/content-protection/operations',{method:'POST',headers:headers(),credentials:'same-origin',body:JSON.stringify({id,host,action,payload:body})});
      if(r.status===409)throw Object.assign(Error('Another operation or configuration conflict prevented this request. Your change was NOT submitted. Refresh to track existing work before retrying.'),{submissionRejected:true});
      if((r.status>=400&&r.status<500)||r.status===503){
        let d={};try{d=await readJSON(r);}catch(_){}
        if(r.status!==503||d.ok===false&&typeof d.error==='string')throw Object.assign(Error(d.error||'Protection request rejected. No new operation was accepted.'),{submissionRejected:true});
      }
      const d=await readJSON(r);
      if(r.ok&&d.ok&&d.operation?.id===id&&d.operation.host===host)showOperation(d.operation,d.worker);
    }catch(e){if(e.submissionRejected){operationScope=null;showOperation({id,host,action,state:'rejected',stage:'queued',message:e.message,created:Date.now()/1000,updated:Date.now()/1000});throw e;}}
    return followOperation(id,host);
  }
  async function recoverOperation(host,idle=false){
    let d;try{d=await operationRead(host?'node='+encodeURIComponent(host):'node='+encodeURIComponent(target));}catch(_){return false;}
    if(!d.operation||(idle&&(!idleEligible()||target!==host)))return false;
    const o=d.operation;
    operationScope=restoreScope(o.host,o.id);
    // On another tab/browser the exact affected rows are unknown: only show host-level operation status.
    if(!activeOperation(o)){
      if(operationScope||o.state==='review'||o.state==='rejected')showOperation(o,d.worker);
      return false;
    }
    target=o.host;busy=true;showOperation(o,d.worker);controls();
    if(!status){
      $('#ag111-sync-text').textContent='In progress';
      $('#cp-state').textContent='Updating';
      $('#cp-host-hint').textContent='Waiting for the controller result.';
    }
    void fetch('/api/content-protection/status?node='+encodeURIComponent(o.host),{
      headers:headers(),credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(2000)
    }).then(async response=>{
      if(!response.ok)return;
      const snapshot=await readJSON(response);
      if(snapshot.ok&&snapshot.version===5&&busy&&target===o.host&&liveOperation?.id===o.id&&activeOperation(liveOperation)){
        display(snapshot,true);
        refreshPolicyStates();
      }
    }).catch(()=>{});
    try{const result=await followOperation(o.id,target);await loadDefinitions();display(result.data,true);showWorker(result.data.provision_worker);msg('Operation completed. Host status refreshed.','good');}
    catch(e){markOperationReview(e.message);await loadDefinitions();if(liveOperation){$('#cp-error').hidden=true;$('#cp-message').hidden=true;return true;}$('#cp-error').hidden=false;$('#cp-error-text').textContent=e.message;msg('Operation needs review. Refresh host status before retrying.','warn');}
    finally{busy=false;controls();}
    return true;
  }
  function markOperationReview(message){
    resultPending=false;
    if(liveOperation&&liveOperation.state!=='rejected')showOperation({...liveOperation,state:'review',updated:Date.now()/1000,message});
  }
  async function call(action,interactive=false,automatic=false,options={}){
    if(busy||peerLoading)return;
    if(action==='status'&&(dirty||dohDirty)&&!(await ask('Discard unsaved changes?','Refreshing replaces unsaved protection and DNS settings with the host configuration.','Refresh status')))return;
    if(action==='apply'&&dohDirty){notify('Save your DNS settings first, or refresh to discard them.','warn');showView('enforcement');return;}
    if(action==='status'){dirty=false;engineUpgradeRequired=false;engineVersionNote='';controllerPackageState='unknown';$('#ag111-sync-text').textContent='Checking…';$('.ag-overview-strip').dataset.checking='true';if(!automatic)void loadDefinitions();}
    const switching=action==='master-pause'||action==='master-resume';
    if(switching&&(masterAsking||$('#ag11-master').disabled))return;
    if(switching&&workerInfo&&workerInfo.ready!==true){
      const detail='Protection worker unavailable. Review worker maintenance and retry only after it reports ready.';
      msg(detail,'warn');notify(detail,'warn');$('#ag115-worker').click();return;
    }
    if(action==='master-resume'&&status?.automatic_activation!==true){notify('Update the selected host AdGuard controller before resuming protection.','warn');return;}
    if(action==='master-pause'){
      masterAsking=true;controls();let accepted=false;
      try{accepted=await ask(options.maintenance?'Pause protection for setup?':'Pause host protection?','DNS filtering will stop for every customer on the selected server. Saved policies and assignments will be retained. '+(options.maintenance?'Setup opens only after the host confirms protection is off. Resume protection manually after maintenance.':'You can resume protection from this page.'),options.maintenance?'Pause & review':'Pause protection',[['Server',$('#cp-target').selectedOptions[0]?.textContent||target],['Running policies',String(status?.profiles?.length||0)],['Saved assignments','Retained']],[],'maintenance');}finally{masterAsking=false;controls();}
      if(!accepted||busy||$('#ag11-master').disabled)return;
    }
    if(action==='clear-paused'&&!options.confirmed&&!(await ask('Remove last assigned policy?','This removes the paused assignment, not the saved definition.','Remove assignment')))return;
    if(action==='disable'&&!options.confirmed&&!(await ask('Disable protection?','All AdGuard profiles on this host will be disabled. Existing firewall policies and tunnel configuration are preserved.','Disable protection')))return;
    if(action==='rollback'&&!(await ask('Roll back deployment?','Restore the previous confirmed protection configuration.','Roll back')))return;
    if(action==='apply'){
      if((!options.body&&!valid())||!status?.ready||status.pending_until)return;
      if(status.automatic_activation!==true){notify('Update the selected host AdGuard controller before applying policies.','warn');return;}
      checked=false;
    }
    if(['apply','disable','clear-paused','rollback','confirm'].includes(action)&&managerDialog.open)managerDialog.close();if(action!=='status'){liveOperation=null;operationScope=null;resultPending=false;}const before=status;const draftWasDirty=dirty;if(switching){masterIntent=action==='master-resume';transitionState('working',masterIntent?'on':'off',masterIntent?'Turning protection on':'Turning protection off','Waiting for the host to confirm the change.');}silentStatus=automatic&&action==='status'&&!!status;$('#cp-error').hidden=true;loading(({status:'Checking server',prepare:'Checking settings',apply:'Starting AdGuard protection',confirm:'Confirming protection',rollback:'Restoring previous protection',disable:'Disabling protection','policy-pause':'Pausing policy','policy-resume':'Resuming policy','policy-discard':'Removing paused policy'})[action]||'Working on server');busy=true;controls();if(!switching&&!(automatic&&action==='status'&&before))msg(action==='status'?'Checking selected host…':operation+' · '+($('#cp-target').selectedOptions[0]?.textContent||target));
    try{
      const method=action==='status'?'GET':'POST';
      let response,data;
      if(durableActions.has(action)){({response,data}=await submitOperation(action,options.body||payload()));}
      else {response=await fetch('/api/content-protection/'+action+'?node='+encodeURIComponent(target),{method,headers:headers(),credentials:'same-origin',...(method==='POST'?{body:JSON.stringify(payload())}:{})});data=await readJSON(response);}
      if(action==='status'){showWorker(data.provision_worker);engineUpgradeRequired=data.engine_update_required===true;controllerPackageState=data.controller_package_state||'unknown';if(engineUpgradeRequired&&data.required_version!=null)engineVersionNote='Installed protocol '+(data.installed_version??'unknown')+' · Required '+data.required_version+'.';}if(!response.ok||!data.ok||data.version!==5){if(action==='prepare'&&data.version===5){checked=false;msg(data.error||'Readiness check failed.','warn');if(managerDialog.open)managerDialog.close();notify(data.error||'Readiness check failed.','error');return;}throw new Error(data.error||'AdGuard Home protection host update required');}
      if(action==='prepare'){checked=true;msg('Settings are valid.','good');if(interactive)notify('Settings are valid.','success');}
      else {if(options.body?.remove_policy)await loadDefinitions();display(data,action!=='status');$('#ag111-sync-text').textContent='Checked '+new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});if(['apply','master-resume'].includes(action)&&data.pending_until){if(managerDialog.open)managerDialog.close();showView('protection');if(action==='apply')$('#cp-pending').scrollIntoView({block:'start'});}if(action==='apply'&&data.master_enabled===false&&!data.pending_until)notify('Assignments saved; protection remains off.','success');else if(action==='apply')notify(data.pending_until?'Controller returned a staged deployment; roll back and update the host.':data.observed||!data.profiles?.length?'Protection changes saved.':'Changes saved; check host status.',data.pending_until||(!data.observed&&data.profiles?.length)?'warn':'success');else if(action==='confirm')notify(data.observed&&!data.pending_until?'Protection confirmed.':'Confirmation returned; review host status.',data.observed&&!data.pending_until?'success':'warn');else if(action==='status'&&interactive)notify(data.ready?'Host status refreshed.':'Host requires setup or compatibility review.',data.ready?'success':'warn');else if(action==='disable'||action==='rollback')notify(action==='disable'?'Disable request completed. Review host status.':'Rollback request completed. Review host status.','info');}
      if(action==='status'&&transition?.dataset.phase==='verify'&&!data.pending_until){transition.hidden=true;transition.dataset.phase='idle';}
      if(switching){const direction=masterIntent?'on':'off';if(data.pending_until){transitionState('verify',direction,'Recovery required','Roll back and update the host controller.',true);}else if(data.master_enabled===masterIntent&&(masterIntent?(!data.profiles?.length||data.observed===true):Array.isArray(data.profiles)&&data.profiles.length===0)){transitionState('done',direction,masterIntent?'Protection on':'Protection off',masterIntent?(data.profiles?.length?'Host protection confirmed.':'Enabled · no assigned policies yet.'):'Assignments retained.');}else transitionState('error',direction,'Protection state not confirmed','Check the reported host state before trying again.');}
      if((action==='confirm'||action==='rollback')&&transition?.dataset.phase==='verify'){const enabled=data.master_enabled===true,confirmed=!data.pending_until&&(!data.profiles?.length||data.observed===true);transitionState(confirmed?'done':'error',enabled?'on':'off',confirmed?(enabled?'Protection on':'Protection off'):'Protection state not confirmed',confirmed?'Host status verified.':'Review host status.');}
      return true;
    }catch(e){checked=false;markOperationReview(e.message);let recovered=false;
      if(options.body?.remove_policy)await loadDefinitions();
      if(action!=='status'){try{const r=await fetch('/api/content-protection/status?node='+encodeURIComponent(target),{headers:headers(),credentials:'same-origin'}),d=await readJSON(r);if(r.ok&&d.ok&&d.version===5){const same=JSON.stringify(before?.profiles||[])===JSON.stringify(d.profiles||[]);if(draftWasDirty&&same&&!d.pending_until){status=d;dirty=true;display(d,false);}else display(d,true);recovered=true;}}catch(_) {}}
      if(!recovered){$('#ag111-sync-text').textContent='Check status';status=null;$('#cp-state').textContent='Status unavailable';$('#cp-state').dataset.state='warn';$('#cp-host-hint').textContent='Host state is unknown.';$('#cp-profile-count').textContent='—';$('#cp-interface-count').textContent='—';}
      if(managerDialog.open)managerDialog.close();const reported=action!=='status'&&liveOperation&&['review','rejected'].includes(liveOperation.state);
      if(reported){
        $('#cp-error').hidden=true;
        $('#cp-message').hidden=true;
        if(!recovered)$('#ag-loading-text').textContent+=' Host status unknown. Refresh before retrying.';
      }else{
        $('#cp-error').hidden=false;$('#cp-error-text').textContent=e.message+(recovered?'':' Refresh status before retrying.');const port=e.message.match(/resolver (105[3-6]) could not start/i);$('#cp-error-command').textContent=port?'sudo journalctl -u wgpanel-content-resolver@'+port[1]+'.service -n 40 --no-pager':'sudo /usr/bin/python3 /usr/local/lib/wgpanel-content-protection/engine.py preflight --network';msg(e.submissionRejected?'Request not submitted. Review the message below.':recovered?'Operation not confirmed. Running policy refreshed; see details below.':'Server status unknown. Refresh before retrying.','warn');
      }
      if(switching)transitionState('error',masterIntent?'on':'off','Protection change not confirmed',recovered?'Host status refreshed. Review error details.':'Check host status before retrying.',!!status?.pending_until);if(!automatic&&!reported)notify(e.submissionRejected?'Request not submitted. See details.':'AdGuard operation needs review. See details.','error');}
    finally{busy=false;masterIntent=null;silentStatus=false;delete $('.ag-overview-strip').dataset.checking;controls();if(!automatic&&action!=='prepare'&&status?.ready&&!status.pending_until&&p().scope==='peer'&&inventoryInterfaces().length&&!peerLoaded)void loadPeers();}
  }
  function closeHost(){const menu=$('#cp-host-menu');menu.hidden=true;$('#cp-host-button').setAttribute('aria-expanded','false');}
  function syncHost(){const sel=$('#cp-target'),btn=$('#cp-host-button');btn.querySelector('span').textContent=[...sel.options].find(x=>x.value===target)?.textContent||'Local server';btn.querySelector('.ag-host-chevron').hidden=false;}
  function renderHostMenu(){const menu=$('#cp-host-menu');menu.replaceChildren();for(const opt of $('#cp-target').options){const b=document.createElement('button');b.type='button';b.disabled=opt.disabled;b.className='ag-host-option';b.setAttribute('aria-current',String(opt.value===target));const icon=document.createElement('i');icon.className='fa-solid '+(opt.value==='local'?'fa-server':'fa-network-wired');icon.setAttribute('aria-hidden','true');const label=document.createElement('span');label.textContent=opt.textContent;const check=document.createElement('i');check.className='fa-solid fa-check';check.hidden=opt.value!==target;check.setAttribute('aria-hidden','true');b.append(icon,label,check);b.onclick=()=>{closeHost();$('#cp-host-button').focus();$('#cp-target').value=opt.value;$('#cp-target').dispatchEvent(new Event('change'));};menu.append(b);}if($('#cp-target').options.length===1){const note=document.createElement('p');note.className='ag-host-note';note.textContent=hostCatalogError?'Node catalog unavailable. Refresh the server list.':'No enabled remote nodes. Add or enable a node in Nodes.';menu.append(note);}const reload=document.createElement('button');reload.type='button';reload.className='ag-host-option ag-host-reload';reload.textContent='Refresh servers';reload.onclick=async()=>{await targets();};menu.append(reload);syncHost();}
  $('#cp-host-button').addEventListener('click',()=>{const menu=$('#cp-host-menu');if(!menu.hidden){closeHost();return;}renderHostMenu();menu.hidden=false;$('#cp-host-button').setAttribute('aria-expanded','true');(menu.querySelector('[aria-current=true]:not(:disabled)')||menu.querySelector('button:not(:disabled)'))?.focus();});
  document.addEventListener('click',e=>{if(!e.target.closest('.ag-host-control'))closeHost();});
  $('.ag-host-control').addEventListener('keydown',e=>{if(e.key==='Escape'){closeHost();$('#cp-host-button').focus();}if(['ArrowDown','ArrowUp'].includes(e.key)&&!$('#cp-host-menu').hidden){const options=[...$('#cp-host-menu').querySelectorAll('button:not(:disabled)')];const at=options.indexOf(document.activeElement);options[(at+(e.key==='ArrowDown'?1:-1)+options.length)%options.length]?.focus();e.preventDefault();}});
  let hostCatalogError=false;
  async function targets(){
    try{const response=await fetch('/api/content-protection/targets',{headers:headers(),credentials:'same-origin'});const d=await readJSON(response);if(!response.ok||!d.ok||!Array.isArray(d.targets))throw Error('Node catalog unavailable');hostCatalogError=false;
      const el=$('#cp-target');el.replaceChildren();for(const t of d.targets){const o=document.createElement('option');o.value=t.id;o.textContent=t.name+(t.enabled===false?' · Disabled':t.secure?'':' · HTTPS required');o.disabled=t.enabled===false||!t.secure;el.append(o);}if(![...el.options].some(o=>o.value===target)){const current=document.createElement('option');current.value=target;current.textContent='Selected server · unavailable';current.disabled=true;el.append(current);}el.value=target;renderHostMenu();
    }catch(e){hostCatalogError=true;renderHostMenu();msg('Node catalog unavailable. Local host can still be checked.','warn');}
  }
  $('#cp-target').addEventListener('change',async e=>{if(busy||peerLoading){e.target.value=target;return;}const next=e.target.value;if(next===target)return;if((dirty||dohDirty)&&!(await ask('Change server?','Unsaved protection and DNS settings on this host will be discarded.','Change server'))){e.target.value=target;return;}target=next;liveOperation=null;operationScope=null;$('#ag-loading').hidden=true;if(transition){clearTimeout(transitionTimer);transition.hidden=true;transition.dataset.phase='idle';}policyPage=0;$('#ag114-search').value='';definitions=[];definitionState='loading';++defSequence;$('#ag8-definition-feedback').textContent='Checking saved profiles…';for(const id of ['ag8-dot','ag8-doh','ag8-persist'])$('#'+id).value='keep';engineUpgradeRequired=false;engineVersionNote="";controllerPackageState="unknown";resetPeers();importChips=[];renderImportChips();$('#ag-doh-feedback').textContent='';$('#ag-library-feedback').textContent='';$('#cp-import-result').textContent='';$('#cp-import-file').value='';$('#cp-import-domains').value='';status=null;dirty=false;checked=false;profiles=[empty()];index=0;resetPeers();$('#cp-persist').checked=true;renderEditor();await recoverOperation(target);await call('status');});
  $('#cp-select-all').addEventListener('click',()=>{const eligible=$$('[data-cp-device]').filter(x=>!x.disabled).map(x=>x.value);p().interfaces=[...new Set([...p().interfaces,...eligible])];resetPeers();renderEditor();change();if(p().scope==='peer'&&inventoryInterfaces().length)loadPeers();});
  $('#cp-new-profile').addEventListener('click',()=>{if(profiles.length+individuallyPaused().length>=4)return;let n=1;while(displayedPolicies().some(x=>x.name===`Policy ${n}`))n++;const next={...empty(status?.doh_library?.default_revision,status?.enhanced_dns===true),name:`Policy ${n}`};if(!status?.profiles?.length&&profiles.length===1&&!p().interfaces.length&&!p().categories.length&&!p().blocked.length&&!p().allowed.length){profiles[0]=next;index=0;}else{profiles.push(next);index=profiles.length-1;}resetPeers();renderEditor();change();$('input[name=cp-preset]:checked')?.focus();});
  async function changeIndividualPolicy(row,action){
    if(busy||peerLoading||dirty||dohDirty||!status?.ready||status.pending_until||status.individual_policy_control!==true)return;
    const revision=status.revision,host=target;
    const verb=action==='policy-pause'?'Pause':'Resume';
    const effect=action==='policy-pause'?'Pause this policy only. Targets and settings are retained. Other policies and existing customer overrides stay assigned.':'Restore filtering for the saved targets after controller checks.';
    if(!await ask(verb+' policy?',effect,verb+' policy',[['Policy',row.name],['Targets',(row.interfaces||[]).join(', ')||'None']]))return;
    if(busy||peerLoading||dirty||dohDirty||status?.revision!==revision||host!==target){notify('Host state changed; review the policy and try again.','warn');return;}
    const reason=policyBlockReason(row,action==='policy-resume');if(reason){notify(reason,'warn');return;}
    await call(action,true,false,{confirmed:true,body:{name:row.name,revision:status.revision}});
  }
  async function removePolicyRow(row){
    if(busy||peerLoading||status?.pending_until||!row)return;
    const individual=isIndividualPaused(row);
    const running=individual?row:configured().find(x=>samePolicyName(x,row)),name=row.name;
    const targetLabel=row.scope==='peer'?String(row.peers?.length||0)+' configurations':(row.interfaces||[]).join(', ')||'None';
    const summary=[['Policy',name],['Server',$('#cp-target').selectedOptions[0]?.textContent||target],['Targets',targetLabel]];
    if(!running){
      if(!await ask('Discard draft policy?', 'This discards only the selected unsaved policy. Running protection is unchanged.','Discard draft',summary,[],'policy-removal'))return;
      if(busy||peerLoading)return;
      const at=profiles.findIndex(x=>samePolicyName(x,row));if(at<0)return;
      profiles.splice(at,1);if(!profiles.length)profiles=[empty(status?.doh_library?.default_revision,status?.enhanced_dns===true)];
      index=Math.min(index,profiles.length-1);resetPeers();
      dirty=configured().length?profiles.length!==configured().length||profiles.some(x=>!configured().some(y=>samePolicy(x,y))):profiles.some(x=>x.interfaces.length||x.categories?.length||x.blocked.length||x.allowed.length);
      checked=false;renderEditor();return;
    }
    if(dirty||dohDirty){notify('Finish or discard unsaved changes before removing a deployed policy.','warn');msg('Remove policy unavailable while other changes are unsaved. Review or refresh your draft first.','warn');return;}
    if(!status?.ready||status.version!==5)return;
    if(defBusy||definitionState!=='ready'){notify('Refresh saved policies before removing this policy.','warn');return;}
    const snapshot=status,host=target;
    const definition=definitions.find(d=>samePolicyName(row,d));
    if(definition&&!definition.revision){notify('Refresh saved policies before removing this policy.','warn');return;}
    const remaining=configured().filter(x=>!samePolicyName(x,row));
    const action=individual?'policy-discard':remaining.length?'apply':paused()?'clear-paused':'disable';
    if(action==='apply'&&status.automatic_activation!==true||individual&&status.individual_policy_control!==true){notify('Update the host controller before changing protection.','warn');return;}
    const effect=individual||paused()
      ?'The paused assignment and any saved definition will be deleted. Other policies and VPN configurations are kept.'
      :'DNS filtering for these targets will stop. The policy and any saved definition will be deleted. Other policies and VPN configurations are kept.';
    if(!await ask('Remove policy?',effect,'Remove policy',summary,[],'policy-removal'))return;
    if(busy||peerLoading||dirty||dohDirty||status!==snapshot||target!==host||defBusy){notify('Host state changed. Refresh and review the policy before retrying.','warn');return;}
    const body=individual?{name,revision:status.revision}:payload(remaining);
    if(!individual)body.persist=Boolean(paused()?status.paused_persist:status.persist);
    body.remove_policy={name,definition:definition?{id:definition.id,revision:definition.revision}:null};
    await call(action,true,false,{confirmed:true,body});
  }
  $('#cp-remove-profile').addEventListener('click',()=>void removePolicyRow(p()));
  function inventoryInterfaces(){return $$('[data-cp-device]').filter(x=>!x.disabled).map(x=>x.value);}
  const peerId=x=>x.interface+'|'+x.public_key;
  const peerName=x=>peerMeta[peerId(x)]?.name||peerLabels[peerId(x)]||x.name||'';
  const peerSubs=x=>peerMeta[peerId(x)]?.subscriptions||x.subscriptions||[];
  const peerText=x=>peerName(x)||peerSubs(x).map(s=>s.name).join(', ')||'Unnamed peer';
  const assignedElsewhere=x=>profiles.some((r,j)=>j!==index&&r.peers.some(y=>peerId(y)===peerId(x)));
  function renderPeers(){
    const list=$('#cp-selected-peers'),results=$('#cp-peer-results'),info=$('#cp-peer-inventory');list.replaceChildren();results.replaceChildren();
    if(p().scope!=='peer')return;
    const mk=(tag,text,cls)=>{const e=document.createElement(tag);if(text!=null)e.textContent=text;if(cls)e.className=cls;return e;};
    const subGroups=new Map();
    const candidates=peerCandidates;
    for(const x of candidates)for(const sub of peerSubs(x)){const id=String(sub.id);if(!subGroups.has(id))subGroups.set(id,{id,name:sub.name,rows:[]});subGroups.get(id).rows.push(x);}
    const selectedKeys=new Set(p().peers.map(peerId)), consumed=new Set();
    function button(name,detail,kind,rows,remove=false,disabled=false){const b=mk('button',null,remove?'ag6-chip':'ag6-result');b.type='button';b.dataset.kind=kind;b.disabled=disabled;const icon=mk('i',null,'fas '+(kind==='subscriptions'?'fa-layer-group':'fa-user'));icon.setAttribute('aria-hidden','true');const text=mk('span');text.append(mk('strong',name),mk('small',detail));b.append(icon,text,mk('i',null,'fas '+(remove?'fa-xmark':'fa-plus')));b.setAttribute('aria-label',(remove?'Remove ':'Add ')+name+' '+detail);b.onclick=()=>{const keys=new Set(rows.map(peerId));if(remove)p().peers=p().peers.filter(x=>!keys.has(peerId(x)));else{const missing=rows.filter(x=>!selectedKeys.has(peerId(x)));if(missing.some(assignedElsewhere)||p().peers.length+missing.length>128)return;p().peers=[...p().peers,...missing];$('#cp-peer-search').value='';}p().interfaces=[...new Set(p().peers.map(x=>x.interface))];profileTabs();renderPeers();change();$('#cp-peer-search').focus();};return b;}
    for(const sub of subGroups.values())if(sub.rows.length&&sub.rows.every(x=>selectedKeys.has(peerId(x))&&!consumed.has(peerId(x)))){list.append(button(sub.name,`Subscription #${sub.id} · ${sub.rows.length} selected host configurations`,'subscriptions',sub.rows,true));sub.rows.forEach(x=>consumed.add(peerId(x)));}
    for(const x of p().peers)if(!consumed.has(peerId(x)))list.append(button(peerText(x),`${peerSubs(x).length?'Subscription configuration':'Peer'} · ${x.interface} · ${(x.addresses||[]).join(', ')}`, 'peers',[x],true));
    const q=$('#cp-peer-search').value.trim().toLowerCase();
    info.textContent=peerLoading?'Loading customers…':!inventoryInterfaces().length?'No eligible interfaces on this host.':peerErrors.length?peerErrors.join(' · '):peerLoaded?`${p().peers.length} configurations selected`:'Load customers to search.';
    info.dataset.state=peerErrors.length?'warn':'';
    if(!q)return;
    const matches=(...parts)=>parts.some(x=>String(x||'').toLowerCase().includes(q));
    for(const sub of [...subGroups.values()].filter(x=>matches(x.name,x.id)).slice(0,20)){
      const rows=sub.rows.filter(x=>!selectedKeys.has(peerId(x)));if(!rows.length)continue;
      const unavailable=peerUnavailable.some(x=>peerSubs(x).some(y=>String(y.id)===sub.id));
      const blocked=unavailable||peerErrors.length>0||rows.some(assignedElsewhere)||p().peers.length+rows.length>128;
      results.append(button(sub.name,`Subscription #${sub.id} · ${rows.length} configurations on this host${blocked?' · unavailable or conflicting':''}`,'subscriptions',rows,false,blocked));
    }
    for(const x of candidates.filter(x=>!selectedKeys.has(peerId(x))&&matches(peerName(x),x.interface,...(x.addresses||[]))).slice(0,30))results.append(button(peerText(x),`${peerSubs(x).length?'Subscription configuration':'Peer'} · ${x.interface} · ${(x.addresses||[]).join(', ')}`,'peers',[x],false,assignedElsewhere(x)||p().peers.length>=128));
    for(const x of peerUnavailable.filter(x=>matches(peerName(x),...peerSubs(x).map(s=>s.name))).slice(0,10))results.append(mk('small',peerText(x)+' · '+x.interface+' · unavailable in live inventory','cp-help'));
    if(!results.children.length)results.append(mk('small','No matching unselected customers on this host.','cp-help'));
  }
  $$('input[name="cp-scope"]').forEach(e=>e.addEventListener('change',()=>{if(p().scope===e.value)return;p().scope=e.value;p().allow_customer_override=false;p().peers=[];p().interfaces=[];resetPeers();renderEditor();const validInterfaces=$$('[data-cp-device]').filter(x=>!x.disabled).map(x=>x.value);p().interfaces=p().interfaces.filter(n=>validInterfaces.includes(n));renderEditor();change();if(p().scope==='peer'&&inventoryInterfaces().length)loadPeers();}));
  $('#cp-peer-search').addEventListener('input',renderPeers);
  $('#cp-peer-search').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();const matches=$$('#cp-peer-results button:not(:disabled)');if(matches.length===1)matches[0].click();}});
  async function loadPeers(){
    if(peerLoading||busy||p().scope!=='peer'||!inventoryInterfaces().length)return;resetPeers();peerLoading=true;renderPeers();controls();const current=inventoryInterfaces();
    try{for(const iface of current){try{const response=await fetch('/api/content-protection/peers?node='+encodeURIComponent(target),{method:'POST',headers:headers(),credentials:'same-origin',body:JSON.stringify({interface:iface})});const data=await readJSON(response);if(!response.ok||!data.ok||data.version!==5||!Array.isArray(data.peers))throw new Error(data.error||'Peer inventory unavailable');peerCandidates.push(...data.peers.filter(x=>x.interface===iface));for(const [key,name] of Object.entries(data.peer_labels||{}))peerLabels[iface+'|'+key]=name;for(const [key,meta] of Object.entries(data.peer_metadata||{}))peerMeta[iface+'|'+key]=meta;peerUnavailable.push(...(data.unavailable_peers||[]).map(x=>({...x,interface:iface})));if(data.catalog_error)peerErrors.push(iface+': '+data.catalog_error);if(data.catalog_truncated)peerErrors.push(iface+': saved names catalog truncated');}catch(e){peerErrors.push(iface+': '+e.message);}}peerLoaded=true;}
    finally{peerLoading=false;renderPeers();controls();if(view==='protection')$('#cp-peer-search').focus();}
  }
  $('#cp-load-peers').addEventListener('click',loadPeers);
  $('#cp-name').addEventListener('input',e=>{p().name=e.target.value;profileTabs();change();});
  $('#cp-persist').addEventListener('change',change);
  $('#ag11-master').addEventListener('change',async()=>{const action=$('#ag11-master').checked?'master-resume':'master-pause';$('#ag11-master').checked=status?.master_enabled===true;await call(action,true);controls();});
  $$('[data-cp-action]').forEach(b=>b.addEventListener('click',()=>call(b.dataset.cpAction,true)));
  $$('input[name="cp-preset"]').forEach(e=>e.addEventListener('change',()=>{const old=p().preset;p().preset=e.value;if(p().name===old.charAt(0).toUpperCase()+old.slice(1)+' protection')p().name=e.value.charAt(0).toUpperCase()+e.value.slice(1)+' protection';$('#cp-name').value=p().name;profileTabs();renderCategories();change();}));
  for(const key of ['blocked','allowed']){
    const input=$('#cp-'+(key==='blocked'?'block':'allow')+'-input');
    const add=()=>{const v=input.value.trim().toLowerCase().replace(/\.$/,'');if(!v||/[/\s:*]/.test(v)||!v.includes('.')){msg('Enter a domain name without a URL, path or wildcard.','warn');notify('Enter a domain name, not a URL.','warn');return;}if(!p()[key].includes(v)&&p()[key].length<250){p()[key].push(v);chips(key);change();}input.value='';};
    $(`[data-cp-add="${key}"]`).addEventListener('click',add);input.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();add();}});
  }
  function renderCategories(){
    const el=$('#cp-categories');el.replaceChildren();const catalog=status?.category_catalog||[];
    const select=$('#cp-import-category'),previous=select.value;
    for(const option of [...select.options])if(option.dataset.userList)option.remove();
    for(const c of catalog.filter(c=>c.id.startsWith('user-'))){const o=document.createElement('option');o.value=c.id;o.textContent=c.label;o.dataset.userList='1';select.insertBefore(o,select.querySelector('[value=new]'));}
    if([...select.options].some(o=>o.value===previous))select.value=previous;
    $('#cp-import-name-row').hidden=select.value!=='new';syncRecommended();
    const grid=$('#ag-library-grid');grid.replaceChildren();const listQuery=$('#ag-library-search').value.trim().toLowerCase();
    if(!catalog.length){const note=document.createElement('p');note.className='cp-help';note.textContent='Filter lists are unavailable. Check the selected server.';grid.append(note);}
    for(const c of catalog){
      const selected=(p().categories||[]).includes(c.id),rev=p().category_revisions?.[c.id];
      if(selected){const chip=document.createElement('button');chip.type='button';chip.className='cp-chip ag-selected-chip';chip.textContent=c.label+(rev&&rev!==c.digest?' · update':'')+' ×';chip.setAttribute('aria-label','Remove '+c.label);chip.onclick=()=>{p().categories=p().categories.filter(id=>id!==c.id);delete p().category_revisions[c.id];renderCategories();change();};el.append(chip);}
      const card=document.createElement('article');card.className='ag-library-card';const top=document.createElement('div');top.className='ag-library-card-head';const icon=document.createElement('i');icon.className='fa-solid '+({adult:'fa-user-shield',malware:'fa-bug',phishing:'fa-shield-halved',gambling:'fa-ban',social:'fa-comments',ads:'fa-filter'}[c.id]||'fa-list');icon.setAttribute('aria-hidden','true');const title=document.createElement('strong');title.textContent=c.label;top.append(icon,title);const meta=document.createElement('small');meta.className='ag-list-status';meta.dataset.state=c.available?'good':'';meta.textContent=c.available?Number(c.count||0).toLocaleString()+' domains · Installed':'Not installed';const source=document.createElement('small');source.className='cp-help';source.textContent=c.recommended_source||'Personal domain list';const actions=document.createElement('div');actions.className='ag-library-actions';
      if(c.recommended_source){const download=document.createElement('button');download.type='button';download.className='btn secondary';download.textContent=c.available?'Update list':'Download list';download.onclick=()=>downloadRecommended(c);actions.append(download);}
      const manage=document.createElement('button');manage.type='button';manage.className='btn secondary ag-list-link';manage.textContent=c.available?'Manage list':'Add domains';manage.onclick=()=>openImport(c.id);actions.append(manage);card.append(top,meta,source,actions);if(!listQuery||[c.label,c.id,c.recommended_source||''].some(x=>x.toLowerCase().includes(listQuery)))grid.append(card);
    }
    if(!el.children.length){const note=document.createElement('span');note.className='cp-help';note.textContent=catalog.some(c=>c.available)?'No lists selected. Choose from the results below.':'No blocklists installed. Browse lists to get started.';el.append(note);}

    renderCategoryResults();
    for(const id of (p().categories||[]).filter(id=>!catalog.some(c=>c.id===id))){const b=document.createElement('button');b.type='button';b.className='cp-chip';b.textContent=id+' · unavailable ×';b.addEventListener('click',()=>{p().categories=p().categories.filter(c=>c!==id);delete p().category_revisions[id];renderCategories();change();});el.append(b);}
  }
  function renderCategoryResults(){const box=$('#ag-category-results'),q=$('#ag-category-search').value.trim().toLowerCase();box.replaceChildren();const matches=(status?.category_catalog||[]).filter(c=>c.available&&!p().categories.includes(c.id)&&(!q||c.label.toLowerCase().includes(q)||c.id.includes(q)));for(const c of matches.slice(0,12)){const b=document.createElement('button');b.type='button';b.className='ag-choice-row';const icon=document.createElement('span');icon.className='ag-list-add';icon.setAttribute('aria-hidden','true');const title=document.createElement('span');title.textContent=c.label;b.append(icon,title);b.onclick=()=>{p().categories.push(c.id);p().category_revisions[c.id]=c.digest;$('#ag-category-search').value='';renderCategories();change();$('#ag-category-search').focus();};box.append(b);}if(!matches.length){const t=document.createElement('small');t.className='cp-help';t.textContent=q?'No matching installed lists.':'No more installed lists. Download or import a list.';box.append(t);}}
  $('#ag-category-search').addEventListener('input',renderCategoryResults);
  $('#ag-category-search').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();$('#ag-category-results button:not(:disabled)')?.click();}});
  $('#ag-library-search').addEventListener('input',()=>{renderCategories();controls();});
  function updateImportDraft(note=''){
    const pending=$('#cp-import-domains').value.trim().split(/\r?\n/).filter(x=>x.trim()&&!/^[#!]/.test(x.trim())).length;
    const file=$('#cp-import-file').files[0];$('#ag-file-indicator').textContent=file?'· File selected':'';$('#ag-clear-file').hidden=!file;
    $('#cp-import-draft').textContent=note||[importChips.length?`${importChips.length} staged (not saved)`:null,pending?`${pending} typed (not saved)`:null,file?`${file.name} selected (not saved)`:null].filter(Boolean).join(' · ')||'No unsaved domains. Enter a domain and press Enter or Add to draft.';
    $('#cp-import-stage').disabled=!!file||!$('#cp-import-domains').value.trim();
  }
  function renderImportChips(){const box=$('#ag-import-chips');box.replaceChildren();for(const domain of importChips){const b=document.createElement('button');b.type='button';b.className='cp-chip ag-selected-chip';b.textContent=domain+' ×';b.setAttribute('aria-label','Remove staged domain '+domain);b.onclick=()=>{importChips=importChips.filter(x=>x!==domain);renderImportChips();};box.append(b);}updateImportDraft();}
  function stageDomains(){
    const input=$('#cp-import-domains');if($('#cp-import-file').files.length){updateImportDraft('Remove the selected file before entering domains.');return;}
    const lines=input.value.split(/\r?\n/).map(x=>x.trim().toLowerCase().replace(/\.$/,'')).filter(x=>x&&!/^[#!]/.test(x));
    if(!lines.length)return;
    const pattern=/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
    if(lines.some(x=>x.length>253||!pattern.test(x)||/^\d+(?:\.\d+){3}$/.test(x))){updateImportDraft('Use valid domain names, one per line, without URLs, wildcards or IP addresses. Use Punycode for internationalized names.');return;}
    const next=[...new Set([...importChips,...lines])];if(next.join('\n').length>48000){updateImportDraft('Draft limit reached. Use a TXT file for larger lists.');return;}
    importChips=next;input.value='';renderImportChips();input.focus();
  }
  $('#cp-import-domains').addEventListener('keydown',e=>{if(e.key==='Enter'&&!e.shiftKey&&!e.isComposing){e.preventDefault();stageDomains();}});
  $('#cp-import-domains').addEventListener('input',()=>updateImportDraft());
  $('#cp-import-file').addEventListener('change',()=>updateImportDraft());$('#ag-clear-file').addEventListener('click',()=>{$('#cp-import-file').value='';updateImportDraft();});
  $('#cp-import-stage').addEventListener('click',stageDomains);
  const importResult=(t,state='')=>{const el=$('#cp-import-result');el.textContent=t;el.dataset.state=state;$('#ag-library-feedback').textContent=t;$('#ag-library-feedback').dataset.state=state;};
  function syncImportMode(reset=false){
    const id=$('#cp-import-category').value,c=status?.category_catalog?.find(x=>x.id===id),existing=!!c?.available,mode=$('#cp-import-mode');
    $('#cp-import-name-row').hidden=id!=='new';$('#cp-import-mode-row').hidden=!existing;
    if(reset||!existing)mode.value=existing?'append':'replace';
    $('#cp-import-mode-help').textContent=mode.value==='append'?`Keeps all ${Number(c?.count||0).toLocaleString()} existing domains. Duplicate entries are removed.`:'Removes all existing domains from the new library revision, including earlier manual additions.';
    $('#ag-import-title').textContent=id==='new'?'Create filter list':existing?'Manage '+c.label:'Add domains · '+(c?.label||id);
    $('#cp-import-save-label').textContent=id==='new'?'Create list':!existing?'Save list':mode.value==='append'?'Save new domains':'Replace list';
  }
  function syncRecommended(){const c=status?.category_catalog?.find(c=>c.id===$('#cp-import-category').value);$('#cp-recommended-row').hidden=!c?.recommended_source;$('#cp-recommended-source').textContent=c?.recommended_source||'';syncImportMode();}
  $('#cp-import-category').addEventListener('change',()=>{syncImportMode(true);syncRecommended();});
  $('#cp-import-mode').addEventListener('change',()=>syncImportMode());
  async function downloadRecommended(c){
    if(busy||peerLoading||!status?.ready||status.pending_until||status.named_lists!==true||!c?.recommended_source)return;
    if(c.available&&!(await ask('Update '+c.label+' list?','Replace the library revision with the recommended list. Manual additions to this list will be removed from the new revision. Running protection remains unchanged.','Update list')))return;
    loading('Downloading '+c.label+' list');busy=true;controls();importResult('Downloading and validating '+c.recommended_source+'…','working');try{
      const r=await fetch('/api/content-protection/import-list?node='+encodeURIComponent(target),{method:'POST',headers:headers(),credentials:'same-origin',body:JSON.stringify({category:c.id,mode:'replace',recommended:true})});const d=await readJSON(r);if(!r.ok||!d.ok||d.version!==5||!Array.isArray(d.category_catalog))throw Error(d.error||'Recommended list unavailable');status.category_catalog=d.category_catalog;renderCategories();importResult(Number(d.imported.count).toLocaleString()+' domains saved to the library. Select the list in Protection to activate it.','good');notify('Recommended list installed.','success');
    }catch(e){importResult(e.message,'error');notify(e.message,'error');}finally{busy=false;controls();}
  }
  $('#cp-recommended').addEventListener('click',()=>downloadRecommended(status?.category_catalog?.find(c=>c.id===$('#cp-import-category').value)));
  $('#cp-import-save').addEventListener('click',async()=>{
    if(busy||peerLoading||!status?.ready||status.pending_until)return;
    if(status.named_lists!==true){importResult('Update the host engine using setup_adguard.sh before importing lists.');return;}
    let category=$('#cp-import-category').value;const file=$('#cp-import-file').files[0],mode=$('#cp-import-mode').value;let domains=[...importChips,$('#cp-import-domains').value].filter(Boolean).join('\n');
    if(category==='new'){const slug=$('#cp-import-name').value.trim().toLowerCase().replace(/ +/g,'-');if(!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)||slug.length>40){importResult('Use a name of up to 40 letters, numbers, spaces or hyphens.');return;}category='user-'+slug;if(status.category_catalog?.some(c=>c.id===category)){importResult('That list already exists. Select it to append or replace.');return;}}
    if(file&&domains.trim()){importResult('Choose a TXT file or enter domains manually, not both. Your draft has been kept.','error');return;}
    if(file&&file.size>16*1024*1024){importResult('File exceeds 16 MiB.');return;}
    if(!file&&!domains.trim()){importResult('Choose a domain-list file or enter domains.');return;}
    const exists=status.category_catalog?.some(c=>c.id===category&&c.available);if(exists&&mode==='replace'&&!(await ask('Replace all existing domains?','This replaces the existing library revision, including any manual additions. Active profiles are unchanged.','Replace list')))return;
    loading('Importing domain list');busy=true;controls();try{
      if(file)domains=await file.text();const body=JSON.stringify({category,domains,mode});
      if(!domains.trim()||new TextEncoder().encode(domains).length>16*1024*1024||new TextEncoder().encode(body).length>20*1024*1024)throw Error('Empty or oversized domain list.');
      importResult('Importing and validating domains…','working');
      const r=await fetch('/api/content-protection/import-list?node='+encodeURIComponent(target),{method:'POST',headers:headers(),credentials:'same-origin',body});if(r.status===413)throw Error('Upload exceeds panel or proxy limits. Use the host CLI for this list.');const d=await readJSON(r);if(!r.ok||!d.ok||d.version!==5||!Array.isArray(d.category_catalog))throw Error(d.error||'List import unavailable. Update the host engine.');
      status.category_catalog=d.category_catalog;renderCategories();$('#cp-import-category').value=category;$('#cp-import-name-row').hidden=true;syncRecommended();const saved=Number(d.imported.count).toLocaleString()+' domains saved in the library. Select the list in Protection and apply changes to activate it.';$('#cp-import-domains').value='';importChips=[];$('#cp-import-file').value='';$('#cp-import-name').value='';renderImportChips();syncImportMode(true);importResult(saved,'good');$('#cp-list-import').close();notify(saved,'success');
    }catch(e){importResult(e.message,'error');notify(e.message,'error');}finally{busy=false;controls();}
  });
  $('#cp-update-lists').addEventListener('click',()=>{for(const c of status?.category_catalog||[])if(c.available&&p().categories.includes(c.id))p().category_revisions[c.id]=c.digest;renderCategories();change();msg('Updated lists selected. Apply changes to activate.');});
  $('#cp-customer-override').addEventListener('change',e=>{p().allow_customer_override=e.target.checked;renderEditor();change();});
  $('#cp-restrict-doh').addEventListener('change',e=>{p().restrict_doh=e.target.checked;if(e.target.checked&&!p().doh_revision)p().doh_revision=status?.doh_library?.default_revision||null;change();});
  $('#cp-restrict-dot').addEventListener('change',e=>{p().restrict_dot=e.target.checked;change();});
  function renderDiagnostics(){const sel=$('#cp-test-profile'),old=sel.value;sel.replaceChildren();for(const p of status?.profiles||[]){const o=document.createElement('option');o.value=p.name;o.textContent=p.name+' · '+p.preset+' · '+p.interfaces.join(', ');sel.append(o);}if([...sel.options].some(o=>o.value===old))sel.value=old;$('#cp-diagnostic-result').textContent='Run checks to verify the running server resolver.';$('#ag-domain-result').hidden=true;for(const id of ['redirect','encrypted','guard','doh'])$('#ag-count-'+id).textContent='—';}
  function counters(d){if(!d.counters)return;for(const [id,key] of [['redirect','redirect_packets'],['encrypted','encrypted_dns_drop_packets'],['guard','guard_drop_packets'],['doh','doh_drop_packets']])$('#ag-count-'+id).textContent=Number(d.counters[key]||0).toLocaleString();}
  async function diagnostics(test){
    if(busy||peerLoading||!status?.observed)return;const domain=$('#cp-test-domain').value.trim();if(test&&!domain){$('#cp-test-domain').focus();notify('Enter a domain to test.','warn');return;}
    loading(test?'Testing domain':'Reading firewall counters');busy=true;controls();try{const r=await fetch('/api/content-protection/diagnostics?node='+encodeURIComponent(target),{method:'POST',headers:headers(),credentials:'same-origin',body:JSON.stringify(test?{profile:$('#cp-test-profile').value,domain}:{})});const d=await readJSON(r);if(!r.ok||!d.ok||d.version!==5)throw Error(d.error||'Diagnostics unavailable');counters(d);if(d.probe){const el=$('#ag-domain-result');el.hidden=false;el.replaceChildren();const title=document.createElement('strong');const result=d.probe.result;title.textContent=({ 'zero-address':'Blocked DNS response (zero address)','nxdomain':'Domain not found (NXDOMAIN)','resolved':'Domain resolved','no-answer':'No usable answer'})[result]||'DNS response';el.dataset.state=result==='zero-address'?'good':'neutral';const details=document.createElement('small');details.textContent=d.probe.domain+' · '+d.probe.profile+' · RCODE '+d.probe.rcode+' · '+d.probe.answers+' answers';el.append(title,details);}else notify('Firewall counters refreshed.','success');}catch(e){$('#cp-diagnostic-result').textContent=e.message;notify('Diagnostic request failed. See details.','error');}finally{busy=false;controls();}}
  $$('[data-ag-domain]').forEach(b=>b.addEventListener('click',()=>{$('#cp-test-domain').value=b.dataset.agDomain;diagnostics(true);}));
  async function verifyResolvers(result){
    if(busy||peerLoading||!status?.observed)return;
    loading('Checking running resolvers');busy=true;controls();result.textContent='Checking running resolvers…';
    try{const r=await fetch('/api/content-protection/diagnostics?node='+encodeURIComponent(target),{method:'POST',headers:headers(),credentials:'same-origin',body:JSON.stringify({verify:true})});const d=await readJSON(r);if(!r.ok||!d.ok||!Array.isArray(d.verification)||!d.verification.length)throw Error(d.error||'Resolver verification unavailable. Update host engine.');counters(d);result.replaceChildren();for(const row of d.verification){const line=document.createElement('div');line.className='ag-check-line';line.dataset.state=row.passed?'good':'error';line.textContent=(row.passed?'Passed · ':'Failed · ')+row.profile+' — '+row.detail;result.append(line);}const note=document.createElement('small');note.textContent='Server checks only. Test a real VPN client separately.';result.append(note);notify(d.verification.every(x=>x.passed)?'Server resolver checks passed. Client verification is still required.':'A resolver check failed. Review details.',d.verification.every(x=>x.passed)?'success':'error');}catch(e){result.textContent=e.message;notify(e.message,'error');}finally{busy=false;controls();}
  }
  $('#cp-verify-active').addEventListener('click',()=>verifyResolvers($('#cp-diagnostic-result')));
  $('#cp-test').addEventListener('click',()=>diagnostics(true));$('#cp-counters').addEventListener('click',()=>diagnostics(false));
  function updateDeadline(){if(!status?.pending_until)return;const sec=Math.max(0,Math.ceil(status.pending_until-Date.now()/1000));$('#cp-deadline').textContent=sec?'Time remaining: '+Math.floor(sec/60)+':'+String(sec%60).padStart(2,'0'):'Recovery window expired. Refresh status to check rollback.';}
  setInterval(updateDeadline,1000);
  const dohFields=['#ag-doh-extended','#ag-doh-extended-ips','#ag-doh-auto','#ag-doh-custom','#ag-doh-exceptions'];
  let dohDirty=false;
  const shortRev=r=>r==='legacy'||!r?'Built-in (original)':r.slice(0,12);
  function dohControls(){
    const d=status?.doh_library, locked=busy||peerLoading||!status?.ready||!!status?.pending_until||!d||!!d.error;
    $('#ag105-library-info').hidden=!d||!!d.error;
    for(const id of dohFields)$(id).disabled=locked;
    $('#ag-doh-extended-ips').disabled=locked||!$('#ag-doh-extended').checked;
    $('#ag-doh-auto').disabled=locked||!$('#ag-doh-extended').checked;
    $('#ag-doh-auto-row').hidden=!$('#ag-doh-extended').checked;
    const missing=!!d?.extended&&(!d.feed_hosts||(d.extended_ips&&!d.feed_ips));
    const needsReview=!!d?.digest&&(!d.extended||!!d.feed_hosts)&&(!d.extended_ips||!!d.feed_ips)&&(d.digest!==d.default_revision||(d.running_revisions||[]).some(r=>r!==d.digest));
    const canSave=dohDirty||!d?.digest&&$('#ag-doh-extended').checked;
    $('#ag-doh-save').hidden=!canSave;
    $('#ag-doh-save').disabled=locked||!canSave;
    $('#ag-doh-save').textContent=$('#ag-doh-extended').checked?'Save & download':'Save settings';
    $('#ag-doh-refresh').hidden=canSave||!d?.extended;
    $('#ag-doh-refresh').disabled=locked||dohDirty||!d?.extended;
    $('#ag-doh-refresh').textContent=missing?'Download list':'Check for updates';
    $('#ag-doh-review').hidden=!needsReview||dohDirty;
    $('#ag-doh-use').disabled=locked||dohDirty||!needsReview;
    $('#ag-doh-review-title').textContent=d?.running_revisions?.length?'Endpoint update available':'Endpoint revision ready';
    $('#ag-doh-review-text').textContent=d?.running_revisions?.length?'Review the new list and test a connected device before confirming.':'Set the default for future Secure DNS restrictions.';
    $('#ag-doh-state').textContent=!d||d.error?'Unavailable':dohDirty?'Unsaved settings':missing?'Download needed':needsReview?'Update ready':d.extended?'List ready':'Built-in library';

  }
  function endpointCounts(){for(const id of ['custom','exceptions']){const count=$('#ag-doh-'+id).value.split(/\r?\n/).filter(x=>x.trim()).length;$('#ag-doh-'+id+'-count').textContent=count+' entered '+(count===1?'line':'lines');}}
  function renderDoh(){
    const d=status?.doh_library;dohDirty=false;
    $('#ag-doh-unavailable').hidden=!!d&&!d.error;$('#ag-doh-unavailable').textContent=d?.error||'Update the host engine to manage endpoint libraries.';
    $('#ag-doh-editor').hidden=!d||!!d.error;$('#ag105-library-info').hidden=!d||!!d.error;
    $('#ag-doh-state').textContent=!d||d.error?'Unavailable':d.digest?'Candidate saved':'Built-in library available';
    if(!d||d.error){dohControls();return;}
    $('#ag-doh-hosts').textContent=Number(d.hosts).toLocaleString();$('#ag-doh-v4').textContent=Number(d.ipv4).toLocaleString();$('#ag-doh-v6').textContent=Number(d.ipv6).toLocaleString();
    $('#ag-doh-running').textContent=d.running_revisions?.length?d.running_revisions.map(shortRev).join(' · '):'No enhanced profiles';
    $('#ag-doh-default').textContent=shortRev(d.default_revision);
    $('#ag-doh-candidate').textContent=d.digest?shortRev(d.digest):'Not saved';
    $('#ag-doh-builtins').textContent=`Included: ${d.builtin_hosts} hostnames · ${d.builtin_ips} public IPs`;
    $('#ag-doh-fetched').textContent=d.fetched_at?`Last fetched ${new Date(d.fetched_at*1000).toLocaleString()} · ${d.feed_hosts} hostnames · ${d.feed_ips} IPs cached`:'Public feed not downloaded';
    $('#ag-doh-extended').checked=!!d.extended;$('#ag-doh-extended-ips').checked=!!d.extended_ips;$('#ag-doh-auto').checked=!!d.auto_refresh;
    $('#ag-doh-custom').value=d.custom||'';$('#ag-doh-exceptions').value=d.exceptions||'';endpointCounts();
    dohControls();
  }
  for(const id of dohFields)$(id).addEventListener('input',()=>{endpointCounts();dohDirty=true;if(!$('#ag-doh-extended').checked){$('#ag-doh-extended-ips').checked=false;$('#ag-doh-auto').checked=false;}$('#ag-doh-feedback').textContent='Save your changes to continue.';dohControls();});
  async function dohRequest(action,body,label){
    if(busy||peerLoading)return false;loading(label);busy=true;controls();$('#ag-doh-feedback').textContent=label+'…';
    try{const r=await fetch('/api/content-protection/'+action+'?node='+encodeURIComponent(target),{method:'POST',headers:headers(),credentials:'same-origin',body:JSON.stringify({...body,revision:status?.revision})}),d=await readJSON(r);if(!r.ok||!d.ok||!d.doh_library)throw Error(d.error||'Endpoint library operation failed');if(action!=='doh-library-use'&&status?.revision!==d.revision){display(d,true);}else{status=d;renderDoh();}$('#ag-doh-feedback').textContent=action==='doh-library-use'?'Endpoint revision approved for future Secure DNS restrictions.':action==='doh-library-refresh'?'Endpoint update check complete. Running protection unchanged.':'Library settings saved. Running protection unchanged.';notify($('#ag-doh-feedback').textContent,'success');return true;
    }catch(e){$('#ag-doh-feedback').textContent=e.message;notify(e.message,'error');return false;}finally{busy=false;controls();}
  }
  $('#ag-doh-save').addEventListener('click',async()=>{
    if(busy||peerLoading)return;
    const config={extended:$('#ag-doh-extended').checked,extended_ips:$('#ag-doh-extended-ips').checked,auto_refresh:$('#ag-doh-auto').checked,custom:$('#ag-doh-custom').value,exceptions:$('#ag-doh-exceptions').value};
    if(await dohRequest('doh-library-save',config,'Saving DNS settings')&&config.extended){
      await dohRequest('doh-library-refresh',{},'Downloading DNS list');
    }
  });
  $('#ag-doh-refresh').addEventListener('click',()=>dohRequest('doh-library-refresh',{},'Downloading endpoint lists'));
  $('#ag-doh-use').addEventListener('click',async()=>{
    const d=status?.doh_library;if(!d?.digest||dohDirty||busy||peerLoading)return;
    if(d.extended&&!d.feed_hosts){$('#ag-doh-feedback').textContent='Fetch the hostname feed first.';return;}
    if(d.extended_ips&&!d.feed_ips){$('#ag-doh-feedback').textContent='Fetch the IP feed first.';return;}
    if(status?.profiles?.some(x=>x.restrict_doh)){
      if(!profiles.some(x=>x.restrict_doh)){notify('Enable enhanced DNS on at least one profile first.','warn');return;}
      if(!(await ask('Review endpoint update?','Stage this revision for running Secure DNS policies. Apply and verify the changes separately.','Review protection',[['Server',$('#cp-target').selectedOptions[0]?.textContent||target],['Revision',shortRev(d.digest)]])))return;
      for(const p of profiles)if(p.restrict_doh)p.doh_revision=d.digest;change();showView('protection');$('#ag-tab-protection').focus();msg('New DNS list selected. Apply changes to activate it.','warn');
    }else{
      if(!(await ask('Approve endpoint update?','Use this revision for future policies with Secure DNS restriction enabled. Running protection is unchanged.','Approve update',[['Server',$('#cp-target').selectedOptions[0]?.textContent||target],['Revision',shortRev(d.digest)],['Endpoints',`${Number(d.hosts||0).toLocaleString()} hostnames · ${Number(d.ipv4||0)+Number(d.ipv6||0)} IPs`]])))return;
      if(await dohRequest('doh-library-use',{doh_revision:d.digest},'Approving endpoint library')){for(const p of profiles)if(p.restrict_doh)p.doh_revision=d.digest;renderEditor();}
    }
  });
  let setupPoll=null,setupBusy=false,setupState='idle',setupRequestedAt=0,setupCanStart=false,setupCanRemove=false,setupInstalled=false,setupOperation='install',setupLog='',setupInvocation='',setupBaseline='',setupWatched=false;
  const setupDialog=$('#ag-setup-dialog');
  function setupVisual(state,note){
    const area=$('.ag-setup-status'), outdated=engineOutdated(), differs=target==='local'&&controllerPackageState==='different';
    const liveState=state==='running'||state==='checking'||state==='unavailable'||state==='remote'?state:outdated?'update':differs?'different':!setupInstalled?'idle':status?.ready?'ready':'unknown';
    const labels={idle:'Ready to install',ready:'Engine ready',update:'Engine update required',different:'Controller update available',unknown:'Compatibility not verified',running:setupOperation==='uninstall'?'Uninstalling…':'Installing / updating…',remote:'Remote setup',checking:'Checking installer…',unavailable:'Setup unavailable'};
    area.dataset.state=liveState==='ready'?'success':liveState==='update'||liveState==='different'||liveState==='unavailable'?'failed':liveState;
    $('#ag-setup-state').textContent=labels[liveState];area.querySelector('i').className='fa-solid '+({idle:'fa-download',ready:'fa-check',update:'fa-triangle-exclamation',different:'fa-download',unknown:'fa-circle-question',running:'fa-arrows-rotate',remote:'fa-terminal',checking:'fa-arrows-rotate',unavailable:'fa-circle-exclamation'}[liveState]||'fa-info');
    $('#ag111-installed').textContent=state==='checking'?'Checking…':state==='remote'||state==='unavailable'?'Not verified':setupInstalled?'Installed':'Not detected';
    $('#ag111-compatible').textContent=outdated?'Update required':differs?'Files differ':status?.ready?'Compatible':'Not verified';
    $('#ag-setup-note').textContent=note||(liveState==='update'?'Installed controller lacks required capabilities. Update during maintenance.':liveState==='different'?'Installed controller differs from the panel package.':liveState==='ready'?'Installed controller is ready. Protection is controlled separately.':liveState==='unknown'?'Current host compatibility could not be confirmed.':liveState==='idle'?'Install the host controller to get started.':'');
    $('#ag-setup-log-state').textContent=state==='running'?'Live':state==='success'?(setupWatched?'Completed':'Last run: succeeded'):state==='failed'?'Last run: failed':'No recent activity';
    if(['running','failed','unavailable'].includes(state))$('#ag-setup-details').open=true;
  }
  function setupButtons(){const local=target==='local',locked=setupBusy||!local||['running','checking'].includes(setupState)||!!status?.profiles?.length||!!status?.pending_until||status?.master_enabled===true;$('#ag-setup-start').hidden=!local;$('#ag-setup-start').disabled=locked||!setupCanStart;$('#ag-setup-start').innerHTML='<i class="fa-solid fa-download" aria-hidden="true"></i> '+(setupInstalled?'Update engine':'Install AdGuard');$('#ag-setup-remove').hidden=!local||!setupInstalled;$('#ag-setup-remove').disabled=locked||!setupCanRemove;$('#ag-setup-refresh').hidden=!local||setupState!=='unavailable';$('#ag-setup-refresh').disabled=setupBusy||!local;$('.ag-log-tools').hidden=!local||!setupLog;$('#ag-setup-copy').disabled=!setupLog;$('#ag-setup-download').disabled=!setupLog;}
  function renderSetupLog(value){const el=$('#ag-setup-log'),follow=el.scrollHeight-el.scrollTop-el.clientHeight<45;setupLog=value||'';if(el.textContent!==(setupLog||'No setup activity recorded yet.'))el.textContent=setupLog||'No setup activity recorded yet.';if(follow)el.scrollTop=el.scrollHeight;}
  async function setupRequest(action=null){if(setupBusy||target!=='local')return;setupBusy=true;setupButtons();try{
    const response=await fetch('/api/content-protection/setup?node=local',{method:action?'POST':'GET',headers:headers(),credentials:'same-origin',cache:'no-store',...(action?{body:JSON.stringify({confirm:true,operation:action})}:{})}),d=await readJSON(response);if(target!=='local')return;if(!response.ok||!d.ok)throw Error((d.message||d.error||'Setup service unavailable')+' (HTTP '+response.status+')');
    if(action){setupRequestedAt=Date.now();setupBaseline=setupInvocation;setupOperation=action;setupWatched=true;}
    if(!action&&setupState==='running'&&setupRequestedAt&&((d.state==='idle')||(['success','failed'].includes(d.state)&&setupBaseline&&d.invocation_id===setupBaseline))){if(Date.now()-setupRequestedAt<15000)return;throw Error('The new maintenance invocation could not be verified. Check the service log before retrying.');}
    const completed=setupState==='running'&&['success','failed'].includes(d.state);if(d.state==='running')setupWatched=true;
    setupState=d.state;setupInvocation=d.invocation_id||setupInvocation;setupOperation=d.operation||setupOperation;setupInstalled=!!d.installed;setupCanStart=d.can_start===true;setupCanRemove=d.can_remove===true;
    renderSetupLog(d.logs);if(completed&&!dirty&&!dohDirty&&!busy){setupVisual('checking','Checking engine compatibility after maintenance…');await call('status',false,true);}
    setupVisual(d.state,d.blocked_reason||(d.state==='running'?'Maintenance is running on the host. You may close this window.':d.state==='failed'?'The last maintenance operation failed. Review the log.':''));
  }catch(e){setupCanStart=false;setupCanRemove=false;setupState='unavailable';setupVisual('unavailable',e.message);renderSetupLog(setupLog);}finally{setupBusy=false;setupButtons();}}
  function openSetup(){if(busy||peerLoading||setupBusy||setupDialog.open)return;setupState=target==='local'?'checking':'remote';setupRequestedAt=0;setupCanStart=false;setupCanRemove=false;setupInstalled=false;setupOperation='install';setupWatched=false;setupInvocation='';setupBaseline='';$('#ag-setup-host').textContent=$('#cp-target').selectedOptions[0]?.textContent||target;$('#ag-setup-capability').textContent=target==='local'?'Local installation':'Terminal required';$('#ag-setup-remote').hidden=target==='local';$('#ag-setup-details').open=false;$('#ag-setup-details').hidden=target!=='local';setupVisual(setupState,target==='local'?'Checking installation service…':'Remote installation and removal require the selected host terminal.');renderSetupLog('');setupDialog.showModal();setupButtons();if(target==='local'){setupRequest();setupPoll=setInterval(()=>{if(setupDialog.open&&setupState==='running')setupRequest();},2000);}}
  async function reviewSetup(){
    if(busy||peerLoading||setupBusy||setupDialog.open||masterAsking)return;
    const host=target;
    if(status?.pending_until){notify('Resolve the pending protection recovery before reviewing setup.','warn');return;}
    if(status?.master_enabled===true||status?.profiles?.length){
      if(workerInfo&&workerInfo.ready!==true){
        const detail='The provisioning worker must be ready before protection can be paused for setup. Review worker maintenance, then return to Review setup.';
        msg(detail,'warn');notify(detail,'warn');$('#ag115-worker').click();return;
      }
      if($('#ag11-master').disabled){
        const detail='Protection must be paused before setup. Resolve pending edits or controller health, then refresh host status. If the controller is incompatible, follow the existing maintenance procedure.';
        msg(detail,'warn');notify(detail,'warn');return;
      }
      const completed=await call('master-pause',true,false,{maintenance:true});
      if(!completed||target!==host)return;
      if(status?.master_enabled!==false||!Array.isArray(status.profiles)||status.profiles.length||status.pending_until||!status.ready){
        const detail='Protection off was not confirmed. Setup remains closed. Refresh status and review the operation before retrying.';
        msg(detail,'warn');notify(detail,'warn');return;
      }
    }
    openSetup();
  }
  $('#ag105-library-info').onclick=()=>$('#ag-doh-details').showModal();$('#ag105-guide-empty').onclick=()=>$('#ag105-guide-dialog').showModal();$('#ag105-engine-setup').onclick=reviewSetup;
  $('#ag-setup-open').onclick=reviewSetup;$('#ag-setup-required').onclick=reviewSetup;$('#ag-setup-dns').onclick=reviewSetup;$('#ag-setup-close').onclick=()=>setupDialog.close();$('#ag-setup-refresh').onclick=()=>setupRequest();
  $('#ag-setup-start').onclick=async()=>{if(!setupCanStart||setupBusy)return;if(await ask('Install or update AdGuard?','The local installer may install system packages and update the host controller. Filtering remains disabled. After maintenance, refresh host status and manually resume protection.','Start installation'))await setupRequest('install');};
  $('#ag-setup-remove').onclick=async()=>{if(!setupCanRemove||setupBusy)return;if(await ask('Uninstall panel-managed AdGuard?','Protection must be disabled first. Removes only WGPanel-managed AdGuard binaries and service units. Saved blocklists and settings are retained. External AdGuard installations, WireGuard and databases are not removed.','Uninstall'))await setupRequest('uninstall');};
  $('#ag-setup-copy').onclick=async()=>{try{await navigator.clipboard.writeText(setupLog);notify('Setup log copied','success');}catch{notify('Clipboard unavailable; use Save log.','warn');}};
  $('#ag-setup-download').onclick=()=>{const url=URL.createObjectURL(new Blob([setupLog],{type:'text/plain'}));const a=document.createElement('a');a.href=url;a.download='wgpanel-adguard-setup.log';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
  setupDialog.addEventListener('close',()=>{clearInterval(setupPoll);setupPoll=null;if(setupWatched&&['success','failed'].includes(setupState)&&!dirty&&!dohDirty&&!busy)call('status',false,true);});
  async function initialize(){if(initialized)return;initialized=true;await targets();await recoverOperation();await call('status');if(new URLSearchParams(location.search).get('cp_library')==='1'&&status?.ready){showView('library');}} 
  $$('input[type=checkbox]').forEach(x=>x.setAttribute('role','switch'));
  showView('protection');controls();
  // Idle, read-only sync. Never interrupt drafts, modals, diagnostics or verification.
  let idleChecking=false;
  const idleEligible=()=>initialized&&!document.hidden&&view==='protection'&&!busy&&!peerLoading&&!dirty&&!dohDirty&&!defBusy&&!status?.pending_until&&!root.querySelector('dialog[open]')&&!settingIds.some(id=>$('#'+id).value!=='keep');
  // Ignore clock/health-sampling fields: they are not changes to the management UI.
  const statusSignature=(s)=>JSON.stringify(s,(k,v)=>['now','last_health','checked_at','sampled_at','provision_worker'].includes(k)?undefined:v);
  async function idleStatus(){
    if(idleChecking||!idleEligible())return;
    idleChecking=true;const previous=status,host=target;
    try{
      try{const op=await operationRead('node='+encodeURIComponent(host));if(idleEligible()&&target===host&&status===previous&&activeOperation(op.operation)){await recoverOperation(host,true);return;}}catch(_){}
      if(!idleEligible()||target!==host||status!==previous)return;
      const response=await fetch('/api/content-protection/status?node='+encodeURIComponent(host),{headers:headers(),credentials:'same-origin',cache:'no-store'});
      const data=await readJSON(response);
      if(!idleEligible()||target!==host||status!==previous)return;
      showWorker(data.provision_worker);
      if(!response.ok||!data.ok||data.version!==5)throw Error('Status unavailable');
      const upgrade=data.engine_update_required===true,packageState=data.controller_package_state||'unknown';
      const changed=statusSignature(previous)!==statusSignature(data)||upgrade!==engineUpgradeRequired||packageState!==controllerPackageState;
      engineUpgradeRequired=upgrade;controllerPackageState=packageState;
      engineVersionNote=upgrade&&data.required_version!=null?'Installed protocol '+(data.installed_version??'unknown')+' · Required '+data.required_version+'.':'';
      if(changed){
        // Preserve the first visible section's position when real data changes above it.
        const anchor=[...root.querySelectorAll('.ag-surface,.ag-section-head,.ag6-metrics')].find(e=>{const b=e.getBoundingClientRect();return b.height>0&&b.top>=0&&b.top<innerHeight;});
        const top=anchor?.getBoundingClientRect().top;
        let scroller=anchor?.parentElement;while(scroller&&scroller!==document.body&&!/(auto|scroll)/.test(getComputedStyle(scroller).overflowY))scroller=scroller.parentElement;
        display(data);if(transition?.dataset.phase==='verify'&&!data.pending_until){transition.hidden=true;transition.dataset.phase='idle';}
        if(anchor?.isConnected&&Number.isFinite(top)){const delta=anchor.getBoundingClientRect().top-top;if(Math.abs(delta)>1){if(scroller&&scroller!==document.body&&scroller.scrollHeight>scroller.clientHeight)scroller.scrollTop+=delta;else window.scrollBy(0,delta);}}
      }else status=data;
      $('#ag111-sync-text').textContent='Checked '+new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});
    }catch(_){if(target===host&&status===previous){$('#ag111-sync-text').textContent='Check status';showWorker(null);}}
    finally{idleChecking=false;}
  }
  setInterval(()=>void idleStatus(),20000);
  void initialize();
})();
