(() => {
 'use strict'; const root=document.querySelector('.nova-partner'); if(!root)return;
 const area=root.querySelector('.np-account-workspace'), inspector=root.querySelector('#np-inspector'); if(!area||!inspector)return;
 let selected=null,frame=0;
 const rows=()=>[...area.querySelectorAll('.rp-account[data-np-id]')];
 const make=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;};
 const number=n=>Number.isFinite(n)?new Intl.NumberFormat(undefined,{maximumFractionDigits:2}).format(n):'—';
 const aggregate=(used,limit,scale=1,unit='')=>{const items=rows();if(!items.length)return '—';const totals=items.reduce((r,n)=>{const u=n.dataset[used],l=n.dataset[limit];if(u==null||u===''||l==null||l===''||!Number.isFinite(Number(u))||!Number.isFinite(Number(l)))r.valid=false;else{r.u+=Number(u)/scale;r.l+=Number(l);}return r;},{u:0,l:0,valid:true});return totals.valid?`${number(totals.u)} / ${number(totals.l)}${unit}`:'—';};
 function totals(){for(const [key,value] of Object.entries({traffic:aggregate('npUsed','npTraffic',1073741824,' GiB'),peers:aggregate('npPeers','npPeerLimit'),subscriptions:aggregate('npSubs','npSubLimit')})){const el=root.querySelector(`[data-np-total="${key}"]`);if(el&&el.textContent!==value)el.textContent=value;}}
 function close(restore=false){const old=selected;selected=null;draw();if(restore)rows().find(r=>r.dataset.npId===old)?.querySelector('[data-np-inspect]')?.focus();}
 function draw(){totals();const row=rows().find(r=>r.dataset.npId===selected); if(!row)selected=null;
  for(const r of rows()){const active=r===row;r.classList.toggle('np-selected',active);r.querySelector('[data-np-inspect]')?.setAttribute('aria-expanded',String(active));}
  area.classList.toggle('np-open',!!row);inspector.hidden=!row;if(!row){inspector.replaceChildren();return;}
  const head=make('header','np-inspector-head');const copy=make('div');copy.append(make('small','np-kicker','ACCOUNT INSPECTOR'),make('h2','',row.querySelector('.rp-record-person h2')?.childNodes[0]?.textContent.trim()||'Account'));head.append(copy);const x=make('button','rp-btn np-icon','×');x.type='button';x.setAttribute('aria-label','Close account inspector');x.dataset.npClose='';head.append(x);
  const content=make('div','np-inspector-content');const status=make('div','np-inspector-state');status.append(make('span','','Account status'),row.querySelector('.rp-record-person .rp-status')?.cloneNode(true)||make('span','','—'));content.append(status);
  for(const source of row.querySelectorAll('.rp-record-usage,.rp-record-stat,.rp-record-expiry')){const item=source.cloneNode(true);item.classList.add('np-inspector-tile');content.append(item);}
  const action=make('button','rp-btn primary np-inspector-manage','Manage account');action.type='button';action.dataset.npManage=selected;inspector.replaceChildren(head,content,action);
 }
 root.addEventListener('click',e=>{const toggle=e.target.closest('[data-np-inspect]');if(toggle){const id=toggle.dataset.npInspect;if(id===selected){close(true);return;}selected=id;draw();return;}if(e.target.closest('[data-np-close]')){close(true);return;}const manage=e.target.closest('[data-np-manage]');if(manage)rows().find(r=>r.dataset.npId===manage.dataset.npManage)?.querySelector('[data-dialog]')?.click();});
 root.addEventListener('keydown',e=>{if(e.key==='Escape'&&inspector.contains(e.target)){e.preventDefault();close(true);}});
 // Existing account save code replaces rows; refresh the inspector and page totals without additional requests.
 const list=area.querySelector('.rp-record-list'); if(list)new MutationObserver(()=>{cancelAnimationFrame(frame);frame=requestAnimationFrame(draw);}).observe(list,{childList:true,subtree:true,characterData:true,attributes:true,attributeFilter:['data-np-used','data-np-traffic','data-np-peers','data-np-peer-limit','data-np-subs','data-np-sub-limit']});
 draw();
})();

(()=>{const update=()=>document.documentElement.classList.toggle("finance-page-hidden",document.hidden);document.addEventListener("visibilitychange",update);update();})();
