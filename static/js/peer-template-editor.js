(() => {
 'use strict';
 const $=id=>document.getElementById(id), dialog=$('peer-template-editor'), form=$('pte-form'), frame=$('pte-frame');
 const defaults={brand:'Secure WireGuard profile',accent:'indigo',theme:'auto',show_apps:true,show_wg_apps:true,show_awg_desktop:true,show_awg_mobile:true,show_amnezia_vpn:true,show_support:true,show_guide:true,animated:true,nova_room:true,font_family:"rounded",text_size:"standard",density:"comfortable",corners:"rounded",page_width:"wide",button_style:"solid",background_pattern:"none",show_endpoint:true,show_address:true,show_qr:true,primary_color:"#7661ed",secondary_color:"#5895ee",custom_colors:false,surface:"soft",shadow:"subtle",hero_align:"left",icon:"shield",usage_style:"cards",show_status:true,show_usage:true,show_download:true,show_copy:true,show_activation:true,show_theme_toggle:true,welcome_text:"",notice_text:"",notice_tone:"info",section_order:"usage_first"};
 const socials=['telegram','whatsapp','instagram','phone','website','email'];let saved='',loaded=false,busy=false;
 const field=name=>form.elements.namedItem(name);
 const previewViewport=$('pte-preview-viewport');
 const movePreview=delta=>{previewViewport.scrollBy({top:delta,behavior:'smooth'});};
 $('pte-scroll-up').addEventListener('click',()=>movePreview(-Math.max(180,previewViewport.clientHeight*.85)));
 $('pte-scroll-down').addEventListener('click',()=>movePreview(Math.max(180,previewViewport.clientHeight*.85)));
 function read(){const appearance={};for(const key of Object.keys(defaults))appearance[key]=typeof defaults[key]==='boolean'?field(key).checked:field(key).value;return {selected:field('selected').value,appearance,socials:Object.fromEntries(socials.map(k=>[k,field('social_'+k).value.trim()]))};}
 function fill(data){field('selected').value=data.selected||'default';for(const [key,val]of Object.entries({...defaults,...data.appearance})){if(!field(key))continue;if(typeof defaults[key]==='boolean')field(key).checked=val;else field(key).value=key==='background_pattern'&&val==='nova_room'?'none':val;}socials.forEach(k=>field('social_'+k).value=data.socials?.[k]||'');}
                                                                                            
 let previewDocHeight=780;
 frame.setAttribute('scrolling','no');
 frame.style.overflow='hidden';
 function scale(){
  const mobile=$('pte-width').value==='mobile',dark=$('pte-preview-theme').value==='dark';
  const width=mobile?390:1100;
  for(const [selector,hidden] of [['[data-pte-desktop]',mobile],['[data-pte-mobile]',!mobile],['[data-pte-light]',dark],['[data-pte-dark]',!dark]]){const icon=dialog.querySelector(selector);if(icon)icon.hidden=hidden;}
  const available=$('pte-preview-viewport').clientWidth;
  const ratio=Math.min(1,Math.max(1,available)/width);
  frame.style.width=width+'px';
  frame.style.height=previewDocHeight+'px';
  frame.style.transform=`scale(${ratio})`;
  $('pte-frame-wrap').style.width=(width*ratio)+'px';
  $('pte-frame-wrap').style.height=(previewDocHeight*ratio)+'px';
 }
 function update(){if(!loaded)return;const data=read(),src=`${window.RESELLER_PERMISSIONS ? '/r/shared' : ''}/preview/template/${data.selected}?embed=1`;if(frame.getAttribute('src')!==src){previewDocHeight=780;previewViewport.scrollTop=0;frame.src=src;}frame.contentWindow?.postMessage({type:'peer-template-preview',appearance:{...data.appearance,theme:$('pte-preview-theme').value},socials:data.socials},'*');scale();$('pte-status').textContent=JSON.stringify(data)===saved?'All changes saved.':'Unsaved changes';}
 async function api(body,signal){const response=await fetch('/api/template_settings',{signal,method:body?'POST':'GET',credentials:'same-origin',headers:{...window.csrfHeaders?.(true),'Content-Type':'application/json','Accept':'application/json'},...(body?{body:JSON.stringify(body)}:{})});const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data.error||`Request failed (${response.status})`);return data;}
 let loadTicket=0, loadController=null, closing=false; async function close(){if((busy&&loaded)||closing)return;closing=true;try{if(loaded&&JSON.stringify(read())!==saved&&!await window.wgConfirm({title:'Discard changes?',body:'Your saved template stays unchanged. Unsaved preview changes will be lost.',okText:'Discard changes',cancelText:'Keep editing'}))return;loadTicket++;loadController?.abort();busy=false;dialog.close();frame.removeAttribute('src');$('peer-template-open').focus();}finally{closing=false;}}
 $('peer-template-open').onclick=async()=>{const ticket=++loadTicket;loadController?.abort();loadController=new AbortController();document.body.appendChild(dialog);dialog.showModal();loaded=false;busy=true;$('pte-save').disabled=true;$('pte-status').textContent='Loading template…';try{const data=await api(undefined,loadController.signal);if(ticket!==loadTicket)return;fill(data);loaded=true;saved=JSON.stringify(read());$('pte-width').value=matchMedia('(max-width:760px)').matches?'mobile':'desktop';$('pte-preview-theme').value=document.documentElement.dataset.theme==='dark'?'dark':'light';update();}catch(e){if(ticket===loadTicket)$('pte-status').textContent=e.message;}finally{if(ticket===loadTicket){busy=false;$('pte-save').disabled=!loaded;}}};
 document.querySelectorAll('[data-pte-tab]').forEach(button=>button.onclick=()=>{document.querySelectorAll('[data-pte-tab]').forEach(b=>b.setAttribute('aria-pressed',String(b===button)));document.querySelectorAll('[data-pte-panel]').forEach(panel=>panel.hidden=panel.dataset.ptePanel!==button.dataset.pteTab);});
 $('pte-close').onclick=close;dialog.addEventListener('cancel',e=>{e.preventDefault();close();});
 let outsideDown=false;
 const outside=e=>{const r=dialog.getBoundingClientRect();return e.target===dialog&&(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom);};
 dialog.addEventListener('pointerdown',e=>{outsideDown=outside(e);});
 dialog.addEventListener('click',e=>{if(document.documentElement.dataset.layout==='nova'&&outsideDown&&outside(e))close();outsideDown=false;});
 form.addEventListener('input',update);form.addEventListener('change',update);frame.addEventListener('load',update);
 window.addEventListener('message',e=>{
  if(e.source!==frame.contentWindow)return;
  if(e.data?.type==='peer-template-scroll'){
   const delta=Number(e.data.deltaY);
   if(Number.isFinite(delta)&&Math.abs(delta)<=1500)previewViewport.scrollTop+=delta;
   return;
  }
  if(e.data?.type==='peer-template-ready'){update();return;}
  if(e.data?.type==='peer-template-size'){
   const height=Number(e.data.height);
   if(!Number.isFinite(height)||height<200||height>12000)return;
   const next=Math.ceil(height);
   if(Math.abs(next-previewDocHeight)>2){previewDocHeight=next;scale();}
  }
 });
 new ResizeObserver(scale).observe($('pte-preview-viewport'));
 document.querySelectorAll('[data-peer-starter]').forEach(button=>button.onclick=()=>{if(!loaded)return;const presets={professional:{selected:'pro',accent:'indigo',animated:false},minimal:{selected:'minimal',accent:'indigo',animated:false},vivid:{selected:'default',accent:'rose',animated:true}};const preset=presets[button.dataset.peerStarter];fill({...read(),selected:preset.selected,appearance:{...read().appearance,...preset}});update();});
 $('pte-reset').onclick=()=>{if(!loaded)return;const data=read();fill({...data,selected:'default',appearance:defaults});update();};
 form.onsubmit=async e=>{e.preventDefault();if(!loaded||busy)return;busy=true;$('pte-save').disabled=true;const data=read();try{await api(data);saved=JSON.stringify(data);update();}catch(error){$('pte-status').textContent=error.message;}finally{busy=false;$('pte-save').disabled=false;}};
})();
