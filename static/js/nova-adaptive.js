(() => {
 'use strict';
 const root=document.documentElement;
 const reduced=matchMedia('(prefers-reduced-motion: reduce)');
 const arts='svg.nova-section-art,svg.nova-room-header-art,svg.nova-partner-art,svg.nova-obs-art,svg.nova-console-art,svg.nova-room,svg.nova-api-art,.nova-pan-visual svg,.nova-auth-scene svg,.public-nova-room svg';
 const paused=new Set();
 function update(){
  const nova=root.dataset.layout==='nova'||root.dataset.design==='nova'||root.hasAttribute('data-public-nova');
  const pause=nova&&(document.hidden||reduced.matches||root.dataset.workspaceMotion==='off');
  root.dataset.novaPaused=String(document.hidden||pause);
  for(const svg of paused){
   if(!svg.isConnected || !pause || !svg.matches(arts)){
    try{if(svg.isConnected)svg.unpauseAnimations?.();}catch(_){}
    paused.delete(svg);
   }
  }
  if(!pause)return;
  document.querySelectorAll(arts).forEach(svg=>{
   if(paused.has(svg)||typeof svg.pauseAnimations!=='function')return;
   try{
    // Do not resume a scene paused independently by its owner.
    if(svg.animationsPaused?.())return;
    svg.pauseAnimations();paused.add(svg);
   }catch(_){}
  });
 }
 document.addEventListener('visibilitychange',update);
 reduced.addEventListener?.('change',update);
 new MutationObserver(update).observe(root,{attributes:true,attributeFilter:['data-layout','data-design','data-workspace-motion','data-public-nova']});
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',update,{once:true});
 else update();
})();
