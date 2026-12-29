(() => {
 'use strict';
 const root=document.documentElement, reduced=matchMedia('(prefers-reduced-motion: reduce)');
 const defs=[
  {key:'wg-workspace-lighting',attr:'workspaceLighting',ids:['workspace-lighting','np-lighting'],values:['subtle','aurora','none'],def:'subtle'},
  {key:'wg-workspace-motion',attr:'workspaceMotion',ids:['workspace-motion','np-motion'],values:['auto','dynamic','calm','off'],def:'dynamic'},
  {key:'wg-workspace-density',attr:'workspaceDensity',ids:['workspace-density','np-nav'],values:['comfortable','compact'],def:'comfortable'},
  {key:'wg-nova-workspace-density',attr:'novaDensity',ids:['nova-workspace-density'],values:['compact','balanced','comfortable'],def:'comfortable'},
  {key:'wg-auth-design',attr:null,ids:['np-auth','account-auth-design'],values:['follow','nova','modern','legacy'],def:'follow'}
 ];
 const read=d=>{try{const v=localStorage.getItem(d.key);return d.values.includes(v)?v:d.def;}catch(_){return d.def;}};
 const controls=d=>d.ids.map(id=>document.getElementById(id)).filter(Boolean);
 function apply(d,value=read(d),sync=true){
  if(!d.values.includes(value))value=d.def;
  if(d.attr)root.dataset[d.attr]=d.attr==='workspaceMotion'?(reduced.matches||value==='off'?'off':value==='auto'?'dynamic':value):value;
  if(sync)for(const el of controls(d)){if([...el.options].some(o=>o.value===value))el.value=value;else el.value=d.def;}
  document.dispatchEvent(new CustomEvent('wg-appearance-sync'));
 }
 function save(d,value){if(!d.values.includes(value))return;try{localStorage.setItem(d.key,value);}catch(_){}apply(d,value);}
 defs.forEach(d=>apply(d));
 function bind(){defs.forEach(d=>{apply(d);for(const el of controls(d)){el.addEventListener('change',()=>save(d,el.value));}});}
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',bind,{once:true});else bind();
 reduced.addEventListener?.('change',()=>apply(defs[1]));
 window.addEventListener('storage',e=>{defs.filter(d=>e.key===d.key||e.key===null).forEach(d=>apply(d));});
 window.WGNovaAppearance={refresh:()=>defs.forEach(d=>apply(d)),reset:()=>defs.forEach(d=>save(d,d.def))};
})();
