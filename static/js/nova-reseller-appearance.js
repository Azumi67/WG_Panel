(() => {
 'use strict';const dialog=document.getElementById('np-appearance');if(!dialog)return;
 let opener=null;document.querySelectorAll('[data-np-appearance]').forEach(b=>b.addEventListener('click',()=>{opener=b;window.WGNovaAppearance?.refresh();if(!dialog.open)dialog.showModal();}));
 dialog.querySelectorAll('[data-np-close]').forEach(b=>b.addEventListener('click',()=>dialog.close()));dialog.addEventListener('close',()=>opener?.focus());
 let outside=false;const isOutside=e=>{const r=dialog.getBoundingClientRect();return e.target===dialog&&(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom);};dialog.addEventListener('pointerdown',e=>outside=isOutside(e));dialog.addEventListener('click',e=>{if(outside&&isOutside(e))dialog.close();outside=false;});
 dialog.querySelector('[data-np-reset]')?.addEventListener('click',()=>{window.WGNovaAppearance?.reset();window.WGTheme?.apply('auto');});
})();
