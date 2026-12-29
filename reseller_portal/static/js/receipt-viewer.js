(() => {
  'use strict';
  let viewer, image, message, original, opener;
  function init() {
    viewer=document.createElement('dialog'); viewer.className='rp-receipt-viewer'; viewer.setAttribute('aria-label','Payment receipt');
    viewer.innerHTML='<header><div><b>Payment receipt</b><small>Verify against the actual transaction.</small></div><button type="button" aria-label="Close receipt">×</button></header><div class="rp-receipt-body"><p role="status">Loading receipt…</p><img alt="Submitted payment receipt" hidden></div><footer><a target="_blank" rel="noopener noreferrer">Open full size</a></footer>';
    document.body.append(viewer); image=viewer.querySelector('img'); message=viewer.querySelector('[role=status]'); original=viewer.querySelector('footer a');
    viewer.querySelector('button').onclick=()=>viewer.close();
    viewer.addEventListener('click',e=>{if(e.target===viewer){const r=viewer.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)viewer.close();}});
    viewer.addEventListener('close',()=>{image.removeAttribute('src');image.hidden=true; original.removeAttribute('href');opener?.focus();});
    image.onload=()=>{if(viewer.open){image.hidden=false;message.hidden=true;}};
    image.onerror=()=>{if(viewer.open){image.hidden=true;message.hidden=false;message.textContent='Receipt unavailable. Close and try again, or open full size.';}};
  }
  document.addEventListener('click',e=>{
    const link=e.target.closest('a[data-finance-receipt]');if(!link||e.defaultPrevented||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey||e.button!==0)return;
    const url=new URL(link.href,location.href);if(url.origin!==location.origin||!/^\/resellers\/(orders|commerce)\/\d+\/receipt$/.test(url.pathname))return;
    if(!('showModal' in HTMLDialogElement.prototype))return;
    e.preventDefault();if(!viewer)init();opener=link;image.hidden=true;message.hidden=false;message.textContent='Loading receipt…';original.href=url.href;
    if(!viewer.open)viewer.showModal();image.src=url.href;
  });
})();
