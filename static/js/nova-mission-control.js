(() => {
  const rail=document.getElementById('panel-sidebar');
  if(!rail)return;
  rail.querySelectorAll('.nx-nav .sb2-link').forEach(a=>{
    const label=a.querySelector('.sb2-text')?.textContent.trim();
    if(label&&!a.hasAttribute('aria-label'))a.setAttribute('aria-label',label);
    a.querySelectorAll(':scope > .nova-rail-icon').forEach(icon=>icon.remove());
  });
})();
