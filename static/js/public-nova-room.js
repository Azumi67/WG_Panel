(() => {
  const root=document.documentElement, room=document.querySelector('.public-nova-room');if(!room)return;
  const hero=document.querySelector('.portal-hero,.hero-card,.compact-hero,.minimal-profile');
  if(hero){hero.append(room);hero.classList.add('public-nova-hero');}
  const visual=room.querySelector('.nova-pan-scene');
  function alignFloor(){
    if(!hero||!visual||!root.hasAttribute('data-public-nova'))return;
    const h=hero.getBoundingClientRect(),v=visual.getBoundingClientRect();
    if(!v.width||!v.height)return;
    const scale=Math.min(v.width/640,v.height/200);
    hero.style.setProperty('--pan-public-floor-y',Math.max(0,v.bottom-h.top-hero.clientTop-45*scale)+'px');
  }
  if(hero&&visual&&'ResizeObserver' in window){
    const floorObserver=new ResizeObserver(alignFloor);
    floorObserver.observe(hero);floorObserver.observe(visual);
  }
  const reduce=matchMedia('(prefers-reduced-motion: reduce)');
  const mobile=matchMedia('(max-width:760px)');
  const facts=hero?.querySelector('.identity-grid,.minimal-facts,.compact-identities');
  const anchor=facts&&document.createComment('peer details');
  if(facts)facts.before(anchor);
  mobile.addEventListener('change',sync);
  function sync(){
    const enabled=root.dataset.novaRoom!=='false';root.toggleAttribute('data-public-nova',enabled);
    if(facts){
      const below=enabled&&mobile.matches;
      if(below&&facts.previousElementSibling!==hero)hero.after(facts);
      if(!below&&facts.previousSibling!==anchor)anchor.after(facts);
      facts.classList.toggle('public-peer-facts',below);
      hero.classList.toggle('peer-room-first',below);
    }
    if(enabled)alignFloor();
    const available=root.dataset.peerAnimated!=='false'&&!['off','minimal','none'].includes(root.dataset.motion)&&root.dataset.previewPaused!=='true'&&!reduce.matches;
    const running=enabled&&available&&!document.hidden;const state=running?'dynamic':'off';if(root.dataset.workspaceMotion!==state)root.dataset.workspaceMotion=state;
  }
  // Preserve the saved module composer. Only stock PS5/macOS two-column
  // arrangements get independent stacks instead of shared-height grid rows.
  const content=document.querySelector('.portal-content');
  if(content&&'ResizeObserver' in window){
    const modules=['configs','usage','install','support'];
    const cards=modules.map(key=>content.querySelector(`[data-module-key="${key}"]`));
    let pending=0;
    function layout(){
      pending=0;
      const stock=root.hasAttribute('data-public-nova')&&['ps5','mac'].includes(root.dataset.layout)&&content.clientWidth>=820&&modules.every((key,i)=>root.getAttribute(`data-module-${i+1}`)===key&&root.dataset[`module${key[0].toUpperCase()+key.slice(1)}Size`]==='auto'&&root.dataset[`module${key[0].toUpperCase()+key.slice(1)}Enabled`]!=='false'&&cards[i]&&getComputedStyle(cards[i]).display!=='none');
      content.classList.toggle('nova-independent-columns',stock);
      if(!stock){cards.forEach(card=>{card?.style.removeProperty('--nova-row');card?.style.removeProperty('--nova-span')});return;}
      const rows=[1,1];
      cards.forEach((card,i)=>{const col=i%2,span=Math.max(1,Math.ceil((card.offsetHeight+12)/4));const row=String(rows[col]);if(card.style.getPropertyValue('--nova-row')!==row)card.style.setProperty('--nova-row',row);if(card.style.getPropertyValue('--nova-span')!==String(span))card.style.setProperty('--nova-span',span);rows[col]+=span;});
    }
    function schedule(){if(!pending)pending=requestAnimationFrame(layout)}
    const ro=new ResizeObserver(schedule);ro.observe(content);cards.filter(Boolean).forEach(card=>ro.observe(card));
    new MutationObserver(records=>{if(records.some(r=>r.attributeName==='data-public-nova'||r.attributeName==='data-layout'||r.attributeName.startsWith('data-module-')||r.attributeName.startsWith('data-show-')))schedule()}).observe(root,{attributes:true});schedule();
  }
  document.addEventListener('visibilitychange',sync);reduce.addEventListener?.('change',sync);
  new MutationObserver(sync).observe(root,{attributes:true,attributeFilter:['data-nova-room','data-peer-animated','data-motion','data-preview-paused']});sync();
})();
