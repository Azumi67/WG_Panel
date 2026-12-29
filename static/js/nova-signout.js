(() => {
  'use strict';
  const root = document.documentElement;
  const form = document.getElementById('nova-signout-form');
  const room = document.querySelector('.ns-departure-room .nova-room');
  const door = room?.querySelector('[data-nd-door]');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  let submitting = false, frame = 0, previous = null, elapsed = 0;
  // The exact same pose is rendered in the SVG fallback. Never rewind the door
  // on initialization, submission, a theme change or a visibility change.
  const START = 100, END = 104.5, DURATION = 1800;
  const parts = {thickness:[[280,0],[280,536],[280,536,11],[280,0,11]],face:[[0,0],[280,0],[280,536],[0,536]],upper:[[20,23],[258,23],[258,247],[20,247]],lower:[[20,279],[258,279],[258,512],[20,512]],'upper-inset':[[31,34],[247,34],[247,236],[31,236]],'lower-inset':[[31,290],[247,290],[247,501],[31,501]]};
  const polygons = door ? Object.entries(parts).map(([name,coords]) => [door.querySelector('[data-nd-part="'+name+'"]'),coords]) : [];
  const knob = door?.querySelector('[data-nd-knob]'), handle = door?.querySelector('[data-nd-handle]');
  function draw(degrees) {
    if (!door) return;
    const a=degrees*Math.PI/180,c=Math.cos(a),s=Math.sin(a);
    const point=([u,v,d=0])=>{const x=1318-u*c+d*s,z=u*s-d*c,k=1850/(1850-z);return [1180+(x-1180)*k,378+(110+v-378)*k].map(n=>+n.toFixed(2));};
    polygons.forEach(([el,coords])=>el?.setAttribute('points',coords.map(p=>point(p).join(',')).join(' ')));
    const p=point([249,264]),q=point([221,264]);
    knob?.setAttribute('cx',p[0]);knob?.setAttribute('cy',p[1]);handle?.setAttribute('d',`M${p.join(' ')}L${q.join(' ')}`);
    door.dataset.angle=degrees.toFixed(3);
  }
  const allowed=()=>door&&!submitting&&!reduced.matches&&!document.hidden&&root.dataset.design==='nova'&&root.dataset.workspaceMotion==='dynamic';
  function pause(){if(frame)cancelAnimationFrame(frame);frame=0;previous=null;}
  function tick(now){
    frame=0;
    if(!allowed()){pause();return;}
    // Cap delayed frames: no large catch-up jump after a busy or hidden tab.
    if(previous!==null)elapsed=Math.min(DURATION,elapsed+Math.min(40,Math.max(0,now-previous)));
    previous=now;
    const t=elapsed/DURATION,e=t*t*(3-2*t);
    draw(START+(END-START)*e);
    if(t<1)frame=requestAnimationFrame(tick);else previous=null;
  }
  function sync(){if(!allowed()){pause();return;}if(!frame&&elapsed<DURATION)frame=requestAnimationFrame(tick);}
  if(form){
    const button=form.querySelector('[data-signout-submit]'),text=button?.querySelector('span')||button,label=text?.textContent;
    form.addEventListener('submit',event=>{
      if(event.defaultPrevented)return;
      if(submitting){event.preventDefault();return;}
      submitting=true;root.dataset.departureSubmitting='true';pause();
      if(button){button.disabled=true;button.setAttribute('aria-busy','true');}if(text)text.textContent='Signing out…';
      // Native POST proceeds immediately; no animation timer or extra request.
    });
    window.addEventListener('pageshow',()=>{
      submitting=false;delete root.dataset.departureSubmitting;
      if(button){button.disabled=false;button.removeAttribute('aria-busy');}if(text)text.textContent=label;
      sync();
    });
  }
  if(!door)return;
  // Framing is CSS/SVG-only, so a deferred script cannot reframe a painted room.
  sync();
  reduced.addEventListener('change',sync);
  document.addEventListener('visibilitychange',sync);
  new MutationObserver(sync).observe(root,{attributes:true,attributeFilter:['data-design','data-workspace-motion']});
})();
