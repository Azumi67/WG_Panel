(() => {
  for (const root of document.querySelectorAll('.ac')) {
    const views = [...root.querySelectorAll('[data-view]')];
    const select = page => {
      for (const view of views) view.hidden = view.dataset.view !== page;
      for (const tab of root.querySelectorAll('nav [data-page]'))
        tab.setAttribute('aria-pressed', String(tab.dataset.page === page));
    };
    if (views.length) {
      const restore = () => {
        const name = location.hash.slice(1);
        select(views.some(view => view.dataset.view === name) ? name : root.dataset.start);
      };
      restore();
      window.addEventListener('hashchange', restore);
    }
    root.addEventListener('click', event => {
      const button = event.target.closest('button');
      if (!button) return;
      const data = button.dataset;
      if (data.page) {
        select(data.page);
        if (location.protocol.startsWith('http')) history.replaceState(null, '', '#' + data.page);
      }
      if ('dismiss' in data) button.closest('dialog').close();
      if (data.pair) {
        const fields = button.form.elements;
        [fields.qos_down.value, fields.qos_up.value] = data.pair.split(',');
      }
      if (!data.show) return;
      const dialog = document.getElementById(data.show);
      if (data.scope) {
        const fields = dialog.querySelector('form').elements;
        fields.scope.value = data.scope;
        fields.qos_down.value = data.down;
        fields.qos_up.value = data.up;
        fields.fair.checked = data.fair === '1';
        fields.fair.disabled = !data.scope.startsWith('interface-');
        dialog.querySelector('[data-fair-row]').hidden = fields.fair.disabled;
        dialog.querySelector('[data-target]').textContent = data.label;
      }
      dialog.showModal();
    });
  }
})();

(() => {
  const panel = document.querySelector('.shield-page .ac');
  if (!panel) return;
  const make = (name, text, style) => {
    const node = document.createElement(name);
    node.textContent = text;
    node.className = style;
    if (name === 'button') node.type = 'button';
    return node;
  };
  for (const section of panel.querySelectorAll('section[data-view]')) {
    const rows = [...section.querySelectorAll('[data-record]')];
    if (rows.length <= 10) continue;
    const bar = make('div','','ac-end');
    const prev = make('button','Previous','ac-btn');
    const next = make('button','Next','ac-btn');
    const count = make('small','','ac-muted');
    count.setAttribute('aria-live','polite');
    bar.append(prev,count,next);
    section.append(bar);
    let offset = 0;
    function page(step) {
      offset += step;
      rows.forEach((row,i) => row.hidden = i < offset || i >= offset+10);
      prev.disabled = offset === 0;
      next.disabled = offset+10 >= rows.length;
      count.textContent = (offset+1)+'–'+Math.min(offset+10,rows.length)+' of '+rows.length;
      if (step) section.scrollIntoView({block:'start'});
    }
    prev.onclick = () => page(-10);
    next.onclick = () => page(10);
    page(0);
  }
  const dialog = panel.querySelector('#policy');
  if (!dialog) return;
  const get = id => dialog.querySelector('#ac-'+id);
  const input = get('address');
  const form = input.form;
  const data = form.elements.networks;
  const mine = get('mine').dataset.ip;
  function parse(value) {
    const [host,prefix,...extra] = value.split('/');
    const v6 = host.includes(':');
    const bits = v6 ? 128 : 32;
    if (extra.length || (prefix !== undefined && !/^\d{1,3}$/.test(prefix))) throw Error('Use an IP address with an optional numeric prefix.');
    const length = prefix === undefined ? bits : Number(prefix);
    if (length > bits) throw Error('The prefix must be between 0 and '+bits+'.');
    let ip, number;
    if (v6) {
      try {
        if (!/^[\da-f:.]+$/i.test(host)) throw Error();
        ip = new URL('http://['+host+']/').hostname.slice(1,-1);
        const [left,right] = ip.split('::');
        const parts = s => s ? s.split(':') : [];
        const a = parts(left), b = parts(right);
        number = [...a,...Array(8-a.length-b.length).fill('0'),...b].reduce((n,x)=>n*65536n+BigInt(parseInt(x,16)),0n);
      } catch { throw Error('Enter a valid IPv6 address.'); }
    } else {
      const parts = host.split('.');
      if (parts.length !== 4 || parts.some(p=> !/^(0|[1-9]\d{0,2})$/.test(p) || +p>255)) throw Error('Enter a valid IPv4 or IPv6 address.');
      ip = host;
      number = parts.reduce((n,x)=>n*256n+BigInt(x),0n);
    }
    const size = 1n << BigInt(bits-length);
    if (number % size) throw Error('Use the network address for this prefix, or remove the prefix to add one IP.');
    return {text:ip+(length===bits?'':'/'+length),number,size,bits};
  }
  let entries = [];
  function error(message) {
    get('error').hidden = !message;
    get('error').textContent = message;
  }
  function draw() {
    get('ips').replaceChildren();
    for (const entry of entries) {
      const chip = make('span','','ac-tag ac-ip');
      const remove = make('button','×','ac-remove');
      remove.setAttribute('aria-label','Remove '+entry.text);
      remove.onclick = () => {
        entries = entries.filter(e=>e!==entry);
        draw();
        input.focus();
      };
      chip.append(make('bdi',entry.text,''),remove);
      get('ips').append(chip);
    }
    data.value = entries.map(e=>e.text).join(' ');
    get('count').textContent = entries.length+' / 20';
    get('policy-info').textContent = entries.length
      ? 'Only listed networks can access admin and team accounts for 24 hours after saving. Include your current IP. Use a stable address and check proxy settings.'
      : 'An empty list allows all IP addresses for admin and team sign-ins.';
    error('');
  }
  function add(text) {
    try {
      const next = new Map(entries.map(e=>[e.text,e]));
      for (const token of text.split(/[\s,;]+/).filter(Boolean)) {
        const item = parse(token);
        next.set(item.text,item);
        if (next.size>20) throw Error('You can add up to 20 addresses or networks.');
      }
      entries = [...next.values()];
      draw();
      return true;
    } catch (e) { error(e.message); return false; }
  }
  function commit() {
    if (!add(input.value)) { input.focus(); return false; }
    input.value = '';
    return true;
  }
  const initial = data.value;
  function reset() {
    form.reset();
    entries = [];
    if (!add(initial)) input.value = initial;
  }
  reset();
  dialog.addEventListener('close',reset);
  get('mine').onclick = () => add(mine);
  get('add').onclick = () => { commit(); input.focus(); };
  input.addEventListener('keydown',e=>{
    if (!e.isComposing && ['Enter',',',' '].includes(e.key)) { e.preventDefault(); commit(); }
  });
  input.addEventListener('input',e=>{
    if (e.inputType==='insertFromPaste' || /[,\s;]$/.test(input.value)) commit();
  });
  form.addEventListener('submit',e=>{
    if (!commit()) {e.preventDefault();return;}
    if (!entries.length) return;
    try {
      const me = parse(mine);
      if (entries.some(n=>n.bits===me.bits && me.number>=n.number && me.number<n.number+n.size)) return;
    } catch {}
    e.preventDefault();
    error('Include your current IP or a network containing it before saving.');
    get('mine').focus();
  });
})();
