(function () {
  const clientKeys = ['Jc', 'Jmin', 'Jmax'];
  const fixedKeys = ['S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4'];
  const limits = {Jc:128, Jmin:1280, Jmax:1280};
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text) node.textContent = text;
    return node;
  };
  function render(host, iface, options = {}, editable = true, title = '') {
    host.replaceChildren();
    host.hidden = iface?.protocol !== 'amneziawg';
    if (host.hidden) return;
    const params = iface.awg_parameters || {};
    const heading = el('div', 'awg-fields-heading');
    heading.append(el('span','awg-protocol-chip','AWG'), el('strong','',title || 'AmneziaWG parameters'));
    host.append(heading);
    if (!clientKeys.every(k => Object.hasOwn(params,k))) {
      host.append(el('small','awg-fields-note','Interface parameters unavailable. Client configuration uses server defaults.'));
      return;
    }
    const note = el('small','awg-fields-note', editable ? 'Client junk settings can be customized. Other values must match the interface.' : 'Read-only client parameters. Changes require network settings permission.');
    host.append(note);
    const grid = el('div','awg-fields-grid');
    const fields = {};
    const override = el('input');
    override.type = 'checkbox';
    const hasOverride = clientKeys.every(k => Object.hasOwn(options,k));
    override.checked = editable && hasOverride;
    if (editable) {
      const label = el('label','awg-custom-toggle');
      override.setAttribute('role','switch');
      const track = el('span','awg-toggle-track');
      track.setAttribute('aria-hidden','true');
      label.append(override, track, el('span','awg-toggle-copy','Customize client junk settings'));
      host.append(label);
    }
    for (const k of [...clientKeys,...fixedKeys,...Object.keys(params).filter(k=>!clientKeys.includes(k)&&!fixedKeys.includes(k))]) {
      if (!Object.hasOwn(params,k)) continue;
      const label = el('label','awg-field');
      label.append(el('span','',k));
      const input = el('input','input');
      const client = clientKeys.includes(k);
      input.type = client || /^S[1-4]$/.test(k) ? 'number' : 'text';
      input.value = client && hasOverride ? options[k] : params[k];
      input.readOnly = !client || !override.checked;
      if (client) { input.min=1; input.max=limits[k]; input.step=1; fields[k]=input; }
      input.setAttribute('aria-label',k);
      label.append(input); grid.append(label);
    }
    host.append(grid);
    const hidden = el('input');
    hidden.type='hidden';
    if (editable && host.dataset.awgForm === 'peer') hidden.name='awg_client_options';
    host.append(hidden);
    function sync() {
      for (const k of clientKeys) {
        fields[k].readOnly = !override.checked;
        if (!override.checked) fields[k].value = params[k];
      }
      const vals = Object.fromEntries(clientKeys.map(k=>[k,fields[k].value]));
      const valid = clientKeys.every(k=>Number.isInteger(Number(vals[k])) && vals[k]!=='' && Number(vals[k])>=1 && Number(vals[k])<=limits[k]) && Number(vals.Jmin)<Number(vals.Jmax);
      fields.Jmax.setCustomValidity(override.checked && !valid ? 'Require valid integers and Jmin smaller than Jmax.' : '');
      hidden.value = override.checked ? JSON.stringify(vals) : '';
    }
    override.addEventListener('change',sync);
    for (const input of Object.values(fields)) input.addEventListener('input',sync);
    if (editable) sync();
    else hidden.value = '';
  }
  function value(host) {
    const v=host?.querySelector('input[type=hidden]')?.value;
    return v ? JSON.parse(v) : null;
  }
  window.WGAwgFields={render,value};
})();
