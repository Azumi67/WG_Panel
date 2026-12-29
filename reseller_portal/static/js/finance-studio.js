(() => {
  'use strict';
  const scale = 100000000n;
  function display(n) {
    const fraction = (n % scale).toString().padStart(8, '0').replace(/0+$/, '');
    return (n / scale).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (fraction ? '.' + fraction : '');
  }
  const logoManifests = new Map();
  function loadLogo(node, brand) {
    const manifest = node.dataset.logoManifest;
    if (!manifest || !brand) return;
    if (!logoManifests.has(manifest)) logoManifests.set(manifest, fetch(manifest, {credentials:'same-origin'}).then(r=>r.ok?r.json():{}).catch(()=>({})));
    logoManifests.get(manifest).then(map=>{
      if (!node.isConnected || !Object.prototype.hasOwnProperty.call(map,brand) || !['.png','.svg'].some(ext=>map[brand]===brand+ext)) return;
      const img = new Image();img.alt='';img.className='studio-brand-logo';img.onload=()=>{if(node.isConnected)node.replaceChildren(img);};
      img.src=new URL(map[brand],new URL(manifest,location.href)).href;
    });
  }
  function wire(root) {
  // Confirm the exact financial operation, then let existing submit handlers run once.
  for(const form of root.querySelectorAll('form[data-payment-confirm]')){
    let confirmed=false, awaiting=false;
    form.addEventListener('submit',async e=>{
      if(confirmed){confirmed=false;return;}
      e.preventDefault();e.stopImmediatePropagation();if(awaiting)return;
      const button=e.submitter;
      const approve=(form.dataset.paymentDecision||button?.value)==='approve';
      const verified=form.elements.verified;if(approve&&verified&&!verified.checked){verified.setCustomValidity('Confirm that you verified this payment.');verified.reportValidity();verified.setCustomValidity('');return;}
      const kind=form.dataset.paymentKind;
      const target=form.dataset.paymentTarget;
      const title=approve?(kind==='deposit'?'Credit this wallet?':kind==='addon'?'Add these resources?':'Activate this plan?'):'Decline this payment?';
      const body=target+'. '+(approve?(kind==='deposit'?'Verify the external transfer independently before crediting the wallet.':kind==='direct-plan'?'Verify the external transfer independently before activating.':'This uses the existing wallet payment. No new external transfer is needed.'):(kind==='deposit'||kind==='direct-plan'?'Declining does not send an external refund.':'Declining releases the in-progress wallet payment.'));
      awaiting=true;
      try{if(typeof window.wgConfirm==='function'&&await window.wgConfirm({title,body,okText:approve?'Confirm approval':'Confirm decline',cancelText:'Go back',variant:approve?'normal':'danger'})&&form.isConnected){confirmed=true;form.requestSubmit(button||undefined);confirmed=false;}}finally{awaiting=false;}
    },true);
  }

  for (const catalog of root.querySelectorAll('.compact-catalog')) {
    const buttons = [...catalog.querySelectorAll('[data-catalog-filter]')];
    buttons.forEach(b => b.addEventListener('click', () => {
      buttons.forEach(x => x.setAttribute('aria-pressed', String(x === b)));
      catalog.querySelectorAll('[data-catalog-group]').forEach(g => g.hidden = b.dataset.catalogFilter !== 'all' && g.dataset.catalogGroup !== b.dataset.catalogFilter);
    }));
  }
  for (const shop of root.querySelectorAll('.compact-shop')) {
    const tabs = [...shop.querySelectorAll('[data-shop-tab]')], panels = [...shop.querySelectorAll('[data-shop-panel]')];
    function show(key) {
      if (!tabs.some(b=>b.dataset.shopTab===key)) key='connection';
      tabs.forEach(b=>b.setAttribute('aria-pressed', String(b.dataset.shopTab===key)));
      panels.forEach(p=>p.hidden=p.dataset.shopPanel!==key);
    }
    tabs.forEach(b=>b.addEventListener('click',()=>show(b.dataset.shopTab)));
    if(!shop.querySelector('[data-shop-initial]'))continue;
    show(shop.querySelector('[data-shop-initial]').dataset.shopInitial);
    shop.querySelector('[data-shop-start]')?.addEventListener('click',()=>{show('connection');const form=shop.querySelector('#shop-connection form');if(!form)return;form.elements.bot_enabled.checked=true;form.elements.bot_enabled.dispatchEvent(new Event('change',{bubbles:true}));const token=form.elements.bot_token;if(token&&token.placeholder.startsWith('Paste'))token.focus();else form.querySelector('button[type=submit],button:not([type])')?.focus();});
    const picker=shop.querySelector('[data-message-choice]');
    if(picker){const choices=[...shop.querySelectorAll('[data-message-select]')];const update=()=>{shop.querySelectorAll('[data-message-name]').forEach(card=>card.hidden=card.dataset.messageName!==picker.value);choices.forEach(btn=>btn.setAttribute('aria-pressed',String(btn.dataset.messageSelect===picker.value)));};choices.forEach(btn=>btn.addEventListener('click',()=>{picker.value=btn.dataset.messageSelect;picker.dispatchEvent(new Event('change',{bubbles:true}));}));picker.addEventListener('change',update);update();}
  }
  for (const checkout of root.querySelectorAll('.studio-checkout')) {
    const main=checkout.querySelector('[data-checkout-main]'), confirmation=checkout.querySelector('[data-checkout-confirm]');
    const busy=()=>!!checkout.querySelector('[data-submitting]');
    const buttons=[...checkout.querySelectorAll('[data-checkout-method]')];
    buttons.forEach(b=>b.addEventListener('click',()=>{
      if(busy())return;
      const acknowledgement=checkout.querySelector('[name=wallet_only]');if(acknowledgement)acknowledgement.checked=false;
      buttons.forEach(x=>x.setAttribute('aria-pressed',String(x===b)));
      checkout.querySelectorAll('[data-checkout-panel]').forEach(p=>p.hidden=p.dataset.checkoutPanel!==b.dataset.checkoutMethod);
    }));
    // Acknowledging a wallet-only payment is local form state, never a network action.
    const walletForm=checkout.querySelector('[data-wallet-payment]');
    if(walletForm){
      const ack=walletForm.elements.wallet_only, pay=walletForm.querySelector('button[type=submit]');
      if(ack&&pay){const sync=()=>{pay.disabled=!ack.checked||!!walletForm.dataset.submitting||!!walletForm.dataset.completed;};ack.addEventListener('change',sync);walletForm.addEventListener('billing:idle',sync);checkout.addEventListener('close',()=>{ack.checked=false;sync();});buttons.forEach(b=>b.addEventListener('click',sync));sync();}
    }
    function externalStep(step){checkout.querySelectorAll('[data-external-step]').forEach(p=>p.hidden=p.dataset.externalStep!==step);checkout.scrollTop=0;}
    checkout.querySelector('[data-external-next]')?.addEventListener('click',()=>externalStep('proof'));
    checkout.querySelector('[data-external-back]')?.addEventListener('click',()=>externalStep('transfer'));
    function cancelMode(on){if(!confirmation||busy())return;main.hidden=on;confirmation.hidden=!on;checkout.scrollTop=0;(on?confirmation.querySelector('[data-checkout-keep]'):checkout.querySelector('[data-checkout-cancel]'))?.focus();}
    checkout.querySelector('[data-checkout-cancel]')?.addEventListener('click',()=>cancelMode(true));
    checkout.querySelector('[data-checkout-keep]')?.addEventListener('click',()=>cancelMode(false));
    checkout.addEventListener('close',()=>{
      if(confirmation){main.hidden=false;confirmation.hidden=true;}
      const acknowledgement=checkout.querySelector('[name=wallet_only]');if(acknowledgement)acknowledgement.checked=false;
      externalStep('transfer');
      // Clear only the selected order from the Billing URL. Closing never cancels it.
      if(checkout.isConnected&&checkout.closest('.finance-member')){const u=new URL(location.href);if(u.searchParams.has('order')){u.searchParams.delete('order');history.replaceState(history.state,'',u);}}
    });
  }
  window.wgWireBilling?.(root);

  for(const form of root.querySelectorAll('.studio-unit-form')){
    const price=form.elements.price,enabled=form.elements.published,note=form.querySelector('[data-price-example]');
    function update(){
      price.disabled=!enabled.checked;price.required=enabled.checked;price.setCustomValidity('');
      const raw=price.value.trim();
      if(!enabled.checked){note.textContent='Not offered in the store.';return;}
      if(!/^[0-9]{1,12}(?:\.[0-9]{1,8})?$/.test(raw)){price.setCustomValidity('Enter a positive numeric unit price.');note.textContent='Enter a number, e.g. 100.';return;}
      const [whole,frac='']=raw.split('.');const val=BigInt(whole)*scale+BigInt(frac.padEnd(8,'0'));
      if(val<=0n||val>9000000000000000000n){price.setCustomValidity('Price outside supported range.');note.textContent='Invalid price.';return;}
      note.textContent=note.dataset.quantityLabel+' costs '+display(val*10n)+' '+form.elements.currency.value+'.';
    }
    form.addEventListener('input',update);form.addEventListener('change',update);update();
  }
  for(const b of root.querySelectorAll('[data-studio-remove]'))b.addEventListener('click',async e=>{e.preventDefault();if(b.dataset.confirming)return;b.dataset.confirming='1';try{if(await window.wgConfirm({title:'Remove resource pack?',body:'Existing purchase records are preserved.',okText:'Remove pack',variant:'danger'})&&b.isConnected)b.form?.requestSubmit(b);}finally{delete b.dataset.confirming;}});

  for (const form of root.querySelectorAll('[data-unit-price]')) {
    const input = form.elements.quantity, output = form.querySelector('output');
    const button = form.querySelector('button[type=submit]'), note = form.querySelector('.finance-cost-note');
    const permanentlyDisabled = form.dataset.walletReady !== 'yes';
    function update() {
      const valid = /^[1-9][0-9]{0,6}$/.test(input.value) && Number(input.value) <= 1000000;
      if (!valid) { output.textContent = '—'; note.textContent = 'Enter a whole quantity.'; button.disabled = true; return; }
      const cost = BigInt(form.dataset.unitPrice) * BigInt(input.value);
      output.textContent = display(cost) + ' ' + form.dataset.currency;
      const insufficient = cost > BigInt(form.dataset.available || '0');
      button.disabled = permanentlyDisabled || insufficient;
      note.textContent = permanentlyDisabled ? 'Recharge your wallet first.' : insufficient ? 'Insufficient available balance.' : form.dataset.auto === 'yes' ? 'Wallet payment will process automatically.' : 'Wallet payment requires administrator approval.';
    }
    input.addEventListener('input', update); update();
  }
  const store=root.querySelector('#resources-dialog');
  if(store){
    const category=store.querySelector('[data-store-category]'),picker=store.querySelector('[data-store-offer]'),forms=Array.from(store.querySelectorAll('[data-offer-id]'));
    if(category&&picker&&forms.length){
      const available=new Set(forms.map(f=>f.dataset.offerCategory));
      Array.from(category.options).forEach(o=>{if(!available.has(o.value))o.disabled=true;});
      if(!available.has(category.value))category.value=forms[0].dataset.offerCategory;
      function show(){forms.forEach(f=>f.hidden=f.dataset.offerId!==picker.value);}
      function rebuild(){picker.replaceChildren();forms.filter(f=>f.dataset.offerCategory===category.value).forEach(f=>picker.add(new Option(f.dataset.offerLabel,f.dataset.offerId)));show();}
      category.addEventListener('change',rebuild);picker.addEventListener('change',show);rebuild();
    }else if(category&&picker){category.closest('.unified-store-filter').hidden=true;}
  }
  for(const box of root.querySelectorAll('.finance-toggle input[type=checkbox],.wallet-confirm input[type=checkbox],.finance-review-dialog input[type=checkbox]')){if(box.name==='wallet_only')continue;box.setAttribute('role','switch');box.classList.add('finance-switch');}
  const config = root.querySelector('.finance-settings form');
  if (config) {
    const currency = config.elements.currency, enabled = config.elements.enabled;
    const picker = config.querySelector('[data-provider-picker]');
    if(picker && !picker.dataset.bound){
      picker.dataset.bound='1';
      const name=config.elements.bank_name, destination=config.elements.bank_destination;
      const buttons=[...picker.querySelectorAll('[data-provider]')], search=picker.querySelector('[data-provider-search]');
      const message=picker.querySelector('[data-provider-message]'), label=config.querySelector('[data-provider-destination]');
      const norm=v=>v.trim().toLowerCase();
      const summary=config.querySelector('[data-current-provider]'), currencyChip=config.querySelector('[data-current-currency]'), providerIcon=config.querySelector('[data-current-provider-icon]');
      const fallbackIcon=providerIcon?.getAttribute('src');
      const review=picker.querySelector('[data-provider-review]'), confirm=picker.querySelector('[data-provider-confirm]');
      const original={name:name.value,code:currency.value,destination:destination.value};
      function reviewDestination(){
        const changed=norm(original.name)!==norm(name.value)||original.code!==currency.value;
        const needsReview=changed&&!!original.destination&&destination.value===original.destination;
        review.hidden=!needsReview;confirm.required=needsReview;
        if(!needsReview)confirm.checked=false;
      }
      function selection(){
        summary.textContent=name.value||'No provider selected';currencyChip.textContent=currency.value;reviewDestination();
        const rail=config.querySelector('[data-payment-rail-currency]');if(rail)rail.textContent=currency.value;
        buttons.forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.provider && norm(b.dataset.provider)===norm(name.value) && (b.dataset.code==='IRAN'?['TOMAN','IRR'].includes(currency.value):b.dataset.code===currency.value))));
        const selected=buttons.find(b=>b.getAttribute('aria-pressed')==='true');
        if(providerIcon){providerIcon.src=selected?.querySelector('img')?.getAttribute('src')||fallbackIcon;providerIcon.classList.toggle('ns-provider-fallback',!selected);}
        const crypto=['TRX','USDT_TRC20'].includes(currency.value);
        label.textContent=crypto?'TRON wallet address':'Account / card / IBAN';
        destination.placeholder=crypto?'Enter your TRON wallet address':'Enter your account, card or IBAN';
      }
      buttons.forEach(b=>b.addEventListener('click',()=>{
        const old=name.value, code=b.dataset.code;
        if(code==='CUSTOM'){name.focus();message.textContent='Enter your bank or network name and choose the matching settlement currency.';return;}
        confirm.checked=false;name.value=b.dataset.provider;
        currency.value=code==='IRAN'?(['TOMAN','IRR'].includes(currency.value)?currency.value:'TOMAN'):code;
        if(norm(old)!==norm(name.value) && destination.value){message.textContent='Provider changed. Review the existing recipient and destination before saving.';}
        else message.textContent='Provider selected. Enter or verify your own recipient and destination before saving.';
        selection();currency.dispatchEvent(new Event('change',{bubbles:true}));name.dispatchEvent(new Event('input',{bubbles:true}));
      }));
      search.addEventListener('input',()=>{const q=norm(search.value);buttons.forEach(b=>b.hidden=!norm(b.dataset.search).includes(q));if(q)picker.querySelectorAll('details').forEach(d=>d.open=true);});
      name.addEventListener('input',()=>{confirm.checked=false;selection();});currency.addEventListener('change',()=>{confirm.checked=false;selection();});destination.addEventListener('input',reviewDestination);selection();
    }
    function updatePrices() {
      if (!currency) return;
      const rechargeRail=config.querySelector('[data-payment-rail-enabled]');if(rechargeRail&&enabled)rechargeRail.textContent=enabled.checked?'Recharge enabled':'Recharge disabled';
      if(enabled && config.elements.instructions) config.elements.instructions.required = enabled.checked && !["bank_name","bank_holder","bank_destination"].every(key => config.elements[key] && config.elements[key].value.trim());
      for (const field of config.querySelectorAll('.finance-price')) {
        const input = field.querySelector('input'), note = field.querySelector('[data-price-example]');
        const raw = input.value.trim();
        input.setCustomValidity('');
        if (!raw) { note.textContent = 'Not offered until a unit price is set.'; continue; }
        if (!/^[0-9]{1,12}(?:\.[0-9]{1,8})?$/.test(raw)) { input.setCustomValidity('Enter a positive price, not a formula.'); note.textContent = 'Enter a positive price, not a formula.'; continue; }
        const [whole, fraction = ''] = raw.split('.');
        const price = BigInt(whole) * scale + BigInt(fraction.padEnd(8, '0'));
        if (price <= 0n || price > 9000000000000000000n) {
          input.setCustomValidity('Enter a positive price within the supported range.');
          note.textContent = 'Price outside supported range.'; continue;
        }
        note.textContent = note.dataset.quantityLabel + ' costs ' + display(price * 10n) + ' ' + currency.value + '.';
      }
    }
    config.addEventListener('input', updatePrices);
    config.addEventListener('change', updatePrices);
    updatePrices();
  }
  const recharge = root.querySelector('#recharge-dialog');
  function setStep(n) {
    if (!recharge) return;
    recharge.dataset.step = String(n);
    for (const part of recharge.querySelectorAll('[data-finance-step]')) part.hidden = Number(part.dataset.financeStep) !== n;
    recharge.querySelector('[data-finance-back]').hidden = n === 1;
    recharge.querySelector('[data-finance-next]').hidden = n === 3;
    recharge.querySelector('[data-finance-submit]').hidden = n !== 3;
    recharge.querySelector('[data-finance-amount]').textContent = recharge.querySelector('[name=amount]').value.split('.').map((part, index) => index === 0 ? part.replace(/\B(?=(\d{3})+(?!\d))/g, ',') : part).join('.');
  }
  if (recharge) {
    const amountField = recharge.querySelector('[name=amount]');
    const preview = recharge.querySelector('[data-deposit-preview]');
    function formatDeposit(raw) {
      const [whole, fraction] = raw.split('.');
      return whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (fraction === undefined ? '' : '.' + fraction);
    }
    function updateDeposit() {
      const raw = amountField.value;
      const valid = /^[0-9]{1,12}(?:\.[0-9]{1,8})?$/.test(raw);
      let inRange = false;
      if (valid) {
        const [whole, fraction = ''] = raw.split('.');
        const units = BigInt(whole) * 100000000n + BigInt(fraction.padEnd(8, '0'));
        inRange = units > 0n && units <= 9000000000000000000n;
      }
      amountField.setCustomValidity(raw && !inRange ? 'Enter a positive amount within the supported range, with up to eight decimal places.' : '');
      if (preview) preview.textContent = valid ? formatDeposit(raw) + ' ' + recharge.querySelector('[name=currency]').value : '';
      for (const button of recharge.querySelectorAll('[data-deposit-preset]')) button.setAttribute('aria-pressed', String(button.dataset.depositPreset === raw));
    }
    amountField.addEventListener('input', updateDeposit);
    for (const button of recharge.querySelectorAll('[data-deposit-preset]')) button.addEventListener('click', () => { amountField.value = button.dataset.depositPreset; updateDeposit(); });
    updateDeposit();
    setStep(1);
    recharge.querySelector('[data-finance-next]').addEventListener('click', () => {
      const n = Number(recharge.dataset.step);
      const amount = recharge.querySelector('[name=amount]');
      if (n === 1 && (!amount.reportValidity() || !(Number(amount.value)>0))) return;
      setStep(Math.min(3,n+1));
    });
    recharge.querySelector('[data-finance-back]').addEventListener('click', () => setStep(Math.max(1,Number(recharge.dataset.step)-1)));
    recharge.querySelector('form').addEventListener('submit', e => { if (recharge.dataset.step !== '3') {e.preventDefault();return;} });
  }
  for (const button of root.querySelectorAll('[data-finance-open]')) button.addEventListener('click', () => {
    const dialog = document.getElementById(button.dataset.financeOpen);
    if (recharge && dialog === recharge && !recharge.dataset.step) setStep(1);
    if (dialog && typeof dialog.showModal === 'function') {
      if(dialog.id==='studio-checkout'&&dialog.closest('.finance-member')){
        const value=dialog.querySelector('[data-order-url]')?.dataset.orderUrl;
        if(value){const u=new URL(value,location.href);if(u.origin===location.origin&&u.pathname===location.pathname)history.replaceState(history.state,'',u.pathname+u.search);}
      }
      dialog.showModal();
    }
  });
  const baseline=new WeakMap(), closing=new WeakSet();
  function snapshot(dialog){return JSON.stringify([...dialog.querySelectorAll('input,select,textarea')].filter(el=>!['hidden','button','submit','reset'].includes(el.type)).map(el=>[el.name,el.type,el.type==='checkbox'||el.type==='radio'?el.checked:el.type==='file'?[...el.files].map(f=>[f.name,f.size,f.lastModified]):el.type==='select-multiple'?[...el.selectedOptions].map(o=>o.value):el.value]));}
  async function dismiss(dialog){
    if(!dialog?.open||dialog.querySelector('[data-submitting]')||closing.has(dialog))return;
    closing.add(dialog);try{if(!dialog.querySelector('[data-completed]')&&snapshot(dialog)!==baseline.get(dialog)&&!await (typeof window.wgConfirm==='function'?window.wgConfirm({title:'Discard changes?',body:'Your unsaved changes will be lost.',okText:'Discard changes',cancelText:'Keep editing',variant:'danger'}):window.confirm('Discard unsaved changes?')))return;if(dialog.open)dialog.close();}finally{closing.delete(dialog);}
  }
  for (const button of root.querySelectorAll('[data-finance-close]')) button.addEventListener('click', () => dismiss(button.closest('dialog')));
  for (const button of root.querySelectorAll('[data-finance-switch-dialog]')) button.addEventListener('click',()=>{
    const target=document.getElementById(button.dataset.financeSwitchDialog);if(!target)return;button.closest('dialog').close();target.showModal();
  });
  for(const d of root.querySelectorAll('dialog.finance-dialog')){
    baseline.set(d,snapshot(d));
    d.addEventListener('input',()=>d.dataset.studioDirty='yes');
    d.addEventListener('change',()=>d.dataset.studioDirty='yes');
    d.addEventListener('cancel',e=>{e.preventDefault();dismiss(d);});
    d.addEventListener('close',()=>{
      if(d.classList.contains('studio-dialog'))for(const f of d.querySelectorAll('form')){f.reset();f.dispatchEvent(new Event('change'));}
      if(d===recharge){d.querySelector('form').reset();setStep(1);}
      if(d.classList.contains('studio-checkout')){const f=d.querySelector('.bill-proof-form');if(f){f.reset();f.querySelector('input[type=file]')?.dispatchEvent(new Event('change'));f.querySelector('.bill-proof-choice')?.dispatchEvent(new Event('change'));}}
      if(d.id==='finance-settings' && d.closest('.finance-admin')){const u=new URL(location.href);if(u.searchParams.has('settings')){u.searchParams.delete('settings');history.replaceState(history.state,'',u);}}
      delete d.dataset.studioDirty;baseline.set(d,snapshot(d));
    });
  }
  for(const d of root.querySelectorAll('dialog[data-finance-auto-open]'))if(!d.open)d.showModal();
  for (const a of root.querySelectorAll('a[href="#finance-settings"]')) {
    a.addEventListener('click', () => { const settings = document.getElementById('finance-settings'); if(settings&&!settings.open) settings.showModal(); });
  }
  for (const dialog of root.querySelectorAll('dialog.finance-dialog')) {
    dialog.addEventListener('click', e => {
      if(e.target!==dialog)return;
      const r=dialog.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)dismiss(dialog);
    });
  }
  const bankAliases=[[/saderat|صادرات/i,'saderat','SAD'],[/mellat|ملت/i,'mellat','MLT'],[/melli|meli|ملی/i,'melli','BMI'],[/tejarat|تجارت/i,'tejarat','TJR'],[/sepah|سپه/i,'sepah','SPH'],[/pasargad|پاسارگاد/i,'pasargad','BPI'],[/saman|سامان/i,'saman','SBN'],[/parsian|پارسیان/i,'parsian','PRS'],[/refah|رفاه/i,'refah','RFA'],[/ayandeh|آینده/i,'ayandeh','AYN'],[/shahr|شهر/i,'shahr','SHR'],[/keshavarzi|کشاورزی/i,'keshavarzi','BKI'],[/maskan|مسکن/i,'maskan','MSK'],[/karafarin|کارآفرین/i,'karafarin','KRF'],[/mehr|مهر/i,'mehr-iran','MHR'],[/resalat|رسالت/i,'resalat','RSL'],[/blu.?bank|بلوبانک/i,'blubank','BLU']];
  for(const node of root.querySelectorAll('[data-bank-name]')){
    const code=node.dataset.bankCurrency;
    if(code==='TRX'||code==='USDT_TRC20'){node.dataset.brand='crypto';node.textContent=code==='TRX'?'TRX':'₮';loadLogo(node,code==='TRX'?'trx':'usdt');continue;}
    const original=node.hasAttribute('data-bank-instructions')?(node.closest('.bill-payment-note')?.querySelector('.bill-instructions')?.textContent.match(/^Bank:\s*([^\n]+)/m)?.[1]||''):node.dataset.bankName;
    const match=bankAliases.find(([pattern])=>pattern.test(original.replace(/ي/g,'ی').replace(/ك/g,'ک')));
    if(match){node.dataset.brand=match[2].toLowerCase();node.textContent=match[2];node.title=original;loadLogo(node,match[1]);}
  }
  for(const button of root.querySelectorAll('[data-copy-value]'))button.addEventListener('click',async()=>{
    try{await navigator.clipboard.writeText(button.dataset.copyValue);button.textContent='Copied';}
    catch{button.textContent='Select address to copy';}
  });
  for(const input of root.querySelectorAll('.finance-upload input[type=file]')){
    const field=input.closest('.finance-upload'), preview=field.querySelector('[data-file-preview]'), name=field.querySelector('[data-file-name]');let objectUrl;
    input.addEventListener('change',()=>{
      if(objectUrl)URL.revokeObjectURL(objectUrl);preview.removeAttribute('src');preview.hidden=true;
      const f=input.files[0]; const valid=!f||(['image/jpeg','image/png'].includes(f.type)&&f.size<=5*1024*1024);
      input.setCustomValidity(valid?'':'Select a JPEG or PNG no larger than 5 MB.');name.textContent=f?f.name:'No screenshot selected';
      if(f&&valid){objectUrl=URL.createObjectURL(f);preview.src=objectUrl;preview.hidden=false;}else if(f)input.reportValidity();
    });
    input.closest('dialog').addEventListener('close',()=>{if(objectUrl)URL.revokeObjectURL(objectUrl);preview.removeAttribute('src');preview.hidden=true;input.value='';input.setCustomValidity('');name.textContent='No screenshot selected';});
  }
  }
  function motionVisibility(){document.documentElement.classList.toggle('finance-page-hidden',document.hidden);}
  document.addEventListener('visibilitychange',motionVisibility);motionVisibility();
  let root=document.querySelector('[data-finance-live]');
  // Rendered fragments contain fresh CSRF/nonce values. Exclude these from change detection.
  function signature(el){const copy=el.cloneNode(true);copy.querySelectorAll('input[name=nonce],input[name=csrf_token],.finance-live-status,.rp-alert').forEach(x=>x.remove());copy.querySelectorAll('[data-finance-auto-open]').forEach(x=>x.removeAttribute('data-finance-auto-open'));return copy.innerHTML;}
  let previous=root?signature(root):'';
  const checkoutSignature=el=>{const d=el.querySelector('#studio-checkout');return d?signature(d):'';};
  let previousCheckout=root?checkoutSignature(root):'';
  wire(root||document);
  if(!root)return;
  const indicator=document.createElement('span');indicator.className='finance-live-status';indicator.setAttribute('role','status');indicator.textContent='Live refresh · every 20s';(root.querySelector('.finance-strip')||root).append(indicator);
  let busy=false,dirty=false,submitting=false,revision=0,lastInteraction=0;
  const member=root.dataset.financeLive.startsWith('member:');
  const scope=root.dataset.financeLive;
  function attach(){
    root.addEventListener('input',e=>{if(e.target.closest('form')&&!e.target.closest('dialog'))dirty=true;});
    root.addEventListener('submit',e=>{if(!e.target.matches('[data-order-action]'))submitting=true;});
    root.addEventListener('close',()=>{if(!document.querySelector('dialog[open]'))setTimeout(refresh,350);},true);
    if(member)for(const type of ['pointerdown','keydown','change'])root.addEventListener(type,()=>{lastInteraction=Date.now();},{passive:true});
  }
  attach();
  function blocked(){return dirty||submitting||root.querySelector('[data-submitting]')||document.hidden||document.querySelector('dialog[open]')||Array.from(root.querySelectorAll('details[open]')).some(x=>!x.closest('dialog'))||root.contains(document.activeElement)&&document.activeElement.matches('input,textarea,select')||(member&&Date.now()-lastInteraction<2500);}
  async function fetchFragment(url,signal){
    const headers={'X-Finance-Fragment':'1'};
    if(member)headers['X-Reseller-Account']=scope.split(':')[1];
    else{const bell=document.getElementById('panel-notifications');if(bell)headers['X-Panel-Viewer']=bell.dataset.admin;}
    const response=await fetch(url,{credentials:'same-origin',cache:'no-store',headers,signal,redirect:'error'});
    if(!response.ok)throw Error('Refresh failed');
    const doc=new DOMParser().parseFromString(await response.text(),'text/html'),next=doc.querySelector('[data-finance-live]');
    if(!next||next.dataset.financeLive!==scope)throw Error('Session changed');
    return next;
  }
  function replace(next,openCheckout=false){
    const positions=[];for(let el=root.parentElement;el;el=el.parentElement)positions.push([el,el.scrollLeft,el.scrollTop]);
    const x=scrollX,y=scrollY,oldDialog=root.querySelector('#studio-checkout[open]'),dialogY=oldDialog?.scrollTop||0;
    const sig=signature(next);if(member)next.setAttribute('data-billing-stable','');
    root.replaceWith(next);root=next;previous=sig;previousCheckout=checkoutSignature(next);(root.querySelector('.finance-strip')||root).append(indicator);wire(root);attach();window.rpRefreshDates?.();
    if(openCheckout){const d=root.querySelector('#studio-checkout');if(d&&!d.open){d.showModal();d.scrollTop=dialogY;}}
    for(const [el,left,top] of positions){el.scrollLeft=left;el.scrollTop=top;}window.scrollTo({left:x,top:y,behavior:'instant'});
    indicator.textContent='Live · updated '+new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});
  }
  function reviewOpen(){return member&&!!root.querySelector('#studio-checkout[open][data-checkout-review]')&&!root.querySelector('[data-submitting]')&&!document.hidden&&document.querySelectorAll('dialog[open]').length===1;}
  async function refresh(){
    if(busy||(blocked()&&!reviewOpen()))return;
    const reviewing=reviewOpen();
    busy=true;const currentRevision=revision,controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),10000);
    try{
      const next=await fetchFragment(location.pathname+location.search,controller.signal);
      if(currentRevision!==revision)return;
      if(reviewing){if(!reviewOpen())return;if(checkoutSignature(next)!==previousCheckout&&next.querySelector('#studio-checkout'))replace(next,true);}
      else{if(blocked())return;if(signature(next)!==previous)replace(next);}
      indicator.textContent='Live · updated '+new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});
    }catch{if(currentRevision===revision)indicator.textContent='Refresh unavailable · retrying';}
    finally{clearTimeout(timeout);busy=false;}
  }
  // The POST is authoritative. Refresh its resulting view without navigating or replaying the write.
  if(member)window.wgFinanceOrderResult=async function(destination){
    const target=new URL(destination,location.href);
    if(target.origin!==location.origin||target.pathname!==location.pathname)return false;
    const token=++revision,controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),10000);
    try{
      const next=await fetchFragment(target.pathname+target.search,controller.signal);
      if(token!==revision)throw Error('View changed');
      if(target.searchParams.has('order')&&!next.querySelector('#studio-checkout'))throw Error('Order unavailable');
      history.replaceState(history.state,'',target.pathname+target.search+target.hash);
      replace(next,target.searchParams.has('order'));return true;
    }finally{clearTimeout(timeout);}
  };
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
  window.addEventListener('focus',refresh);setInterval(refresh,20000);
})();
