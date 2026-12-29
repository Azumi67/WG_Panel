(() => {
  const chip = document.querySelector('[data-wallet-balance-url]');
  if (!chip) return;
  const value = chip.querySelector('[data-wallet-value]');
  let busy = false;
  let timer;
  async function refresh() {
    clearTimeout(timer);
    if (document.hidden || busy) return;
    busy = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    try {
      const response = await fetch(chip.dataset.walletBalanceUrl, {credentials:'same-origin',cache:'no-store',headers:{Accept:'application/json','X-Reseller-Account':chip.dataset.walletAccount},signal:controller.signal});
      if (!response.ok) throw new Error('Unavailable');
      const data = await response.json();
      if (String(data.account) !== chip.dataset.walletAccount || !/^[0-9]+(?:\.[0-9]+)?$/.test(data.available)) throw new Error('Unavailable');
      const [whole, fraction] = data.available.split('.');
      const amount = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (fraction ? '.' + fraction : '');
      value.textContent = data.initialized || data.enabled ? `${amount} ${data.currency}`.trim() : 'Not enabled';
      chip.title = 'Available wallet balance; open billing for details';
    } catch (_) {
      value.textContent = 'Unavailable';
      chip.title = 'Wallet balance could not be verified';
    } finally {
      clearTimeout(timeout);
      busy = false;
      if (!document.hidden) timer = setTimeout(refresh, 60000);
    }
  }
  document.addEventListener('visibilitychange', refresh);
  window.addEventListener('pageshow', refresh);
  refresh();
})();
