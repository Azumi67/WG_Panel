/* Initialize decorative room state before paint. No network or location access. */
(() => {
  'use strict';
  const root = document.documentElement;
  const renderedZone = document.currentScript?.dataset.roomTimezone;
  if (renderedZone) root.dataset.novaRoomTimezone = renderedZone;
  const patterns = {
    winter: ['clear','cloudy','snow','clear','rain','cloudy','clear','snow'],
    spring: ['clear','rain','cloudy','clear','rain','clear','cloudy','clear'],
    summer: ['clear','clear','cloudy','clear','rain','clear','clear','cloudy'],
    autumn: ['cloudy','rain','clear','cloudy','rain','clear','cloudy','clear']
  };
  function apply(now = new Date()) {
    // Use the rendered panel/reseller region when available; local calendar is
    // the established fallback on standalone pages without a valid region.
    const zone = root.dataset.novaRoomTimezone;
    let year=now.getFullYear(), month=now.getMonth(), date=now.getDate(), hour=now.getHours();
    if (zone) {
      try {
        const parts = new Intl.DateTimeFormat('en-GB', {
          timeZone:zone, year:'numeric', month:'numeric', day:'numeric',
          hour:'numeric', hourCycle:'h23'
        }).formatToParts(now);
        const value = type => Number(parts.find(p => p.type === type).value);
        const values = [value('year'),value('month')-1,value('day'),value('hour')];
        if (values.every(Number.isFinite)) [year,month,date,hour]=values;
      } catch (_) { /* Invalid/unsupported zone: retain local calendar. */ }
    }
    const season = month === 11 || month < 2 ? 'winter' : month < 5 ? 'spring' : month < 8 ? 'summer' : 'autumn';
    const day = Math.floor(Date.UTC(year,month,date)/86400000);
    const slot = Math.floor(hour/3);
    const state = {novaDaypart:hour >= 7 && hour < 19 ? 'day':'night',
      novaSeason:season,novaWeather:patterns[season][((day*3+slot)%8+8)%8]};
    for (const [key,value] of Object.entries(state)) {
      if (root.dataset[key] !== value) root.dataset[key]=value;
    }
  }
  window.WGNovaRoomClock = Object.freeze({apply});
  apply();
})();
