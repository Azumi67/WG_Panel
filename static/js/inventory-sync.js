/* Lossless, in-memory refresh baselines. No localStorage, no persisted secrets. */
(() => {
  'use strict';
  const TOKEN=/^[0-9a-f]{32}$/;
  const slots=new Map();
  let sequence=0;
  const clone=v=>JSON.parse(JSON.stringify(v));
  const id=row=>{
    const v=row?.id==null||row.id===''?row?.public_key:row.id;
    if(!['string','number'].includes(typeof v)||String(v)===''||String(v).length>256)throw Error('Invalid inventory identity');
    return String(v);
  };
  function index(rows){
    if(!Array.isArray(rows))throw Error('Invalid inventory rows');
    const map=new Map();
    for(const row of rows){const key=id(row);if(map.has(key))throw Error('Duplicate inventory identity');map.set(key,row);}
    return map;
  }
  function prepare(url,family,{fresh=false,signal}={}){
    const scope=new URL(url,location.href).href;
    const seq=++sequence;
    const previous=slots.get(family);
    const baseline=!fresh&&previous?.scope===scope?previous.snapshot:null;
    // Keep at most one baseline per family, and invalidate on scope change.
    const slot={scope,seq,snapshot:baseline};slots.set(family,slot);
    const headers={'X-WG-Inventory-Sync':'1'};
    if(baseline)headers['X-WG-Inventory-Baseline']=baseline.token;
    async function read(response){
      try{
        const body=await response.json();
        if(!response.ok||body?.error){if(slots.get(family)===slot)slot.snapshot=null;return body;}
        const token=response.headers?.get('X-WG-Inventory-Snapshot');
        const d=body?.inventory_delta;
        let result=body;
        if(d!==undefined){
          if(!baseline||!TOKEN.test(token||'')||d?.version!==1||d.family!==family||d.base!==baseline.token||
              !Array.isArray(d.order)||!Array.isArray(d.replace)||!Array.isArray(d.runtime)||!Array.isArray(d.runtime_fields))throw Error('Invalid inventory delta');
          const fields=new Set(d.runtime_fields);
          if(fields.size!==d.runtime_fields.length||[...fields].some(k=>typeof k!=='string'||!k||['id','public_key','__proto__','prototype','constructor'].includes(k)))throw Error('Invalid runtime fields');
          const old=index(baseline.rows), replacements=index(d.replace), patches=new Map();
          for(const p of d.runtime){
            if(typeof p?.id!=='string'||patches.has(p.id)||replacements.has(p.id)||!old.has(p.id)||!p.values||typeof p.values!=='object'||Array.isArray(p.values)||Object.keys(p.values).some(k=>!fields.has(k)))throw Error('Invalid runtime patch');
            patches.set(p.id,p.values);
          }
          const seen=new Set(), rows=[];
          for(const key of d.order){
            if(typeof key!=='string'||seen.has(key))throw Error('Invalid inventory order');seen.add(key);
            if(replacements.has(key)){rows.push(replacements.get(key));continue;}
            if(!old.has(key))throw Error('Missing inventory row');
            const row=clone(old.get(key));
            if(patches.has(key)){for(const k of fields)delete row[k];Object.assign(row,patches.get(key));}
            if(id(row)!==key)throw Error('Changed inventory identity');rows.push(row);
          }
          if([...replacements.keys(),...patches.keys()].some(k=>!seen.has(k)))throw Error('Unexpected inventory row');
          result={...body,[family]:rows};delete result.inventory_delta;
        }
        // Old servers and oversized/ambiguous inventories use full responses.
        // The UI may mutate its objects: retain a private copy of the baseline.
        if(slots.get(family)===slot&&!signal?.aborted){
          slot.snapshot=null;
          if(TOKEN.test(token||'')&&Array.isArray(result?.[family])){
            index(result[family]);slot.snapshot={token,rows:clone(result[family])};
          }
        }
        return result;
      }catch(error){if(slots.get(family)===slot)slot.snapshot=null;throw error;}
    }
    function invalidate(){if(slots.get(family)===slot)slot.snapshot=null;}
    return {headers,read,invalidate};
  }
  window.WGInventorySync=Object.freeze({prepare});
})();
