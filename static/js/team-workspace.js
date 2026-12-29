(() => {
  const root=document.documentElement;
  if(!root.hasAttribute('data-team-workspace'))return;
  const grants=new Set((root.dataset.teamGrants||'').split(' '));
  const has=x=>grants.has(x);
  const peer={edit:'peer_manage',enable:'peer_manage',disable:'peer_manage','reset-data':'peer_manage','reset-timer':'peer_manage',delete:'peer_delete',download:'peer_export',qr:'peer_export',link:'peer_export',logs:'peers'};
  const sub={edit:'sub_manage',enable:'sub_manage',disable:'sub_manage',reset_data:'sub_manage',reset_timer:'sub_manage',control_access:'sub_manage',network_options:'sub_manage',manage_inbounds:'sub_manage',delete:'sub_delete',download:'sub_export',create:'sub_create',logs:'peers'};
  window.WGTeamActionAllowed=(action,family)=>has((family==='peer'?peer:sub)[action]);
  const deny=(node)=>{node.hidden=true;node.style.setProperty('display','none','important');if('disabled' in node)node.disabled=true;};
  const hide=(selector)=>document.querySelectorAll(selector).forEach(deny);
  const page=document.body.dataset.page;
  function refresh(){
    hide('#sb2-update-open,#panel-notifications,[data-account-open],#create-iface-btn,#peer-template-open,#open-sub-settings,[data-reseller-visibility],#subscription-profile-bar,.peerx-profile-card,[data-template],[data-subscription-logs],[data-sub-portal-settings],[data-sub-diagnose],#open-node-modal,#empty-add-node,.node-edit,.node-delete,.node-toggle,.node-awg,.iface-action-btn');
    if(!has('peer_create'))hide('#create-peer-btn,#bulk-btn,[data-peer-header-action="create"],[data-peer-header-action="bulk"],[data-peer-create],[data-peer-bulk],[data-peer-shortcut]');
    if(!has('sub_create'))hide('#open-sub-modal');
    if(!has('peers'))hide('.node-open-peers,.nova-node-open');
    document.querySelectorAll('[data-peer-action],[data-nova-action]').forEach(node=>{
      const action=node.dataset.peerAction||node.dataset.novaAction;
      if(action in peer&&!has(peer[action])||action==='diagnose')deny(node);
    });
    if(page==='subscriptions_page'||document.getElementById('subs-list')){
      if(!has('sub_manage'))hide('[data-edit],[data-add-inbound],[data-edit-inbound-label],[data-up],[data-down],[data-reset-timer],[data-reset-data],[data-save-inbound],[data-enable],[data-disable],[data-sub-enable],[data-sub-disable],[data-nova-advanced]');
      if(!has('sub_delete'))hide('[data-del],[data-remove-inbound]');
      if(!has('sub_export'))hide('[data-copy],[data-recover-sub-link],a[href^="/s/"]');
    }
    // Remove inaccessible administrative links from dashboard cards as well.
    const paths=new Set([...document.querySelectorAll('.nx-nav a')].map(a=>new URL(a.href,location.href).pathname));
    for(const node of document.querySelectorAll('main a[href],.nx-mobile-nav a[href]')){
      let u;try{u=new URL(node.href,location.href)}catch(_){continue}
      if(u.origin===location.origin&&['/','/users','/subscriptions','/nodes','/settings','/logs','/operations','/backup','/resellers','/adguard','/amneziawg','/api-docs'].includes(u.pathname)&&!paths.has(u.pathname))deny(node);
    }
  }
  let pending=false;
  const schedule=()=>{if(pending)return;pending=true;requestAnimationFrame(()=>{pending=false;refresh()})};
  refresh();new MutationObserver(schedule).observe(document.body,{childList:true,subtree:true});
})();
