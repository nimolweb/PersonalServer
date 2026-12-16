'use strict';
const $=id=>document.getElementById(id);
async function callDesktop(name,...args){
 const response=await fetch('api/'+encodeURIComponent(name),{method:'POST',headers:{'Content-Type':'application/json','X-PS-Desktop':'1'},body:JSON.stringify(args),credentials:'omit',cache:'no-store'});
 const result=await response.json();
 if(!response.ok)throw Error(result.error||'Local control failed');
 return result;
}
const desktopAPI=Object.freeze(Object.fromEntries(["status","begin_setup","finish_setup","settings","save_settings","begin_admin","finish_admin","start","start_tunnel","ssh_status","ssh_guide","backup_data","restore_data","stop","users","create_member","recovery_codes","invite","invitations","cancel_invite","roles","save_role","scanner_status","scanner_setting","storage","account_action","domain_preview","open_site"].map(name=>[name,(...args)=>callDesktop(name,...args)])));
// Keep local desktop links to in-page anchors only. Never load public application content here.
document.addEventListener('click',e=>{const a=e.target.closest('a[href]');if(a&&!a.getAttribute('href').startsWith('#'))e.preventDefault();},true);
for(const event of ['dragover','drop'])document.addEventListener(event,e=>e.preventDefault(),true);

const views=Object.freeze({"overview":["Server overview","Manage your private local server."],"settings":["Settings","Manage local preferences and appearance."],"storage":["Storage","Manage private storage and malware scanning."],"accounts":["Accounts","Manage local accounts, roles and authentication."],"domain":["Domain setup","Configure and validate Cloudflare connectivity."],"ssh":["SSH / SFTP","Prepare private remote access."],"backup":["Backup & restore","Export and restore encrypted local backups."]});
let activeView='overview';
function selectView(name,focus=false){
 if(!Object.prototype.hasOwnProperty.call(views,name))return;
 if(name!==activeView){
   // A public exposure approval must not survive leaving the Domain page.
   if(activeView==='domain'){$('public-approval').checked=false;$('reconnect').checked=false;}
   $('message').textContent='';
 }
 activeView=name;
 for(const panel of document.querySelectorAll('[data-view]'))panel.hidden=panel.dataset.view!==name;
 for(const button of document.querySelectorAll('nav [data-view-target]')){
   if(button.dataset.viewTarget===name)button.setAttribute('aria-current','page');
   else button.removeAttribute('aria-current');
 }
 $('view-title').textContent=views[name][0];
 $('view-description').textContent=views[name][1];
 if(focus){document.querySelector('main').scrollTop=0;$('view-title').focus({preventScroll:true});}
}
document.addEventListener('click',e=>{
 const button=e.target.closest('button[data-view-target]');
 if(button)selectView(button.dataset.viewTarget,true);
});

const tunnelFailures=Object.freeze({
 origin_unavailable:'Local origin unavailable. Public access is disabled; return to Local Only.',
 process_exited:'Tunnel process exited. No retries remain; return to Local Only.',
 reconnect_failed:'Tunnel reconnect failed. Check installation and private token file before approving again.'
});
function show(s){
 const t=s.tunnel, publicMode=s.mode!=='local', busy=s.running||t.process_running||t.retrying;
 const failed=Object.prototype.hasOwnProperty.call(tunnelFailures,t.failure);
 const status=failed?tunnelFailures[t.failure]:t.retrying?'Retrying tunnel ('+t.retries_used+'/3)':t.process_running?'Tunnel process running; remote connection not verified':publicMode?'Tunnel process stopped; return to Local Only.':'Local mode';
 $('state').textContent=s.running?'Running':'Stopped';
 $('address').textContent=publicMode&&!t.public_url?(t.retrying?'Awaiting tunnel retry':'Public URL unavailable'):s.address;
 $('start').disabled=!s.owner||busy||publicMode;
 $('stop').disabled=!busy&&!publicMode;
 $('open').disabled=!s.running||(publicMode&&!t.public_url);
 $('setup').hidden=s.owner;$('owner-prompt').hidden=!!s.owner;$('port').disabled=busy||publicMode;
 $('quick-start').disabled=!s.owner||busy||publicMode;$('named-start').disabled=$('quick-start').disabled;
 $('tunnel-state').textContent=status;$('domain-status').textContent=status;
 $('local-only').disabled=!busy&&!publicMode;
}

async function action(fn){try{const r=await fn();$('message').textContent=r.error||'';show(await desktopAPI.status());return r;}catch(e){$('message').textContent='Operation failed. Check setup and dependencies.';return {};}}
function applySettings(s){$('saved-port').value=s.port;$('port').value=s.port;$('saved-theme').value=s.theme;$('saved-quota').value=s.quota_mib;document.documentElement.classList.toggle('dark',s.theme==='dark'||(s.theme==='system'&&matchMedia('(prefers-color-scheme: dark)').matches));}
async function refreshRoles(a){const roles=await a.roles();const select=$('new-role');for(const o of Array.from(select.options)){if(o.value.startsWith('Custom:'))o.remove();}for(const role of roles){const o=document.createElement('option');o.value=role.name;o.textContent=role.name;select.append(o);}$('roles').textContent=roles.map(r=>r.name+' · '+[r.can_read?'Read':'',r.can_upload?'Upload':'',r.can_share?'Share':''].filter(Boolean).join(', ')).join('\n');}
async function refreshUsers(a){
 const users=await a.users();const panel=$('users');panel.replaceChildren();
 for(const u of users){const row=document.createElement('div');row.className='account';const name=document.createElement('span');name.textContent=u.name+' · '+u.role+(u.active?'':' · Suspended');row.append(name);
 for(const op of (u.role==='Owner'?['revoke']:['revoke',u.active?'suspend':'enable'])){const b=document.createElement('button');b.textContent=op;b.onclick=async()=>{await action(()=>a.account_action(u.name,op));await refreshUsers(a);};row.append(b);}panel.append(row);}
}
async function refreshInvites(a){const rows=await a.invitations();$('invite-list').replaceChildren(...rows.map(r=>{const div=document.createElement('div'),b=document.createElement('button');div.textContent=r.name+' · '+r.role+' · expires '+new Date(r.expires*1000).toLocaleString()+' ';b.textContent='Revoke';b.onclick=async()=>{await action(()=>a.cancel_invite(r.id));$('invite-token').textContent='';await refreshInvites(a);};div.append(b);return div;}));}
window.addEventListener('DOMContentLoaded',()=>{const a=desktopAPI;selectView('overview');
 const domain=$('domain');
 const status=document.createElement('p');status.id='domain-status';status.setAttribute('role','status');
 const local=document.createElement('button');local.id='local-only';local.type='button';local.textContent='Stop and return to Local Only';local.disabled=true;
 const guide=document.createElement('p');guide.textContent='Token setup: use Storage → Refresh storage usage to find the private directory. Save cloudflare.token there using the current OS account only (0600 on Unix; restricted Windows ACL). Never paste the token here. Validate configuration before approving a tunnel.';
 domain.append(guide,status,local);
 local.onclick=()=>{$('public-approval').checked=false;$('reconnect').checked=false;return action(()=>a.stop());};

 const showScanner=r=>{$('scan-required').checked=!!r.required;$('scan-status').textContent=(r.required?'Required':'Disabled')+' · '+(r.available?'ClamAV executable found; signatures not verified':'ClamAV executable not found');};
 a.scanner_status().then(showScanner).catch(()=>{});
 $('scan-refresh').onclick=()=>a.scanner_status().then(showScanner).catch(()=>{});
 $('scan-save').onclick=async()=>{const r=await action(()=>a.scanner_setting($('scan-required').checked));if(r.ok)showScanner(r);};
 a.settings().then(applySettings).catch(()=>{});
 $('invite-form').onsubmit=async e=>{e.preventDefault();$('invite-token').textContent='';const r=await action(()=>a.invite($('invite-name').value,$('invite-role').value,Number($('invite-hours').value)));if(r.ok){$('invite-token').textContent=r.token;e.target.reset();await refreshInvites(a);}};
 $('invite-clear').onclick=()=>{$('invite-token').textContent='';};
 $('invite-refresh').onclick=()=>refreshInvites(a).catch(()=>{});
 $('recovery-form').onsubmit=async e=>{e.preventDefault();$('recovery-result').textContent='';try{const r=await action(()=>a.recovery_codes($('recovery-name').value,$('recovery-password').value,$('recovery-totp').value));if(r.ok)$('recovery-result').textContent=r.codes.join('\n');}finally{e.target.reset();}};
 $('recovery-clear').onclick=()=>{$('recovery-result').textContent='';};
 refreshInvites(a).catch(()=>{});
 $('settings-form').onsubmit=async e=>{e.preventDefault();const r=await action(()=>a.save_settings(Number($('saved-port').value),$('saved-theme').value,Number($('saved-quota').value)));if(r.ok){applySettings(r.settings);$('message').textContent='Settings saved.';}};
 $('admin-begin').onclick=async()=>{const r=await action(()=>a.begin_admin());$('admin-key').textContent=r.key||'';};
 $('admin-form').onsubmit=async e=>{e.preventDefault();try{const r=await action(()=>a.finish_admin($('admin-name').value,$('admin-password').value,$('admin-confirm').value,$('admin-code').value));if(r.ok){e.target.reset();$('admin-key').textContent='';await refreshUsers(a);}}finally{$('admin-password').value='';$('admin-confirm').value='';$('admin-code').value='';}};
 $('new-account').onsubmit=async e=>{e.preventDefault();try{const r=await action(()=>a.create_member($('new-name').value,$('new-password').value,$('new-role').value));if(r.ok){e.target.reset();await refreshUsers(a);}}finally{$('new-password').value='';}};
 $('storage-check').onclick=async()=>{const r=await action(()=>a.storage());$('storage-result').textContent=r.error||('Private directory: '+r.path+'\nUsed bytes: '+r.used+'\nFree bytes: '+r.free+'\nLogical quota (MiB): '+r.quota_mib);};
 $('custom-role').onsubmit=async e=>{e.preventDefault();const r=await action(()=>a.save_role($('role-name').value,$('role-read').checked,$('role-upload').checked,$('role-share').checked));if(r.ok){e.target.reset();await refreshRoles(a);}};
 refreshRoles(a).catch(()=>{});
 $('backup-form').onsubmit=async e=>{e.preventDefault();try{const r=await action(()=>a.backup_data($('backup-password').value,$('backup-confirm').value));$('backup-result').textContent=r.message||r.error||(r.cancelled?'Cancelled':'Operation failed');}finally{e.target.reset();}};
 $('restore-form').onsubmit=async e=>{e.preventDefault();try{const r=await action(()=>a.restore_data($('restore-password').value,$('restore-approve').checked));$('backup-result').textContent=r.message||r.error||(r.cancelled?'Cancelled':'Operation failed');if(r.ok){$('invite-token').textContent='';$('recovery-result').textContent='';$('admin-key').textContent='';$('key').textContent='';applySettings(await a.settings());showScanner(await a.scanner_status());await refreshUsers(a);await refreshRoles(a);await refreshInvites(a);}}finally{e.target.reset();}};
 $('ssh-guide').onsubmit=async e=>{e.preventDefault();const r=await action(()=>a.ssh_guide($('ssh-host').value,$('ssh-user').value,Number($('ssh-port').value)));$('ssh-guide-result').textContent=r.error||('Published SSH service: '+r.route+'\n\nClient ~/.ssh/config (use the trusted absolute cloudflared path if needed):\n'+r.config+'\n\n'+r.ssh+'\n'+r.sftp+'\nNot connected or verified.');};
 $('ssh-check').onclick=async()=>{const r=await action(()=>a.ssh_status());$('ssh-result').textContent='SSH client: '+(r.ssh_client_present?'found':'not found')+'\nSFTP client: '+(r.sftp_client_present?'found':'not found')+'\nCloudflared: '+(r.cloudflared_present?'found':'not found');};
 for(const mode of ['quick','named']){$(mode+'-start').onclick=async()=>{if(!$('public-approval').checked){$('message').textContent='Approve public access first.';return;} $('public-approval').checked=false; await action(()=>a.start_tunnel(mode,Number($('port').value),$('domain-name').value,$('team').value,$('aud').value,true,$('reconnect').checked));};}
 setInterval(()=>a.status().then(show).catch(()=>{}),2000);
 $('refresh-users').onclick=()=>refreshUsers(a).catch(()=>{$('message').textContent='Cannot load accounts';});
 $('domain-form').onsubmit=async e=>{e.preventDefault();const r=await action(()=>a.domain_preview($('domain-name').value,$('team').value,$('aud').value,Number($('port').value)));$('domain-result').textContent=r.error||('Proposed public URL: '+r.public_url+'\nLocal origin: '+r.origin+'\nIssuer: '+r.issuer+'\nConfiguration only; remote connection not verified.');};action(()=>a.status());$('start').onclick=()=>action(()=>a.start(Number($('port').value)));$('stop').onclick=()=>action(()=>a.stop());$('open').onclick=()=>action(()=>a.open_site());$('begin').onclick=async()=>{const r=await action(()=>a.begin_setup());$('key').textContent=r.key||'';};$('create').onsubmit=async e=>{e.preventDefault();const r=await action(()=>a.finish_setup($('name').value,$('password').value,$('code').value,$('owner-confirm').value));$('password').value='';$('owner-confirm').value='';$('code').value='';if(r.ok)$('key').textContent='';};});

