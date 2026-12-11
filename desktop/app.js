'use strict';
const $=id=>document.getElementById(id);
function show(s){$('state').textContent=s.running?'Running':'Stopped';$('address').textContent=s.address;$('start').disabled=!s.owner||s.running;$('stop').disabled=!s.running;$('open').disabled=!s.running;$('setup').hidden=s.owner;$('port').disabled=s.running;}
async function action(fn){try{const r=await fn();$('message').textContent=r.error||'';show(await window.pywebview.api.status());return r;}catch(e){$('message').textContent='Operation failed. Check setup and dependencies.';return {};}}
async function refreshUsers(a){
 const users=await a.users();const panel=$('users');panel.replaceChildren();
 for(const u of users){const row=document.createElement('div');row.className='account';const name=document.createElement('span');name.textContent=u.name+' · '+u.role+(u.active?'':' · Suspended');row.append(name);
 for(const op of (u.role==='Owner'?['revoke']:['revoke',u.active?'suspend':'enable'])){const b=document.createElement('button');b.textContent=op;b.onclick=async()=>{await action(()=>a.account_action(u.name,op));await refreshUsers(a);};row.append(b);}panel.append(row);}
}
window.addEventListener('pywebviewready',()=>{const a=window.pywebview.api;
 $('new-account').onsubmit=async e=>{e.preventDefault();try{const r=await action(()=>a.create_member($('new-name').value,$('new-password').value,$('new-role').value));if(r.ok){e.target.reset();await refreshUsers(a);}}finally{$('new-password').value='';}};
 $('refresh-users').onclick=()=>refreshUsers(a).catch(()=>{$('message').textContent='Cannot load accounts';});
 $('domain-form').onsubmit=async e=>{e.preventDefault();const r=await action(()=>a.domain_preview($('domain-name').value,$('team').value,$('aud').value,Number($('port').value)));$('domain-result').textContent=r.error||('Proposed public URL: '+r.public_url+'\nLocal origin: '+r.origin+'\nIssuer: '+r.issuer+'\nNot connected. Public exposure disabled.');};action(()=>a.status());$('start').onclick=()=>action(()=>a.start(Number($('port').value)));$('stop').onclick=()=>action(()=>a.stop());$('open').onclick=()=>action(()=>a.open_site());$('begin').onclick=async()=>{const r=await action(()=>a.begin_setup());$('key').textContent=r.key||'';};$('create').onsubmit=async e=>{e.preventDefault();const r=await action(()=>a.finish_setup($('name').value,$('password').value,$('code').value));$('password').value='';$('code').value='';if(r.ok)$('key').textContent='';};});
$('theme').onclick=()=>document.documentElement.classList.toggle('dark');
