'use strict';
const $=id=>document.getElementById(id);let csrf='';
async function call(url,method='GET',body){const headers={};if(method!=='GET')headers['X-CSRF-Token']=csrf;if(body instanceof Blob){headers['Content-Type']='application/octet-stream';}else if(body&&!(body instanceof FormData)){headers['Content-Type']='application/json';body=JSON.stringify(body);}const r=await fetch(url,{method,headers,body,credentials:'same-origin'});if(!r.ok)throw new Error('Request unsuccessful ('+r.status+')');return r.json();}
async function refresh(){const s=await call('/api/session');csrf=s.csrf;$('login').hidden=!!s.user;$('account').hidden=!s.user;if(!s.user)return;$('identity').textContent=s.user.name+' · '+s.user.role;$('upload').hidden=!s.upload;$('pending-panel').hidden=!s.upload;if(s.upload)await pendingList();$('monitor').hidden=!s.audit;const files=s.read?await call('/api/files'):[];$('files').replaceChildren(...files.map(f=>{const li=document.createElement('li'),a=document.createElement('a');a.textContent=f.name;a.href='/uploads/files/'+encodeURIComponent(f.id);li.append(a);if(f.can_share){const form=document.createElement('form'),name=document.createElement('input'),allow=document.createElement('button'),deny=document.createElement('button');name.placeholder='Recipient username';name.required=true;name.maxLength=40;allow.textContent='Share';deny.textContent='Revoke';allow.type=deny.type='submit';form.append(name,allow,deny);form.onsubmit=e=>{e.preventDefault();run(async()=>{await call('/api/files/'+encodeURIComponent(f.id)+'/share','POST',{name:name.value,allow:e.submitter===allow});name.value='';$('message').textContent='File access updated.';});};li.append(form);}if(f.can_delete){const b=document.createElement('button');b.textContent='Delete';b.onclick=()=>{if(window.confirm('Delete this file and revoke all sharing?'))run(async()=>{await call('/api/files/'+encodeURIComponent(f.id),'DELETE');await refresh();});};li.append(b);}return li;}));await call('/heartbeat','POST',{});}
async function uploadSelected(form){
 const file=form.elements.file.files[0];if(!file)return;
 if(file.size<=10*1024*1024){await call('/api/upload','POST',new FormData(form));return;}
 if(file.size>64*1024*1024)throw new Error('Maximum resumable file size is 64 MiB');
 if(!window.crypto.subtle)throw new Error('Resumable upload requires a secure browser context');
 $('progress').textContent='Checking file…';
 const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await file.arrayBuffer()))).map(n=>n.toString(16).padStart(2,'0')).join('');
 const pending=await call('/api/uploads','POST',{name:file.name,size:file.size,fingerprint:hash});
 let offset=pending.received;
 while(offset<file.size){
  const next=await call('/api/uploads/'+pending.id+'/'+offset,'PUT',file.slice(offset,offset+1024*1024));
  if(next.received<=offset||next.received>file.size)throw new Error('Invalid upload offset');
  offset=next.received;$('progress').textContent=Math.floor(offset/file.size*100)+'% uploaded';
 }
 await call('/api/uploads/'+pending.id+'/finish','POST',{});
 $('progress').textContent='Upload complete';
}
async function pendingList(){
 const list=$('pending-uploads');
 const rows=await call('/api/uploads');
 list.replaceChildren(...rows.map(u=>{const li=document.createElement('li'),b=document.createElement('button');li.textContent=u.name+' · '+Math.floor(u.received/u.size*100)+'% ';b.textContent='Cancel';b.onclick=()=>run(async()=>{await call('/api/uploads/'+u.id,'DELETE');await pendingList();});li.append(b);return li;}));
}
async function run(fn){try{$('message').textContent='';await fn();}catch(e){$('message').textContent=e.message;}}
$('invite-redeem').onsubmit=e=>{e.preventDefault();run(async()=>{try{if($('invite-password').value!==$('invite-confirm').value)throw new Error('Passwords do not match');await call('/api/invitations/redeem','POST',{token:$('invite-code').value,password:$('invite-password').value});$('message').textContent='Account created. Sign in with your invited username.';}finally{e.target.reset();}});};
$('loginform').onsubmit=e=>{e.preventDefault();run(async()=>{try{await call('/api/login','POST',{name:$('name').value,password:$('password').value,code:$('code').value});await refresh();}finally{$('password').value='';$('code').value='';}});};$('logout').onclick=()=>run(async()=>{await call('/api/logout','POST',{});await refresh();});$('upload').onsubmit=e=>{e.preventDefault();run(async()=>{const form=e.target,button=form.querySelector('button');button.disabled=true;try{await uploadSelected(form);form.reset();await refresh();}finally{button.disabled=false;}});};$('refresh-pending').onclick=()=>run(pendingList);$('refresh').onclick=()=>run(async()=>{$('visitors').replaceChildren(...(await call('/visitors')).map(v=>{const li=document.createElement('li');li.textContent=v.name+' · '+(v.online?'Online':'Offline');return li;}));});run(refresh);setInterval(()=>{if(!$('account').hidden)run(()=>call('/heartbeat','POST',{}));},15000);
