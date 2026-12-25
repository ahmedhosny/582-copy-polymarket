'use strict';
const get=id=>document.getElementById(id), select=s=>document.querySelector(s);
const source='https://raw.githubusercontent.com/ahmedhosny/582-copy-polymarket/feed/report.bin';
const subtle=crypto.subtle;
const deviceLink=location.hash.slice(1);
if(deviceLink)history.replaceState(null,'',location.pathname);
const onboard='https://github.com/ahmedhosny/scratchpad/blob/trl-582/TRL-582-wallets/dashboard/START.md';
function needLink(){
 if(!deviceLink){
  const a=document.createElement('a');a.href=onboard;a.textContent='Get your private setup link on GitHub';
  get('error').replaceChildren(a);
  get('password').disabled=true;get('unlock').hidden=true;
 }
}
let key=null, last='',url='',busy=false;
async function storage(value){
 const db=await new Promise((resolve,reject)=>{
  const req=indexedDB.open('pm582-dashboard-v1',1);
  req.onupgradeneeded=()=>req.result.createObjectStore('keys');
  req.onerror=()=>reject(req.error);req.onsuccess=()=>resolve(req.result);
 });
 try{return await new Promise((resolve,reject)=>{
  const tx=db.transaction('keys','readwrite'),s=tx.objectStore('keys');
  const req=value===undefined?s.get('device'):value===null?s.delete('device'):s.put(value,'device');
  tx.oncomplete=()=>resolve(req.result);tx.onabort=()=>reject(tx.error);
 })}finally{db.close()}
}
async function decrypt(bytes,pass,stored){
 const size=new DataView(bytes.buffer).getUint32(28);
 if(size<1000||size>4096)throw Error('format');
 if(!stored){
  const base=await subtle.importKey('raw',new TextEncoder().encode(deviceLink),'PBKDF2',false,['deriveKey']);
  const wrap=await subtle.deriveKey({name:'PBKDF2',salt:bytes.slice(0,16),iterations:1000000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
  const privateBytes=await subtle.decrypt({name:'AES-GCM',iv:bytes.slice(16,28)},wrap,bytes.slice(32,32+size));
  stored=await subtle.importKey('pkcs8',privateBytes,{name:'RSA-OAEP',hash:'SHA-256'},false,['unwrapKey']);
 }
 const start=32+size;
 const aes=await subtle.unwrapKey('raw',bytes.slice(start,start+384),stored,{name:'RSA-OAEP'},{name:'AES-GCM'},false,['decrypt']);
 const plain=await subtle.decrypt({name:'AES-GCM',iv:bytes.slice(start+384,start+396)},aes,bytes.slice(start+396));
 const blob=await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).blob();
 return [stored,new Blob([blob],{type:'text/html'})];
}
async function load(pass,manual=true){
 if(busy)return;
 busy=true;get('unlock').disabled=true;get('error').textContent='';
 const status=get('status');status.textContent='Checking for updates…';
 let downloaded=false;
 try{
  const r=await fetch(source+'?v='+Date.now(),{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'});
  if(!r.ok)throw Error('fetch');
  const bytes=new Uint8Array(await r.arrayBuffer());downloaded=true;
  const id=bytes.slice(-16).join('.');
  if(last!==id){
   const [k,blob]=await decrypt(bytes,pass,pass?null:key);
   key=k;last=id;
   get('password').value='';
   const old=url;url=URL.createObjectURL(blob);select('iframe').src=url;
   if(old)URL.revokeObjectURL(old);
   select('main').hidden=true;select('section').hidden=false;
  }
  status.textContent='Checks every 15 min · '+new Date().toLocaleTimeString([],{hour:'numeric',minute:'2-digit'});
  if(pass&&get('remember').checked){
   try{await storage(key)}catch{status.textContent='Device storage unavailable'}
  }
 }catch{
  status.textContent='Update failed · showing previous data';
  get('error').textContent=downloaded?'Unable to unlock. Check your private link and try again.':'Snapshot unavailable. Please try again shortly.';
  if(!last){key=null;needLink()}
 }finally{busy=false;get('unlock').disabled=false}
}
select('form').onsubmit=e=>{e.preventDefault();load(true)};
get('refresh').onclick=()=>load('');
get('lock').onclick=async()=>{try{await storage(null)}catch{alert('Clear site data in this browser to forget the saved key.')}location.reload()};
storage().then(k=>{if(k&&!key&&!busy){key=k;load('')}else if(!k)needLink()}).catch(needLink);
setInterval(()=>{if(key&&!document.hidden)load('',false)},900000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&key)load('',false)});
