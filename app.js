'use strict';
const $=i=>document.getElementById(i),E=new TextEncoder,D=new TextDecoder,S=crypto.subtle,LS=localStorage;
const rnd=n=>crypto.getRandomValues(new Uint8Array(n)),hex=n=>[...rnd(n)].map(b=>b.toString(16).padStart(2,'0')).join('');
const b64=b=>{const u=new Uint8Array(b);let s='';for(let i=0;i<u.length;i+=8192)s+=String.fromCharCode(...u.subarray(i,i+8192));return btoa(s)},ub=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const IT=600000,N=v=>Math.max(0,Number(v)||0),T=(v,n=500)=>String(v??'').slice(0,n);
const esc=s=>T(s,2000).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const rub=n=>{n=Math.round(n)||0;return(n<0?'−':'')+Math.abs(n).toLocaleString('ru-RU')+' ₽'};
const today=()=>{const d=new Date();return new Date(d-d.getTimezoneOffset()*6e4).toISOString().slice(0,10)};
const users=()=>JSON.parse(LS.mc2_users||'{}');
let dek,uid,data,sec,editing=null,saveQ=Promise.resolve(),ghT,ghN=0,lastAct=Date.now();

/* ---- шифрование: пароль -> PBKDF2 -> ключ-обёртка; случайный ключ данных (AES-256-GCM) хранится только в обёрнутом виде ---- */
const kek=async(pw,salt,it)=>S.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:it},await S.importKey('raw',E.encode(pw),'PBKDF2',false,['deriveKey']),{name:'AES-GCM',length:256},false,['wrapKey','unwrapKey']);
const wrapP=(iv,id)=>({name:'AES-GCM',iv,additionalData:E.encode(id)});
const unwrap=(u,id,k,ext)=>S.unwrapKey('raw',ub(u.w),k,wrapP(ub(u.iv),id),'AES-GCM',ext,['encrypt','decrypt']);
const seal=async(obj,aad)=>{const iv=rnd(12);return{iv:b64(iv),ct:b64(await S.encrypt({name:'AES-GCM',iv,additionalData:E.encode(aad)},dek,E.encode(JSON.stringify(obj))))}};
const unseal=async(p,aad,k=dek)=>JSON.parse(D.decode(await S.decrypt({name:'AES-GCM',iv:ub(p.iv),additionalData:E.encode(aad)},k,ub(p.ct))));

/* ---- очистка данных (защита от битых и подменённых файлов) ---- */
const KINDS=['Холодильник','Кондиционер','Электроника','Другое'];
const co=o=>({id:T(o.id,40).replace(/[^\w-]/g,'')||hex(8),date:/^\d{4}-\d\d-\d\d$/.test(o.date)?o.date:today(),kind:KINDS.includes(o.kind)?o.kind:'Другое',status:o.status==='refusal'?'refusal':'repair',amount:N(o.amount),parts:N(o.parts),taxi:N(o.taxi),other:N(o.other),client:T(o.client,120),note:T(o.note,1000),ts:N(o.ts)||Date.now()});
const cs=s=>({share:Math.min(100,N(s?.share??50)),taxi:N(s?.taxi??1000),deductParts:s?.deductParts!==false,lock:[0,1,5,15].includes(+s?.lock)?+s.lock:5});
const cd=d=>({orders:(Array.isArray(d?.orders)?d.orders:[]).map(co),settings:cs(d?.settings),events:(Array.isArray(d?.events)?d.events:[]).slice(-200).map(e=>({t:N(e.t),m:T(e.m,120)}))});
const hs=s=>{let h=0;for(let i=0;i<s.length;i++)h=Math.imul(31,h)+s.charCodeAt(i)|0;return h},sig=()=>hs(JSON.stringify([data.orders,data.settings,users()[uid]?.w]));
const ev=m=>{data.events=[...data.events,{t:Date.now(),m}].slice(-200)};
const persist=()=>saveQ=saveQ.then(async()=>{if(!dek)return;LS['mc2_d_'+uid]=JSON.stringify(await seal(data,uid+'d'));LS['mc2_s_'+uid]=JSON.stringify(await seal(sec,uid+'s'));if(sec.gh.auto&&sec.gh.token&&sig()!==sec.gh.sent){clearTimeout(ghT);ghT=setTimeout(()=>ghPush(true),5e3*2**Math.min(ghN,6))}}).catch(e=>toast('Ошибка сохранения: '+(e.message||e)));

/* ---- вход, регистрация ---- */
const err=m=>{$('err').textContent=m||''},msg=m=>dek?toast(m):err(m);
const fail=()=>{const f=JSON.parse(LS.mc2_f||'{}');f.n=(f.n||0)+1;if(f.n>=5)f.until=Date.now()+Math.min(900,30*2**(f.n-5))*1e3;LS.mc2_f=JSON.stringify(f)};
async function enter(id,k){dek=k;uid=id;try{const d=LS['mc2_d_'+id],s=LS['mc2_s_'+id];data=cd(d?await unseal(JSON.parse(d),id+'d'):{});sec=s?await unseal(JSON.parse(s),id+'s'):{}}catch{dek=null;throw'Данные повреждены или изменены'}
 sec.gh=Object.assign({repo:'',branch:'main',token:'',auto:false,last:'',sent:0},sec.gh);lastAct=Date.now();ev('Вход');document.querySelectorAll('#auth form').forEach(f=>f.reset());await persist();showApp()}
async function login(name,pw){const f=JSON.parse(LS.mc2_f||'{}');if(f.until>Date.now())throw'Слишком много попыток. Подождите '+Math.ceil((f.until-Date.now())/1e3)+' с';
 const e=Object.entries(users()).find(([,u])=>u.name.toLowerCase()===name.trim().toLowerCase());let k;
 try{if(!e)throw 0;k=await unwrap(e[1],e[0],await kek(pw,ub(e[1].salt),e[1].it),false)}catch{fail();throw'Неверный логин или пароль'}
 LS.removeItem('mc2_f');await enter(e[0],k)}
async function register(n,p,p2){if(!/^\S{3,24}$/.test(n))throw'Логин: 3–24 символа без пробелов';if(p.length<8)throw'Пароль: минимум 8 символов';if(p!==p2)throw'Пароли не совпадают';
 const us=users();if(Object.values(us).some(u=>u.name.toLowerCase()===n.toLowerCase()))throw'Такой логин уже есть';
 const first=!Object.keys(us).length,id=hex(16),salt=rnd(16),iv=rnd(12),k=await kek(p,salt,IT),dk=await S.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']);
 us[id]={name:n,salt:b64(salt),iv:b64(iv),w:b64(await S.wrapKey('raw',dk,k,wrapP(iv,id))),it:IT};LS.mc2_users=JSON.stringify(us);
 await enter(id,await unwrap(us[id],id,k,false));
 if(first&&(LS.masterOrders_v1||LS.masterSettings_v1)){try{data.orders=cd({orders:JSON.parse(LS.masterOrders_v1||'[]')}).orders;data.settings=cs(JSON.parse(LS.masterSettings_v1||'null'));ev('Перенесены старые данные');await persist();const ck=await unseal(JSON.parse(LS['mc2_d_'+uid]),uid+'d');if(ck.orders.length===data.orders.length){LS.removeItem('masterOrders_v1');LS.removeItem('masterSettings_v1');toast('Старые заказы перенесены и зашифрованы')}fill();resetForm();render()}catch{}}}
function importPkg(p){if(!(p&&p.app==='master-calc'&&p.v===2&&/^[0-9a-f]{32}$/.test(p.id)&&p.name&&p.salt&&p.iv&&p.w&&p.it>=1e5&&p.d))throw'Это не файл копии Мастера';
 const us=users();if(Object.entries(us).some(([i,u])=>i!==p.id&&u.name.toLowerCase()===String(p.name).toLowerCase()))throw'Этот логин занят другим аккаунтом на устройстве';
 if(us[p.id]&&!confirm('Такой аккаунт уже есть. Заменить его данными из копии?'))return;
 us[p.id]={name:T(p.name,24),salt:p.salt,iv:p.iv,w:p.w,it:Math.min(+p.it,2e6)};LS['mc2_d_'+p.id]=JSON.stringify(p.d);LS.mc2_users=JSON.stringify(us);tabAuth('fIn');toast('Копия импортирована. Войдите с её паролем')}
const run=fn=>async e=>{e.preventDefault();if(!dek)err();const b=e.target.querySelector('button.pri');b.disabled=true;b.textContent='…';try{await fn(e.target)}catch(x){msg(typeof x==='string'?x:'Ошибка: '+(x.message||x))}b.disabled=false;b.textContent=b.dataset.t};
$('fIn').onsubmit=run(f=>login(f.l.value,f.p.value));$('fUp').onsubmit=run(f=>register(f.l.value.trim(),f.p.value,f.p2.value));
$('rfb').onclick=()=>$('rf').click();$('rf').onchange=async e=>{try{importPkg(JSON.parse(await e.target.files[0].text()))}catch(x){err(typeof x==='string'?x:'Не удалось прочитать файл')}e.target.value=''};
const AF=['fIn','fUp','fRs'];function tabAuth(a){AF.forEach(f=>$(f).hidden=f!==a);document.querySelectorAll('.seg button').forEach(b=>b.classList.toggle('on',b.dataset.a===a));err()}
document.querySelectorAll('.seg button').forEach(b=>b.onclick=()=>tabAuth(b.dataset.a));

/* ---- автоблокировка ---- */
function lock(){if(!dek)return;ev('Блокировка');persist().then(()=>{dek=data=sec=uid=null;editing=null;clearTimeout(ghT);['metrics','breakdown','orders','evs','csvView'].forEach(i=>$(i).innerHTML='');$('orderForm').reset();$('app').hidden=true;$('auth').hidden=false;tabAuth('fIn')})}
const chk=()=>{if(dek&&data.settings.lock&&Date.now()-lastAct>data.settings.lock*6e4)lock()};
['pointerdown','keydown','scroll','touchstart'].forEach(t=>addEventListener(t,()=>lastAct=Date.now(),{passive:true,capture:true}));
setInterval(chk,5e3);document.addEventListener('visibilitychange',()=>{if(!document.hidden)chk()});addEventListener('pageshow',chk);
$('lockNow').onclick=lock;

/* ---- расчёт и экран ---- */
const calc=o=>{const s=data.settings,base=s.deductParts?Math.max(0,o.amount-o.parts):o.amount,share=base*s.share/100;return{...o,share,net:share-o.taxi-o.other}};
const sum=(a,k)=>a.reduce((t,o)=>t+o[k],0);
function filt(){const p=$('period').value,now=Date.now(),n=new Date();return data.orders.filter(o=>{const d=new Date(o.date+'T12:00:00');if(p==='all')return true;if(p==='month')return d.getMonth()===n.getMonth()&&d.getFullYear()===n.getFullYear();return now-d<=p*864e5&&d-now<=864e5})}
function render(){if(!data)return;const a=filt().map(calc),rp=a.filter(o=>o.status==='repair').length,rf=a.length-rp,net=sum(a,'net'),av=k=>rub(a.length?sum(a,k)/a.length:0);
 $('metrics').innerHTML=[['Заказы',a.length],['Ремонты',rp],['Отказы',rf],['Доля отказов',a.length?(rf/a.length*100).toFixed(1)+'%':'0%'],['Твоя доля',rub(sum(a,'share'))],['Такси',rub(sum(a,'taxi'))],['Запчасти',rub(sum(a,'parts'))],['Прочие расходы',rub(sum(a,'other'))]].map(x=>`<div class="metric"><small>${x[0]}</small><strong>${x[1]}</strong></div>`).join('')+`<div class="metric hot wide"><small>Остаток после расходов</small><strong class="${net<0?'neg':''}">${rub(net)}</strong></div>`;
 $('breakdown').innerHTML=[['Выручка клиентов',rub(sum(a,'amount'))],['Средняя доля с заказа',av('share')],['Средний остаток на выезд',av('net')]].map(x=>`<div class="line"><span>${x[0]}</span><b>${x[1]}</b></div>`).join('');
 const q=$('search').value.toLowerCase(),sh=[...data.orders].sort((x,y)=>y.date.localeCompare(x.date)||y.ts-x.ts).filter(o=>(o.client+' '+o.note+' '+o.kind).toLowerCase().includes(q));
 $('orders').innerHTML=sh.length?sh.map(o=>{const c=calc(o);return`<div class="order"><div class="ot"><div><b>${esc(o.kind)}: ${rub(o.amount)}</b><div class="meta">${esc(o.date)}, ${esc(o.client||'без имени')}</div></div><span class="pill">${o.status==='repair'?'Ремонт':'Отказ / диагностика'}</span></div><div class="meta">Доля: ${rub(c.share)}; такси: ${rub(o.taxi)}; запчасти: ${rub(o.parts)}; итог: <b class="${c.net<0?'neg':''}">${rub(c.net)}</b><br>${esc(o.note)}</div><div class="ob"><button data-e="${o.id}">Изменить</button><button class="dng" data-d="${o.id}">Удалить</button></div></div>`}).join(''):'<div class="empty">Заказов пока нет. Добавьте первый на вкладке «Заказ».</div>';
 $('evs').innerHTML=[...data.events].reverse().slice(0,30).map(e=>`<div class="line"><span>${esc(e.m)}</span><span class="sub">${new Date(e.t).toLocaleString('ru-RU')}</span></div>`).join('')}
const TABS=['stats','add','list','settings'];
function tab(t){document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.tab===t));TABS.forEach(x=>$(x).hidden=x!==t);if(t==='add'&&!editing)$('date').value=today();scrollTo(0,0);render()}
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>tab(b.dataset.tab));$('period').onchange=render;$('search').oninput=render;
function resetForm(){editing=null;$('orderForm').reset();$('date').value=today();$('taxi').value=data.settings.taxi;$('parts').value=0;$('other').value=0;$('formTitle').textContent='Добавить заказ';$('saveBtn').textContent='Сохранить заказ'}
function fill(){const s=data.settings,g=sec.gh;$('share').value=s.share;$('defaultTaxi').value=s.taxi;$('deductParts').checked=s.deductParts;$('lockMin').value=s.lock;$('ghRepo').value=g.repo;$('ghBranch').value=g.branch;$('ghAuto').checked=!!g.auto;$('ghToken').placeholder=g.token?'Токен сохранён':'github_pat_…';$('ghLast').textContent=g.last||'Копия ещё не делалась'}
function showApp(){$('auth').hidden=true;$('app').hidden=false;$('who').textContent=users()[uid].name;resetForm();fill();tab('stats')}
$('clearForm').onclick=resetForm;
$('orderForm').onsubmit=e=>{e.preventDefault();const old=data.orders.find(x=>x.id===editing),o=co({id:editing||hex(8),ts:old?.ts,date:$('date').value,kind:$('kind').value,status:$('status').value,amount:$('amount').value,parts:$('parts').value,taxi:$('taxi').value,other:$('other').value,client:$('client').value.trim(),note:$('note').value.trim()});
 data.orders=editing?data.orders.map(x=>x.id===editing?o:x):[...data.orders,o];ev((editing?'Изменён':'Добавлен')+' заказ');persist();resetForm();tab('list')};
$('orders').onclick=e=>{const b=e.target.closest('button');if(!b)return;const id=b.dataset.e||b.dataset.d,o=data.orders.find(x=>x.id===id);if(!o)return;
 if(b.dataset.d){if(confirm('Удалить этот заказ?')){data.orders=data.orders.filter(x=>x!==o);ev('Удалён заказ');persist();render()}}
 else{editing=id;['date','kind','status','amount','parts','taxi','other','client','note'].forEach(k=>$(k).value=o[k]);$('formTitle').textContent='Изменить заказ';$('saveBtn').textContent='Сохранить изменения';tab('add')}};
$('saveSettings').onclick=()=>{data.settings=cs({share:$('share').value,taxi:$('defaultTaxi').value,deductParts:$('deductParts').checked,lock:$('lockMin').value});if(!editing)$('taxi').value=data.settings.taxi;ev('Изменены настройки');persist();render();toast('Настройки сохранены')};
$('delAll').onclick=()=>{if(confirm('Удалить ВСЕ заказы? Сначала сделайте копию.')){data.orders=[];ev('Удалены все заказы');persist();render()}};
$('fPw').onsubmit=run(async f=>{const us=users(),u=us[uid];if(f.n.value.length<8)throw'Новый пароль: минимум 8 символов';let dk;try{dk=await unwrap(u,uid,await kek(f.o.value,ub(u.salt),u.it),true)}catch{throw'Старый пароль неверный'}
 const salt=rnd(16),iv=rnd(12);u.w=b64(await S.wrapKey('raw',dk,await kek(f.n.value,salt,IT),wrapP(iv,uid)));u.salt=b64(salt);u.iv=b64(iv);u.it=IT;LS.mc2_users=JSON.stringify(us);ev('Смена пароля');await persist();f.reset();toast('Пароль изменён')});

/* ---- копии ---- */
const dl=(n,s,t)=>{const a=document.createElement('a'),u=URL.createObjectURL(new Blob([s],{type:t}));a.href=u;a.download=n;a.click();setTimeout(()=>URL.revokeObjectURL(u),2e3)};
const pkg=async()=>{const u=users()[uid];return{app:'master-calc',v:2,id:uid,name:u.name,salt:u.salt,iv:u.iv,w:u.w,it:u.it,d:await seal(data,uid+'d')}};
async function restoreData(p){const d=Array.isArray(p?.orders)?cd(p):p?.id===uid&&p.d?cd(await unseal(p.d,uid+'d')):null;if(!d)throw'Копия другого аккаунта: импортируйте её на экране входа';
 if(!confirm(`Заменить текущие данные (${data.orders.length} заказов) копией (${d.orders.length})?`))return;data.orders=d.orders;data.settings=d.settings;ev('Восстановление из копии');await persist();fill();resetForm();render();toast('Данные восстановлены')}
$('backup').onclick=async()=>{ev('Скачана копия');dl('master-'+users()[uid].name+'.json',JSON.stringify(await pkg()),'application/json');persist()};
$('rfb2').onclick=()=>$('rf2').click();$('rf2').onchange=async e=>{try{await restoreData(JSON.parse(await e.target.files[0].text()))}catch(x){toast(typeof x==='string'?x:'Не удалось прочитать файл')}e.target.value=''};
/* ---- выгрузки: Excel (открытый файл .xlsx) и зашифрованная выгрузка ---- */
const crcT=(()=>{const t=[];for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t[n]=c>>>0}return t})();
const crc=u=>{let c=-1;for(const b of u)c=crcT[(c^b)&255]^(c>>>8);return(c^-1)>>>0};
function zip(files){const parts=[],cd=[],ks=Object.keys(files);let off=0;
 for(const n of ks){const nb=E.encode(n),db=E.encode(files[n]),c=crc(db),h=new DataView(new ArrayBuffer(30));
  h.setUint32(0,0x04034b50,true);h.setUint16(4,20,true);h.setUint16(6,0x800,true);h.setUint16(12,0x21,true);h.setUint32(14,c,true);h.setUint32(18,db.length,true);h.setUint32(22,db.length,true);h.setUint16(26,nb.length,true);parts.push(h.buffer,nb,db);
  const g=new DataView(new ArrayBuffer(46));g.setUint32(0,0x02014b50,true);g.setUint16(4,20,true);g.setUint16(6,20,true);g.setUint16(8,0x800,true);g.setUint16(14,0x21,true);g.setUint32(16,c,true);g.setUint32(20,db.length,true);g.setUint32(24,db.length,true);g.setUint16(28,nb.length,true);g.setUint32(42,off,true);cd.push(g.buffer,nb);off+=30+nb.length+db.length}
 const cl=cd.reduce((t,x)=>t+x.byteLength,0),e=new DataView(new ArrayBuffer(22));e.setUint32(0,0x06054b50,true);e.setUint16(8,ks.length,true);e.setUint16(10,ks.length,true);e.setUint32(12,cl,true);e.setUint32(16,off,true);
 return new Blob([...parts,...cd,e.buffer])}
const rowsOf=()=>[['Дата','Направление','Статус','Сумма','Запчасти','Такси','Другие расходы','Доля мастера','Остаток','Клиент','Заметка'],...[...data.orders].sort((x,y)=>x.date.localeCompare(y.date)||x.ts-y.ts).map(o=>{const c=calc(o);return[o.date,o.kind,o.status==='repair'?'Ремонт':'Отказ',o.amount,o.parts,o.taxi,o.other,+c.share.toFixed(2),+c.net.toFixed(2),o.client,o.note]})];
const X=s=>String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g,'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
$('xlsx').onclick=()=>{const sh=rowsOf().map((r,i)=>`<row r="${i+1}">`+r.map((v,j)=>{const ref=String.fromCharCode(65+j)+(i+1);return typeof v==='number'?`<c r="${ref}"><v>${v}</v></c>`:`<c r="${ref}" t="inlineStr"><is><t xml:space="preserve">${X(v)}</t></is></c>`}).join('')+'</row>').join('');
 const H='<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',M='http://schemas.openxmlformats.org/',R=M+'officeDocument/2006/relationships';
 dl('orders.xlsx',zip({'[Content_Types].xml':H+`<Types xmlns="${M}package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`,
  '_rels/.rels':H+`<Relationships xmlns="${M}package/2006/relationships"><Relationship Id="rId1" Type="${R}/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
  'xl/workbook.xml':H+`<workbook xmlns="${M}spreadsheetml/2006/main" xmlns:r="${R}"><sheets><sheet name="Заказы" sheetId="1" r:id="rId1"/></sheets></workbook>`,
  'xl/_rels/workbook.xml.rels':H+`<Relationships xmlns="${M}package/2006/relationships"><Relationship Id="rId1" Type="${R}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`,
  'xl/worksheets/sheet1.xml':H+`<worksheet xmlns="${M}spreadsheetml/2006/main"><sheetData>${sh}</sheetData></worksheet>`}),'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');ev('Выгрузка в Excel');persist();toast('Excel-файл скачан без шифрования')};
$('csv').onclick=async()=>{dl('orders-encrypted.enc',JSON.stringify({app:'master-calc',v:2,kind:'export',id:uid,d:await seal({rows:rowsOf()},uid+'x')}),'application/octet-stream');ev('Зашифрованная выгрузка');persist();toast('Выгрузка скачана в зашифрованном виде')};
$('csvOpen').onclick=()=>$('csvF').click();
$('csvF').onchange=async e=>{try{const p=JSON.parse(await e.target.files[0].text());if(p?.kind!=='export'||p.id!==uid)throw 0;const r=(await unseal(p.d,uid+'x')).rows;$('csvView').innerHTML='<div class="panel" style="overflow-x:auto"><div class="st"><h2>Выгрузка</h2><button id="csvX">Закрыть</button></div><table>'+r.map((x,i)=>'<tr>'+x.map(c=>`<${i?'td':'th'}>${esc(c)}</${i?'td':'th'}>`).join('')+'</tr>').join('')+'</table></div>';$('csvX').onclick=()=>$('csvView').innerHTML=''}catch{toast('Не удалось расшифровать: нужен файл из этого аккаунта')}e.target.value=''};
const ghReq=(g,m,p,acc,b)=>fetch('https://api.github.com/repos/'+g.repo+p,{method:m,headers:{Authorization:'Bearer '+g.token,Accept:acc||'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'},body:b&&JSON.stringify(b)});
const ghPath=()=>'backups/'+encodeURIComponent(users()[uid].name)+'.json';
async function ghPush(quiet){const g=sec?.gh;if(!dek||!g?.repo||!g.token)return quiet||toast('Укажите репозиторий и токен');
 if(quiet&&sig()===g.sent)return;const s0=sig();
 try{const rp=await ghReq(g,'GET','');if(!rp.ok)throw'репозиторий недоступен ('+rp.status+')';if(!(await rp.json()).private)throw'репозиторий публичный, нужен приватный';
  const p='/contents/'+ghPath(),r=await ghReq(g,'GET',p+'?ref='+encodeURIComponent(g.branch));let sha;if(r.ok)sha=(await r.json()).sha;else if(r.status!==404)throw'ошибка '+r.status;
  const b={message:'backup '+new Date().toISOString(),content:b64(E.encode(JSON.stringify(await pkg()))),branch:g.branch};if(sha)b.sha=sha;
  const w=await ghReq(g,'PUT',p,0,b);if(!w.ok)throw'запись не удалась ('+w.status+')';g.last='Копия сохранена: '+new Date().toLocaleString('ru-RU');ev('Копия на GitHub');g.sent=s0;ghN=0}catch(e){ghN++;g.last='Ошибка копии: '+(e.message||e)}
 persist();$('ghLast').textContent=g.last}
$('ghSave').onclick=()=>{const r=$('ghRepo').value.trim();if(r&&!/^[\w.-]+\/[\w.-]+$/.test(r))return toast('Репозиторий: владелец/название');const g=sec.gh;g.repo=r;g.branch=$('ghBranch').value.trim()||'main';g.auto=$('ghAuto').checked;if($('ghToken').value.trim())g.token=$('ghToken').value.trim();$('ghToken').value='';persist();fill();toast('Сохранено')};
$('ghNow').onclick=()=>ghPush();
$('ghPull').onclick=async()=>{try{const g=sec.gh;if(!g.repo||!g.token)throw'Укажите репозиторий и токен';const r=await ghReq(g,'GET','/contents/'+ghPath()+'?ref='+encodeURIComponent(g.branch),'application/vnd.github.raw+json');if(!r.ok)throw'GitHub: '+r.status;await restoreData(await r.json())}catch(e){toast(e.message||e)}};
$('fGh').onsubmit=run(async f=>{const g={repo:f.r.value.trim(),token:f.t.value.trim()},r=await ghReq(g,'GET','/contents/backups/'+encodeURIComponent(f.l.value.trim())+'.json','application/vnd.github.raw+json');if(!r.ok)throw'GitHub: '+r.status+'. Проверьте логин, репозиторий и токен';importPkg(await r.json())});

let tm;function toast(m){const t=$('toast');t.textContent=m;t.classList.add('on');clearTimeout(tm);tm=setTimeout(()=>t.classList.remove('on'),3e3)}
tabAuth(Object.keys(users()).length?'fIn':'fUp');
if(!S){err('Шифрование недоступно. Откройте приложение по HTTPS-адресу, а не из файла.');document.querySelectorAll('#auth button').forEach(b=>b.disabled=true)}
if('serviceWorker'in navigator&&location.protocol.startsWith('http'))addEventListener('load',()=>navigator.serviceWorker.register('./sw.js').catch(()=>{}));
