/* TripTogether: автономная учебная версия — без БД, Python и интернета.
   Данные сохраняются только в браузере (localStorage); это НЕ защищённая авторизация. */
(function(){
'use strict';
const $=(s,p=document)=>p.querySelector(s), $$=(s,p=document)=>Array.from(p.querySelectorAll(s));
const isProtected=document.body.classList.contains('protected-app');
const page=document.body.dataset.authPage||'';
let user=null, trip=null, sharedState={};
let avatarChoice='';
let uploadError='';

/* Browser-only prototype: no server, DB or network requests.
   Accounts, trips, codes and demo state exist ONLY in this browser.
   Do not use real passwords or sensitive information. */
const PREFIX='tt_offline_v1_';
function load(key,fallback){
  try {const value=localStorage.getItem(PREFIX+key);return value===null?fallback:JSON.parse(value)}
  catch(err){return fallback}
}
function save(key,value){
  try{localStorage.setItem(PREFIX+key,JSON.stringify(value))}
  catch(err){throw new Error('В браузере нет места для сохранения. Удалите часть старых данных или выберите другое изображение.')}
}
function makeID(){
  if(globalThis.crypto?.randomUUID)return crypto.randomUUID();
  return 'demo_'+Date.now().toString(36)+'_'+Math.random().toString(36).slice(2,10);
}
function inviteCode(trips){
  const abc='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  for(let tries=0;tries<50;tries++){
    const code=Array.from({length:8},()=>abc[Math.floor(Math.random()*abc.length)]).join('');
    if(!trips.some(t=>t.invite_code===code))return code;
  }
  return makeID().replace(/[^A-Z0-9]/gi,'').toUpperCase().slice(0,8).padEnd(8,'A');
}
async function passwordDigest(pwd,salt){
  const raw=new TextEncoder().encode(salt+':'+pwd);
  if(globalThis.crypto?.subtle?.digest){
    const hash=await crypto.subtle.digest('SHA-256',raw);
    return 'sha256:'+Array.from(new Uint8Array(hash),v=>v.toString(16).padStart(2,'0')).join('');
  }
  // Compatibility with browsers which do not expose WebCrypto to file:// pages.
  // NON-SECURE demo fallback; never use for actual authentication.
  let h=2166136261;
  for(let round=0;round<24000;round++){
    for(const n of raw){h=Math.imul(h^n,16777619)>>>0}
    h=Math.imul(h^(round&255),16777619)>>>0;
  }
  return 'demo:'+h.toString(16).padStart(8,'0');
}
function publicUser(u){
  if(!u)return null;
  const {passwordHash,salt,...safe}=u;
  return safe;
}
function currentUser(){
  const id=load('session',null);
  return publicUser(load('users',[]).find(u=>u.id===id));
}
function requireUser(){const u=currentUser();if(!u)throw new Error('Войдите в аккаунт');return u}
function memberOf(tripId,userId){return load('members',[]).some(m=>String(m.trip_id)===String(tripId)&&m.user_id===userId)}
const allowedStateKeys=new Set(['routeDays','favorites','votes','budgetTotal','tasks','notes','expenses','compromiseAccepted','repeatedTrips']);
async function api(url,data){
  // Preserve the same interface as the server version, but handle every route locally.
  // This method never calls fetch() or uses Python.
  const users=()=>load('users',[]), trips=()=>load('trips',[]), members=()=>load('members',[]);
  if(url==='/api/auth/me')return {user:currentUser()};
  if(url==='/api/auth/logout'){save('session',null);return {ok:true}}
  if(url==='/api/auth/register'){
    const name=String(data?.name||'').trim(),email=String(data?.email||'').trim().toLowerCase(),pwd=String(data?.password||''),av=String(data?.avatar||'');
    if(name.length<2||name.length>60)throw new Error('Имя должно содержать от 2 до 60 символов');
    if(email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))throw new Error('Введите корректную электронную почту');
    if(pwd.length<8||pwd.length>128||!/[A-Za-zА-Яа-яЁё]/.test(pwd)||!/\d/.test(pwd))throw new Error('Пароль: минимум 8 символов, буквы и цифры');
    if(av&&!av.startsWith('assets/')&&!/^data:image\/jpeg;base64,/.test(av))throw new Error('Неподдерживаемый аватар');
    const all=users();if(all.some(u=>u.email===email))throw new Error('Эта почта уже зарегистрирована в данном браузере');
    const salt=makeID(),user={id:makeID(),name,email,avatar:av,city:'',interests:[],travelStyle:'',budgetStyle:'',profileComplete:false,created_at:new Date().toISOString(),salt,passwordHash:await passwordDigest(pwd,salt)};
    save('users',[...all,user]);save('session',user.id);
    return {user:publicUser(user)};
  }
  if(url==='/api/auth/login'){
    const email=String(data?.email||'').trim().toLowerCase(),pwd=String(data?.password||'');
    const u=users().find(x=>x.email===email);
    if(!u||u.passwordHash!==await passwordDigest(pwd,u.salt))throw new Error('Неверная почта или пароль');
    save('session',u.id);return {user:publicUser(u)};
  }
  const user=requireUser();
  if(url==='/api/auth/password'){
    if(!user.profileComplete)throw new Error('Сначала завершите настройку профиля');
    const current=String(data?.currentPassword||''),next=String(data?.newPassword||''),confirm=String(data?.confirmPassword||'');
    if(!current||current.length>128)throw new Error('Введите текущий пароль');
    if(next.length<8||next.length>128||!/[A-Za-zА-Яа-яЁё]/.test(next)||!/\d/.test(next))throw new Error('Пароль: минимум 8 символов, буквы и цифры');
    if(next!==confirm)throw new Error('Новые пароли не совпадают');
    if(current===next)throw new Error('Новый пароль должен отличаться от текущего');
    const stored=users().find(u=>u.id===user.id);
    if(!stored||stored.passwordHash!==await passwordDigest(current,stored.salt))throw new Error('Неверный текущий пароль');
    const salt=makeID(),passwordHash=await passwordDigest(next,salt);
    const fresh=users(),record=fresh.find(u=>u.id===user.id);
    if(!record||record.passwordHash!==stored.passwordHash||currentUser()?.id!==user.id)throw new Error('Аккаунт изменился. Войдите снова');
    save('users',fresh.map(u=>u.id===user.id?{...u,salt,passwordHash}:u));
    return {ok:true};
  }
  if(url==='/api/auth/profile'){
    const name=String(data?.name||'').trim(),city=String(data?.city||'').trim(),avatar=String(data?.avatar||'');
    if(name.length<2||name.length>60||city.length>90)throw new Error('Проверьте имя и город');
    if(avatar&&!avatar.startsWith('assets/')&&!/^data:image\/jpeg;base64,/.test(avatar))throw new Error('Неподдерживаемый аватар');
    const interests=Array.isArray(data?.interests)?data.interests:[];
    if(interests.length>12||interests.some(x=>typeof x!=='string'||x.length>40))throw new Error('Слишком много интересов');
    const updated=users().map(u=>u.id===user.id?{...u,name,city,avatar,interests,travelStyle:String(data?.travelStyle||''),budgetStyle:String(data?.budgetStyle||''),profileComplete:true}:u);
    save('users',updated);return {user:publicUser(updated.find(u=>u.id===user.id))};
  }
  if(url==='/api/trips'&&data===undefined){
    const idSet=new Set(members().filter(m=>m.user_id===user.id).map(m=>m.trip_id));
    return {trips:trips().filter(t=>idSet.has(t.id)).sort((a,b)=>String(b.created_at).localeCompare(String(a.created_at)))};
  }
  if(url==='/api/trips'&&data!==undefined){
    const title=String(data?.title||'').trim(),destination=String(data?.destination||'').trim(),people=Number(data?.people),start=String(data?.start||''),end=String(data?.end||'');
    if(title.length<3||title.length>100||destination.length<2||destination.length>120)throw new Error('Заполните название и направление поездки');
    if(!/^\d{4}-\d{2}-\d{2}$/.test(start)||!/^\d{4}-\d{2}-\d{2}$/.test(end)||end<start)throw new Error('Проверьте даты поездки');
    if(!Number.isInteger(people)||people<1||people>99)throw new Error('Выберите количество участников от 1 до 99');
    const list=trips();
    const record={id:makeID(),owner_id:user.id,title,destination,people,start_date:start,end_date:end,privacy:String(data?.privacy||'Только участники'),description:String(data?.description||'').slice(0,1000),invite_code:inviteCode(list),created_at:new Date().toISOString()};
    save('trips',[...list,record]);save('members',[...members(),{trip_id:record.id,user_id:user.id,role:'owner'}]);return {trip:record};
  }
  if(url==='/api/trips/join'&&data!==undefined){
    const code=String(data?.code||'').trim().toUpperCase();
    if(!/^[A-Z0-9]{8}$/.test(code))throw new Error('Введите код из 8 символов');
    const t=trips().find(t=>t.invite_code===code);if(!t)throw new Error('Поездка с таким кодом не найдена в этом браузере');
    if(!memberOf(t.id,user.id))save('members',[...members(),{trip_id:t.id,user_id:user.id,role:'participant'}]);
    return {trip:t};
  }
  let match=url.match(/^\/api\/trips\/([^/]+)\/participants$/);
  if(match){const tid=match[1];if(!memberOf(tid,user.id))throw new Error('Нет доступа к поездке');
    return {participants:members().filter(m=>String(m.trip_id)===tid).map(m=>{const u=users().find(x=>x.id===m.user_id);return {id:m.user_id,name:u?.name||'Участник',avatar:u?.avatar||'',role:m.role}})};
  }
  match=url.match(/^\/api\/trips\/([^/]+)\/state$/);
  if(match){const tid=match[1];if(!memberOf(tid,user.id))throw new Error('Нет доступа к поездке');return {state:load('state_'+tid,{})}}
  match=url.match(/^\/api\/trips\/([^/]+)\/state\/([a-zA-Z]+)$/);
  if(match){const tid=match[1],key=match[2];if(!memberOf(tid,user.id))throw new Error('Нет доступа к поездке');
    if(!allowedStateKeys.has(key))throw new Error('Неизвестный тип данных');
    const state=load('state_'+tid,{});state[key]=data.value;save('state_'+tid,state);return {ok:true};
  }
  throw new Error('Действие недоступно в офлайн-версии');
}

const auth={
  get user(){return user},get trip(){return trip},get sharedState(){return sharedState},
  api,
  async refresh(){const r=await api('/api/auth/me');user=r.user;return user},
  async logout(){await api('/api/auth/logout',{});user=null;trip=null;location.href='index.html'},
  async getTrips(){return (await api('/api/trips')).trips||[]},
  async selectTrip(record){trip=record;sharedState={};localStorage.setItem('tt_selected_'+user.id,String(record.id));return record},
  async createTrip(data){const r=await api('/api/trips',data);await this.selectTrip(r.trip);return r.trip},
  async joinTrip(code){const r=await api('/api/trips/join',{code});await this.selectTrip(r.trip);return r.trip},
  async initTrips(){const list=await this.getTrips();const selected=localStorage.getItem('tt_selected_'+user.id);trip=list.find(x=>String(x.id)===selected)||list[0]||null;if(trip){localStorage.setItem('tt_selected_'+user.id,String(trip.id));try{sharedState=(await api('/api/trips/'+trip.id+'/state')).state||{}}catch(_){sharedState={}}}return list},
  async setShared(key,value){if(!trip)return;sharedState[key]=value;try{await api('/api/trips/'+trip.id+'/state/'+key,{value})}catch(err){console.error('Не удалось синхронизировать:',err)}},
  async getParticipants(){if(!trip)return [];return (await api('/api/trips/'+trip.id+'/participants')).participants}
};
window.TripAuth=auth;

function toast(text,err=false){let t=$('#authToast');if(!t){t=document.createElement('div');t.className='auth-toast';t.id='authToast';document.body.appendChild(t);}t.textContent=text;t.style.background=err?'#a34152':'#344838';t.classList.add('visible');clearTimeout(toast.timer);toast.timer=setTimeout(()=>t.classList.remove('visible'),3500)}
function error(id,msg){const e=document.getElementById(id);if(e)e.textContent=msg||'';}
function showField(id,msg){const input=document.getElementById(id);if(!input)return;input.closest('.auth-field')?.classList.toggle('has-error',!!msg);const el=$(`[data-error-for="${id}"]`);if(el)el.textContent=msg||'';}
function selectAvatar(value){avatarChoice=value;$$('.avatar-choice').forEach(x=>{const sel=x.dataset.avatar===value;x.classList.toggle('selected',sel);x.setAttribute('aria-pressed',String(sel))});const preview=$('#uploadPreview');if(preview){preview.hidden=!value.startsWith('data:');preview.textContent=value.startsWith('data:')?'Ваше изображение выбрано':''}updateAvatarPreview(value)}
function updateAvatarPreview(value){const box=$('#profileAvatarPreview');if(!box)return;box.replaceChildren();if(value){const img=document.createElement('img');img.src=value;img.alt='Аватар';box.appendChild(img)}else{if(page==='profile-setup'){box.innerHTML='<svg class="" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 16V3m-6 6 6-6 6 6M4 15v5a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-5"/></svg>'}else{const s=document.createElement('span');s.textContent=(user?.name||'А').slice(0,1).toUpperCase();box.appendChild(s)}}}
function attachUpload(el){el?.addEventListener('change',async e=>{const file=e.target.files?.[0];if(!file)return;if(page==='profile-setup')e.target.value='';if(!['image/jpeg','image/png','image/webp'].includes(file.type)){toast('Можно загрузить JPG, PNG или WebP',true);return}if(file.size>5_000_000){toast('Выберите изображение до 5 МБ',true);return}try{const url=await compressImage(file);selectAvatar(url);toast('Аватар выбран')}catch(_){toast('Не удалось обработать фото',true)}})}
function compressImage(file){return new Promise((resolve,reject)=>{const reader=new FileReader();reader.onerror=reject;reader.onload=()=>{const image=new Image();image.onload=()=>{const size=256,scale=Math.min(1,size/Math.max(image.width,image.height));const w=Math.round(image.width*scale),h=Math.round(image.height*scale);const canvas=document.createElement('canvas');canvas.width=w;canvas.height=h;const ctx=canvas.getContext('2d');ctx.drawImage(image,0,0,w,h);resolve(canvas.toDataURL('image/jpeg',.78))};image.onerror=reject;image.src=reader.result};reader.readAsDataURL(file)})}
function bindPasswordToggles(){$$('.toggle-password').forEach(b=>b.onclick=()=>{const input=document.getElementById(b.dataset.target);input.type=input.type==='password'?'text':'password';if(b.querySelector('svg')){const visible=input.type==='text';b.setAttribute('aria-pressed',String(visible));b.setAttribute('aria-label',visible?'Скрыть пароль':'Показать пароль')}else b.textContent=input.type==='password'?'Показать':'Скрыть'})}
function bindAvatarPicker(){$$('.avatar-choice').forEach(b=>b.onclick=()=>selectAvatar(b.dataset.avatar));attachUpload($('#avatarFile'));attachUpload($('#profileAvatarFile'));$('#removeAvatar')?.addEventListener('click',()=>selectAvatar(''))}

function initLogin(){bindPasswordToggles();$('#loginForm')?.addEventListener('submit',async e=>{e.preventDefault();error('loginError','');const email=$('#loginEmail').value.trim(),pwd=$('#loginPassword').value;showField('loginEmail',/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)?'':'Введите корректную почту');showField('loginPassword',pwd?'':'Введите пароль');if(!email||!pwd||!email.includes('@'))return;const btn=$('#loginForm button[type=submit]');btn.disabled=true;try{const r=await api('/api/auth/login',{email,password:pwd});user=r.user;location.href=user.profileComplete?'dashboard.html':'profile-setup.html'}catch(err){error('loginError',err.message)}finally{btn.disabled=false}})}
function initRegister(){bindPasswordToggles();bindAvatarPicker();$('#registerForm')?.addEventListener('submit',async e=>{e.preventDefault();error('registerError','');const name=$('#regName').value.trim(),email=$('#regEmail').value.trim(),pwd=$('#regPassword').value,conf=$('#regConfirm').value;const problems=[['regName',name.length<2?'Укажите имя (минимум 2 символа)':''],['regEmail',/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)?'':'Введите корректную почту'],['regPassword',pwd.length<8||!/[A-Za-zА-Яа-яЁё]/.test(pwd)||!/\d/.test(pwd)?'Не меньше 8 символов, буквы и цифры':''],['regConfirm',pwd===conf?'':'Пароли не совпадают']];problems.forEach(([id,m])=>showField(id,m));if(problems.some(([,m])=>m))return;if(!$('#regAgreement').checked){error('registerError','Подтвердите согласие с локальным сохранением данных в браузере');return}const button=$('#registerForm button[type=submit]');button.disabled=true;try{const r=await api('/api/auth/register',{name,email,password:pwd,avatar:avatarChoice});user=r.user;location.href='profile-setup.html'}catch(err){error('registerError',err.message)}finally{button.disabled=false}})}
function bindChips(){const interests=new Set(user?.interests||[]);$$('#interestChoices button').forEach(b=>{b.classList.toggle('selected',interests.has(b.dataset.value));b.onclick=()=>b.classList.toggle('selected')});$$('#styleChoices button').forEach(b=>{b.classList.toggle('selected',b.dataset.value===user?.travelStyle);b.onclick=()=>{$$('#styleChoices button').forEach(x=>x.classList.toggle('selected',x===b))}})}
function initProfile(){bindAvatarPicker();if(!user)return;avatarChoice=user.avatar||'';if(page==='profile-setup')selectAvatar(avatarChoice);else updateAvatarPreview(avatarChoice);$('#profileName').value=user.name||'';if($('#profileEmail'))$('#profileEmail').value=user.email||'';$('#profileCity').value=user.city||'';$('#budgetStyle').value=user.budgetStyle||'';const heading=$('#profileFirstName');if(heading)heading.textContent=user.name;bindChips();$$('[data-next]').forEach(b=>b.onclick=()=>{$$('[data-next]').forEach(x=>x.classList.toggle('selected',x===b))});$('#profileForm')?.addEventListener('submit',async e=>{e.preventDefault();error('profileError','');const name=$('#profileName').value.trim();if(name.length<2){error('profileError','Укажите имя не короче двух символов');return}const interests=$$('#interestChoices button.selected').map(x=>x.dataset.value),travelStyle=$('#styleChoices button.selected')?.dataset.value||'';const payload={name,city:$('#profileCity').value.trim(),avatar:avatarChoice,interests,travelStyle,budgetStyle:$('#budgetStyle').value};if(page==='profile-setup'&&!$('#profileAgreement')?.checked){error('profileError','Подтвердите согласие с локальным сохранением данных');return}const button=$('#profileForm button[type=submit]');button.disabled=true;try{const r=await api('/api/auth/profile',payload);user=r.user;toast('Профиль сохранён');if(page==='profile'){location.href='dashboard.html';return}const target=$('[data-next].selected')?.dataset.next||'dashboard';location.href=target==='join'?'join-trip.html':target==='dashboard'?'dashboard.html':'create-trip.html'}catch(err){error('profileError',err.message)}finally{button.disabled=false}})}
function initJoin(){const input=$('#joinCode');input?.addEventListener('input',()=>{input.value=input.value.toUpperCase().replace(/[^A-Z0-9]/g,'')});$('#joinForm')?.addEventListener('submit',async e=>{e.preventDefault();error('joinError','');const code=input.value.trim();if(!/^[A-Z0-9]{8}$/.test(code)){error('joinError','Введите восьмизначный код поездки');return}const btn=$('#joinForm button[type=submit]');btn.disabled=true;try{await auth.joinTrip(code);toast('Вы присоединились к поездке');location.href='trip.html'}catch(err){error('joinError',err.message)}finally{btn.disabled=false}})}
function renderMyTrips(){
 const root=$('#myTripsGrid');if(!root)return;
 auth.getTrips().then(trips=>{
   if(!trips.length){root.innerHTML='<div class="my-trips-empty"><h2>Ваши путешествия начинаются здесь</h2><p>Создайте первую поездку или присоединитесь к друзьям по коду приглашения.</p><div class="my-trip-actions" style="justify-content:center"><a href="create-trip.html" class="btn secondary">Создать поездку</a><a href="join-trip.html" class="btn ghost">Ввести код</a></div></div>';return}
   root.replaceChildren();const imageList=['assets/hero.webp','assets/roadtrip.webp','assets/florence.webp','assets/glamping.webp'];
   trips.forEach((t,i)=>{
     const card=document.createElement('article');card.className='my-trip-card';
     const photo=document.createElement('img');photo.src=imageList[i%imageList.length];photo.alt='Фотография направления';card.appendChild(photo);
     const body=document.createElement('div');body.className='my-trip-body';
     const badge=document.createElement('span');badge.className='badge';badge.textContent=t.id===trip?.id?'Активная поездка':'Участник поездки';body.appendChild(badge);
     const h=document.createElement('h2');h.textContent=t.title;body.appendChild(h);
     const p=document.createElement('p');p.textContent=t.destination+' · '+(t.start_date||'Даты уточняются')+' — '+(t.end_date||'')+' · '+t.people+' участников';body.appendChild(p);
     const meta=document.createElement('div');meta.className='meta';meta.textContent='Код: '+t.invite_code;body.appendChild(meta);
     const actions=document.createElement('div');actions.className='my-trip-actions';
     const open=document.createElement('button');open.className='btn secondary';open.textContent='Открыть поездку →';open.onclick=async()=>{await auth.selectTrip(t);location.href='trip.html'};actions.appendChild(open);
     const copy=document.createElement('button');copy.className='btn ghost';copy.textContent='Копировать код';copy.onclick=async()=>{try{await navigator.clipboard.writeText(t.invite_code);toast('Код скопирован')}catch(e){toast('Демо-код поездки: '+t.invite_code)}};actions.appendChild(copy);
     body.appendChild(actions);card.appendChild(body);root.appendChild(card);
   })
 }).catch(e=>{root.textContent=e.message})
}
function renderAuthenticatedUser(){if(!user)return;const profile=$('[data-action="profile"]');if(profile){const old=profile.querySelector('b');if(old)old.textContent=user.name;const av=profile.querySelector('.avatar');if(av){av.replaceChildren();if(user.avatar){const img=document.createElement('img');img.src=user.avatar;img.alt='Фото профиля';av.appendChild(img)}else av.textContent=user.name.slice(0,1).toUpperCase();}}}
function renderInviteToolbar(){if(!trip)return;const top=$('.topbar');if(!top)return;const bar=document.createElement('div');bar.className='invite-toolbar';bar.innerHTML='<span class="invite-label">Демо-код для этого браузера:</span><strong class="invite-code"></strong><button type="button" class="copy-code">Копировать код</button><a href="join-trip.html">Присоединиться к другой поездке</a><span class="member-count">Участники поездки</span>';bar.querySelector('.invite-code').textContent=trip.invite_code||'';bar.querySelector('.copy-code').onclick=async()=>{try{await navigator.clipboard.writeText(trip.invite_code);toast('Код скопирован')}catch(_){toast('Код: '+trip.invite_code)}};top.after(bar);auth.getParticipants().then(list=>{bar.querySelector('.member-count').textContent=list.length+' участник(ов)'}).catch(()=>{})}
async function startProtected(){try{const u=await auth.refresh();if(!u){location.replace('login.html');return false}if(!u.profileComplete){location.replace('profile-setup.html');return false}await auth.initTrips();renderAuthenticatedUser();renderInviteToolbar();if(!trip&&document.body.dataset.page==='landing'&&!document.body.classList.contains('glass-home')){
 const hint=document.createElement('div');hint.className='invite-toolbar';hint.innerHTML='<span class="invite-label">Вы ещё не создали поездку. Карточки ниже — пример интерфейса.</span><a href="create-trip.html">Создать свою</a><a href="join-trip.html">Присоединиться к друзьям</a>';$('.topbar')?.after(hint)}return true}catch(err){document.body.insertAdjacentHTML('afterbegin','<div style="padding:18px;background:#ffe5e5;color:#90333e;text-align:center;position:relative;z-index:101">Не удалось прочитать локальные данные браузера. Разрешите хранение данных или откройте сайт в обычном режиме браузера. <a href="index.html">На главную</a></div>');return false}}

let ready;
if(isProtected){ready=startProtected()}else{ready=(async()=>{if(page==='index')return true;try{await auth.refresh()}catch(_){/* Login/register will show server error on submit */}if((page==='profile-setup'||page==='profile'||page==='join-trip')&&!user){location.replace('login.html');return false}if((page==='profile'||page==='join-trip')&&!user.profileComplete){location.replace('profile-setup.html');return false}return true})();}
auth.ready=ready;
document.addEventListener('DOMContentLoaded',async()=>{const ok=await ready;if(!ok)return;if(page==='login')initLogin();if(page==='register')initRegister();if(page==='profile-setup'||page==='profile')initProfile();if(page==='join-trip')initJoin();if(document.body.dataset.page==='my-trips')renderMyTrips()});
})();
