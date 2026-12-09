(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  document.addEventListener('DOMContentLoaded', async () => {
    const auth = window.TripAuth;
    if (!auth || !(await auth.ready) || !auth.user?.profileComplete) return;
    const user = auth.user;
    $('headerName').textContent = user.name;
    const avatar = $('headerAvatar');
    if (user.avatar) { const image = document.createElement('img'); image.src = user.avatar; image.alt = ''; avatar.append(image); }
    else avatar.textContent = user.name.slice(0,1).toUpperCase();
    const toggles = [...document.querySelectorAll('[data-pop]')];
    const closePops = () => toggles.forEach(b => { $(b.dataset.pop).hidden = true; b.setAttribute('aria-expanded','false'); });
    const togglePop = b => { const pop = $(b.dataset.pop), wasOpen = !pop.hidden; closePops(); if (!wasOpen) { pop.hidden = false; b.setAttribute('aria-expanded','true'); } };
    toggles.forEach(b => b.addEventListener('click', () => togglePop(b)));
    $('sideNotifications').addEventListener('click', () => { window.scrollTo({top:0,behavior:'smooth'}); togglePop(toggles.find(b => b.dataset.pop === 'profileNotifications')); });
    document.addEventListener('click', e => { if (!e.target.closest('.profile-dropdown,#sideNotifications')) closePops(); });
    const nav = $('profileNavLinks'), navToggle = $('profileNavToggle');
    const closeNav = () => { nav.classList.remove('is-open'); navToggle.setAttribute('aria-expanded','false'); };
    navToggle.addEventListener('click', () => navToggle.setAttribute('aria-expanded', String(nav.classList.toggle('is-open'))));
    document.addEventListener('keydown', e => { if(e.key==='Escape'){closePops();closeNav();} });
    $('profileLogout').addEventListener('click', () => auth.logout());
    document.querySelectorAll('.profile-side a').forEach(a => a.addEventListener('click', () => { document.querySelectorAll('.profile-side a').forEach(x=>x.classList.toggle('side-active',x===a)); }));
    const dialog = $('passwordDialog'), form = $('passwordChangeForm'), error = $('passwordChangeError'), submit = form.querySelector('[type=submit]');
    const reset = () => {form.reset();error.textContent='';form.querySelectorAll('.toggle-password').forEach(b=>{ $(b.dataset.target).type='password';b.setAttribute('aria-pressed','false');b.setAttribute('aria-label','Показать пароль'); });};
    $('openPassword').addEventListener('click', () => {reset();dialog.showModal();$('currentPassword').focus();});
    $('closePassword').addEventListener('click', () => {if(!submit.disabled)dialog.close();});
    dialog.addEventListener('cancel',e=>{if(submit.disabled)e.preventDefault();});
    dialog.addEventListener('close',reset);
    form.querySelectorAll('.toggle-password').forEach(b=>b.addEventListener('click',()=>{const input=$(b.dataset.target);input.type=input.type==='password'?'text':'password';const visible=input.type==='text';b.setAttribute('aria-pressed',String(visible));b.setAttribute('aria-label',visible?'Скрыть пароль':'Показать пароль');}));
    form.addEventListener('submit',async e=>{e.preventDefault();if(submit.disabled)return;error.textContent='';submit.disabled=true;try{await auth.api('/api/auth/password',{currentPassword:$('currentPassword').value,newPassword:$('newPassword').value,confirmPassword:$('confirmNewPassword').value});dialog.close();const toast=$('authToast');toast.textContent='Пароль успешно изменён';toast.style.background='#344838';toast.classList.add('visible');setTimeout(()=>toast.classList.remove('visible'),3500);}catch(err){error.textContent=err.message;}finally{submit.disabled=false;}});
  });
})();
