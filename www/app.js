const API_BASE = 'https://z-vault-app-1.onrender.com';

async function api(path, options = {}, token = '', tokenType = 'Authorization') {
  const headers = { ...(options.headers || {}) };

  if (options.body) {
    headers['Content-Type'] = 'application/json';
  }

  if (token) {
    headers[tokenType] = 'Bearer ' + token;
  }

  const response = await fetch(API_BASE + path, {
    ...options,
    headers
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(data.error || 'Server connection failed');
  }

  return data;
}

const G={Photos:['🖼️','image/*'],Videos:['🎬','video/*'],Audio:['🎵','audio/*'],Documents:['📄','.pdf,.doc,.docx,.xls,.xlsx,.ppt,.pptx,.txt,.csv'],Others:['📦','*/*']};
const TH={Sky:['#4a7bd8','#1d2f6f'],Night:['#2b3f7a','#0b1229'],Sunset:['#f08a5d','#6a2c70'],Forest:['#3fa37a','#124b3a']};
const $=id=>document.getElementById(id);let S={},mode='c',cur='',C=null;
try{S=JSON.parse(localStorage.getItem('psafe')||'{}')}catch(e){}S.files=S.files||[];
const save=()=>{try{localStorage.setItem('psafe',JSON.stringify(S))}catch(e){toast('Storage full')}};
async function hash(s){const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode('psafe:'+s));return[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('')}
const show=id=>{document.querySelectorAll('.scr').forEach(s=>s.classList.toggle('hide',s.id!==id));document.querySelectorAll('.sheet').forEach(s=>s.classList.add('hide'));window.scrollTo(0,0)};
function toast(t){const e=$('toast');e.textContent=t;e.classList.remove('hide');clearTimeout(toast.t);toast.t=setTimeout(()=>e.classList.add('hide'),2600)}
const esc=s=>s.replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function theme(n){const t=TH[n]||TH.Sky;S.theme=n;document.documentElement.style.setProperty('--bg1',t[0]);document.documentElement.style.setProperty('--bg2',t[1]);save()}
document.querySelectorAll('input[type=password]').forEach(i=>{const w=document.createElement('div');w.className='pw';i.before(w);w.append(i);const b=document.createElement('button');b.type='button';b.textContent='👁';b.setAttribute('aria-label','Show password');b.onclick=()=>{i.type=i.type==='password'?'text':'password'};w.append(b)});
document.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>home());
document.querySelectorAll('[data-close]').forEach(b=>b.onclick=()=>b.closest('.sheet').classList.add('hide'));
function route(){if(S.vh&&S.perm){$('lw').textContent='Welcome back, '+S.name;show('lock')}else if(S.vh)show('perm');else if(S.name)show('vault');else if(S.eh)show('profile');else show('auth')}
// verification code (demo shows the code on screen; the real backend emails it to the Gmail ID)

function askCode(next,email=S.email){
  C={email,next};
  $('cs').textContent='Code sent to '+email;
  $('demo').textContent='Check your Gmail inbox. Your code expires in 10 minutes.';
  $('cd').value='';
  $('e6').textContent='';
  show('code');
}

$('b6').onclick=async()=>{
  try{
    const data=await api('/auth/verify',{
      method:'POST',
      body:JSON.stringify({
        email:C.email,
        code:$('cd').value.trim()
      })
    });

    S.token=data.token;
    S.email=C.email;
    save();
    C.next();

  }catch(e){
    $('e6').textContent=e.message;
  }
};

$('rs').onclick=()=>{
  toast('Please register again if your code expires. Resend will be added later.');
};

$('tc').onclick=()=>{
  mode='c';
  $('tc').className='on';
  $('tl').className='';
  $('b1').textContent='Continue';
};

$('tl').onclick=()=>{
  mode='l';
  $('tl').className='on';
  $('tc').className='';
  $('b1').textContent='Log in';
};

$('b1').onclick=async()=>{
  const e=$('em').value.trim().toLowerCase();
  const p=$('pw').value;

  $('e1').textContent='';

  if(!/^[a-z0-9._%+-]+@gmail\.com$/.test(e)){
    $('e1').textContent='Enter a valid Gmail ID.';
    return;
  }

  if(p.length<8){
    $('e1').textContent='Password needs at least 8 characters.';
    return;
  }

  try{
    if(mode==='c'){

      await api('/auth/register',{
        method:'POST',
        body:JSON.stringify({
          email:e,
          password:p
        })
      });

      S.email=e;
      save();
      askCode(()=>show('profile'),e);

    }else{

      const data=await api('/auth/login',{
        method:'POST',
        body:JSON.stringify({
          email:e,
          password:p
        })
      });

      S.token=data.token;
      S.email=e;
      S.name=data.name||'';
      S.hasVault=data.hasVault;
      save();

      if(data.hasVault){
        $('lw').textContent='Welcome back, '+S.name;
        show('lock');
      }else{
        show('vault');
      }
    }

  }catch(err){
    $('e1').textContent=err.message;
  }
};
$('b2').onclick=async()=>{
  const n=$('nm').value.trim();

  if(!n){
    $('e2').textContent='Please enter your name.';
    return;
  }

  try{
    await api('/me',{
      method:'PATCH',
      body:JSON.stringify({name:n})
    },S.token);

    S.name=n;
    save();
    show('vault');

  }catch(e){
    $('e2').textContent=e.message;
  }
};
$('b3').onclick=async()=>{
  const p1=$('v1').value;
  const p2=$('v2').value;

  if(p1.length<8){
    $('e3').textContent='Use at least 8 characters.';
    return;
  }

  if(p1!==p2){
    $('e3').textContent='Passwords do not match.';
    return;
  }

  $('e3').textContent='';

  try{
    const data=await api('/vault/set',{
      method:'POST',
      body:JSON.stringify({password:p1})
    },S.token);

    S.vaultToken=data.vaultToken;
    save();

    $('v1').value='';
    $('v2').value='';

    show('perm');

  }catch(e){
    $('e3').textContent=e.message;
  }
};
$('b4').onclick=()=>{S.perm=1;save();home()};
$('b5').onclick=async()=>{
  const password=$('lp').value;

  if(!password){
    $('e5').textContent='Enter your vault password.';
    return;
  }

  try{
    const data=await api('/vault/unlock',{
      method:'POST',
      body:JSON.stringify({password})
    },S.token);

    S.vaultToken=data.vaultToken;
    save();

    $('lp').value='';
    $('e5').textContent='';

    home();

  }catch(e){
    $('e5').textContent=e.message;
  }
};
$('alt').onclick=$('alt2').onclick=()=>{$('vt').textContent='Set new password';askCode(()=>show('vault'))};
$('m1').onclick=()=>{show('chpw')};$('m2').onclick=()=>{$('ed1').textContent=S.email;$('ed2').value=S.name;show('edit')};$('m3').onclick=route;$('mn').onclick=()=>$('mnu').classList.remove('hide');
$('b7').onclick=async()=>{if(await hash('vault'+$('o1').value)!==S.vh)return $('e7').textContent='Old password is wrong.';const h=await newPw($('o2').value,$('o3').value,$('e7'));if(!h)return;S.vh=h;save();['o1','o2','o3'].forEach(i=>$(i).value='');toast('Password changed');home()};
$('b8').onclick=()=>{const n=$('ed2').value.trim();if(!n)return $('e8').textContent='Name cannot be empty.';S.name=n;save();toast('Profile saved');home()};
$('sw').innerHTML=Object.keys(TH).map(n=>`<i data-t="${n}" title="${n}" style="background:linear-gradient(${TH[n][0]},${TH[n][1]})"></i>`).join('');
document.querySelectorAll('#sw i').forEach(i=>i.onclick=()=>{theme(i.dataset.t);mark()});const mark=()=>document.querySelectorAll('#sw i').forEach(i=>i.classList.toggle('on',i.dataset.t===(S.theme||'Sky')));
function home(){$('hi').textContent='Hi, '+S.name;$('cnt').textContent=S.files.length;mark();
 $('grid').innerHTML=Object.keys(G).map(k=>{const f=S.files.filter(x=>x.g===k),t=f.find(x=>x.t);return `<button class="sq" data-g="${k}">${t?`<img src="${t.t}" alt="">`:''}<div class="e">${G[k][0]}</div><div><b>${k}</b><span>${f.length} file${f.length==1?'':'s'}</span></div></button>`}).join('');
 document.querySelectorAll('.sq').forEach(b=>b.onclick=()=>open(b.dataset.g));show('home')}
function open(g){cur=g;$('gt').textContent=G[g][0]+' '+g;const f=S.files.filter(x=>x.g===g);
 $('fg').innerHTML=f.map(x=>`<div class="fs">${x.t?`<img src="${x.t}" alt="">`:G[g][0]+`<small>${esc(x.n)}</small>`}<button class="x" data-id="${x.id}" aria-label="Delete">✕</button></div>`).join('');
 $('ge').textContent=f.length?'':'No files in this group yet.';
 document.querySelectorAll('.x').forEach(b=>b.onclick=()=>{S.files=S.files.filter(x=>x.id!=b.dataset.id);save();open(cur)});show('group')}
$('ch').innerHTML=Object.keys(G).map(k=>`<button class="btn" data-k="${k}">${G[k][0]} ${k}</button>`).join('');
document.querySelectorAll('#ch .btn').forEach(b=>b.onclick=()=>{$('choose').classList.add('hide');launch(b.dataset.k)});
$('add').onclick=()=>$('choose').classList.remove('hide');$('add2').onclick=()=>launch(cur);
function launch(g){$('pick').accept=G[g][1];$('pick').dataset.g=g;$('pick').click()}   // opens the phone’s files of that type only
function thumb(f){return new Promise(r=>{try{const u=URL.createObjectURL(f),i=new Image();i.onload=()=>{const c=document.createElement('canvas'),s=Math.min(1,160/Math.max(i.width,i.height));c.width=i.width*s;c.height=i.height*s;c.getContext('2d').drawImage(i,0,0,c.width,c.height);URL.revokeObjectURL(u);r(c.toDataURL('image/jpeg',.6))};i.onerror=()=>r('');i.src=u}catch(e){r('')}})}
$('pick').onchange=async e=>{
  const list=[...e.target.files];
  const g=e.target.dataset.g;
  e.target.value='';

  if(!list.length)return;

  if(!S.vaultToken){
    $('e5').textContent='Please unlock your vault first.';
    show('lock');
    return;
  }

  try{
    const form=new FormData();

    list.forEach(f=>{
      form.append('files',f);
    });

    const response=await fetch(API_BASE+'/files',{
      method:'POST',
      headers:{
        'x-vault-token':'Bearer '+S.vaultToken
      },
      body:form
    });

    const result=await response.json().catch(()=>({}));

    if(!response.ok){
      throw new Error(result.error||'File upload failed');
    }

    const files=await api('/files',{},S.vaultToken,'x-vault-token');

    S.files=files.map(f=>({
      id:f.id,
      n:f.name,
      s:f.size,
      g:f.grp,
      t:''
    }));

    save();

    toast(list.length+' file(s) uploaded successfully');

    if(!$('group').classList.contains('hide')){
      open(g);
    }else{
      home();
    }

  }catch(err){
    toast(err.message);
  }
};
