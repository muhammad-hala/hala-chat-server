// Hala Chat - free server (signalling only)
// Rooms, mic seats, text chat and gifts are shared in memory.
// Voice itself is peer-to-peer WebRTC: this server only exchanges
// offers/answers/ICE candidates between users in the same room.
const express = require('express');
const http = require('http');
const cors = require('cors');
const crypto = require('crypto');
const { Server } = require('socket.io');

const app = express();
app.disable('x-powered-by'); app.set('trust proxy',1);
/* HALA_SECURITY_HARDEN_V1 */
const HALA_ORIGINS=new Set(['https://muhammad-hala.github.io','http://localhost:3000','http://127.0.0.1:3000']);
function halaOrigin(origin,cb){ if(!origin||HALA_ORIGINS.has(origin)) return cb(null,true); return cb(null,false); }
app.use(cors({origin:halaOrigin,methods:['GET','POST','DELETE'],allowedHeaders:['Content-Type','Authorization'],maxAge:86400}));
app.use((req,res,next)=>{res.set({'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Permissions-Policy':'camera=(), geolocation=(), payment=()','Cache-Control':'no-store'});next();});
app.use('/admin/backup/restore', express.json({ limit: '25mb' })); /* AUDIT5: full restore must fit */
app.use(express.json({ limit: '2mb' }));
app.use((req,res,next)=>{ if(!req.body||typeof req.body!=='object'||Array.isArray(req.body)) req.body={}; next(); }); /* AUDIT4 null-body crash */
app.use((req,res,next)=>{ /* HALA_SECURITY_AUDIT3_V1: prototype-pollution keys never enter state */
 const clean=(v,d)=>{ if(!v||typeof v!=='object'||d>8) return; for(const k of Object.keys(v)){ if(k==='__proto__'||k==='constructor'||k==='prototype') delete v[k]; else clean(v[k],d+1); } };
 clean(req.body,0); clean(req.query,0); next(); });
const rateBuckets=new Map();
function rateHit(key,limit,windowMs){const now=Date.now();let b=rateBuckets.get(key);if(!b||now-b.at>=windowMs){b={at:now,n:0};rateBuckets.set(key,b);}b.n++;if(rateBuckets.size>20000){for(const [k,v] of rateBuckets)if(now-v.at>3600000)rateBuckets.delete(k);}return b.n>limit;}
app.use((req,res,next)=>{
 const ip=String(req.ip||req.socket.remoteAddress||'unknown');const path=req.path;let limit=0,win=60000,key='';
 if(req.method==='POST'&&['/admin-login','/auth/login','/agent/login','/topup/agent-login'].includes(path)){ /* AUDIT5: per-IP cap too, rotating login names must not bypass scrypt cost */
   if(rateHit('login-ip:'+ip,100,900000))return res.status(429).json({ok:false,error:'too many requests',message:'طلبات كتيرة، استنى شوي وجرّب مرة تانية'});
   limit=20;win=900000;key='login:'+ip+':'+String((req.body&&(req.body.login||req.body.user||req.body.id))||'').slice(0,40);}
 else if(req.method==='POST'&&path==='/auth/register'){limit=5;win=3600000;key='register:'+ip;}
 else if(req.method==='POST'&&path==='/auth/phone/request'){limit=5;win=3600000;key='phone-req:'+ip+':'+String(req.body&&req.body.phone||'').slice(0,20);}
 else if(req.method==='POST'&&path==='/auth/phone/verify'){limit=10;win=900000;key='phone-verify:'+ip+':'+String(req.body&&req.body.phone||'').slice(0,20);}
 else if(req.method==='POST'&&path==='/translate'){limit=30;key='translate:'+ip;}
 else if(req.method==='POST'&&path==='/auth/google'){limit=30;win=900000;key='google:'+ip;}
 else if(req.method==='GET'&&path==='/admin/overview'){limit=30;key='overview:'+ip;} /* AUDIT5 */
 else if(path==='/auth/lookup'||path==='/auth/id-available'){limit=60;key='lookup:'+ip;}
 else if(req.method!=='GET'&&path.startsWith('/admin/')){limit=180;key='admin:'+ip;}
 else if(req.method==='POST'&&path==='/push/room-invite'){limit=20;key='room-invite:'+ip;} else if(req.method==='POST'&&path==='/push/test'){limit=10;key='push-test:'+ip;} else if(req.method==='POST'&&path==='/groups'){limit=30;win=3600000;key='create:'+ip+':/groups';} /* AUDIT5 groups create cap */ else if(req.method==='POST'&&/^\/(dm|messages|groups)/.test(path)){limit=90;key='dm:'+ip;}
 else if(req.method==='POST'&&['/reports','/topup/request','/groups','/agencies','/rooms'].includes(path)){limit=30;win=3600000;key='create:'+ip+':'+path;}
 else if(req.method==='POST'){limit=600;key='post:'+ip;}
 else if(req.method==='GET'&&['/rooms','/rankings','/rankings/daily','/rankings/weekly','/rankings/monthly','/contests'].includes(path)){limit=120;key='get-heavy:'+ip;} /* AUDIT5 */
 else if(req.method==='GET'){limit=900;key='get:'+ip;}
 if(limit&&rateHit(key,limit,win))return res.status(429).json({ok:false,error:'too many requests',message:'طلبات كتيرة، استنى شوي وجرّب مرة تانية'});
 next();
});
app.use((req,res,next)=>{ /* HALA_BAN_FIX7_V1: no endpoint bypasses a ban */
  try{
    if(req.path==='/health') return next();
    const t=bearer(req); const a=t?verifyToken(t):null;
    if(a&&String(a.id)!=='1'&&a.role!=='agent'&&isBanned(a.id)) return banDeny(res,a.id);
    const privileged=a&&(String(a.id)==='1'||a.role==='owner'||a.role==='agent'||superAdmins[a.id]);
    if(!privileged&&req.method!=='GET'&&req.body&&typeof req.body==='object'){
      for(const f of ['userId','fromId','senderId','myId','actorId']){
        const v=req.body[f]; if(v==null||String(v).trim()===''||String(v).trim()==='1') continue;
        const rid=resolveAccountId(String(v).trim()); if(isBanned(rid)) return banDeny(res,rid);
      }
    }
  }catch(e){}
  next();
});
const PORT = process.env.PORT || 3000;

const rooms = {}; // roomId -> { users: Map<socketId, {name, seat, meta}>, seats: Array(8) }
const MAX_SEATS = 8;
const adminTokens = new Set();
let securityState={ownerTv:1,lastBackupAt:0}; /* HALA_SECURITY_HARDEN_V1 */
let accounts = {}; // id -> {coins, name, updatedAt} (in-memory; survives app exit/re-entry while server runs)
let loginAttempts = [];
let authAccounts = {}; // id -> {name, passHash, salt, createdAt}
let idAliases = {}; // old account id -> current account id (tokens issued before an admin ID change)
let roomRegistry = {};
let roomTombstones = {}; // roomId -> {roomId,ownerId,name,at} deleted rooms never auto-return
let ledger=[]; let rewardClaims={}; let serverEnvelopes={}; let reports=[]; let blocks={}; let messages=[]; let groups={}; let agencies={}; let pushSubs=[]; let pushVapid=null; let pushQueue={}; // roomId -> {roomId,name,ownerId,ownerName,cover,category,hasPassword,passHash,updatedAt}
const AUTH_SECRET = process.env.AUTH_SECRET || crypto.randomBytes(32).toString('hex');
function tokenVersionOf(payload){const id=String(payload&&payload.id||'');if(id==='1')return Number(securityState.ownerTv)||1;if(payload&&payload.role==='agent')return Number((topupAgents[id]||{}).tv)||1;return Number((authAccounts[id]||{}).tv)||1;}
function signToken(payload){const privileged=payload&&(String(payload.id)==='1'||['owner','super','agent'].includes(payload.role));const body=Buffer.from(JSON.stringify({...payload,tv:tokenVersionOf(payload),exp:(payload&&Number(payload.exp)>Date.now()?Number(payload.exp):Date.now()+(privileged?12*3600000:30*86400000))})).toString('base64url');const sig=crypto.createHmac('sha256',AUTH_SECRET).update(body).digest('base64url');return body+'.'+sig;}
function ensureKnownIdAliases(){
  // Repairs already-issued tokens from the two owner-ordered ID moves that
  // happened before aliases existed: Walaa 162820 -> 2, smsm 468972 -> 2000.
  // Only seed when the old id is not a live account and the target exists.
  if(!authAccounts['162820']&&authAccounts['2']&&!idAliases['162820']) idAliases['162820']='2';
  if(!authAccounts['468972']&&authAccounts['2000']&&!idAliases['468972']) idAliases['468972']='2000';
}
function resolveAccountId(id){
  ensureKnownIdAliases();
  const cur=String(id||'');
  /* HALA_BAN_FIX5_V1: a live ID is its current occupant, never an alias
     target. Swap left A->B and B->A while both accounts live, so banning
     ID 3 banned the other account and ID 3 stayed free. Aliases only
     redirect IDs whose auth account was moved away. */
  if(authAccounts[cur]){ if(idAliases[cur]) delete idAliases[cur]; return cur; }
  const target=idAliases[cur]?String(idAliases[cur]):'';
  return (target&&(target==='1'||authAccounts[target]))?target:cur;
}
function rememberIdAlias(fromId,toId){
  fromId=String(fromId||''); toId=String(toId||'');
  if(!fromId||!toId||fromId===toId) return;
  delete idAliases[toId];
  idAliases[fromId]=toId;
  // Collapse chains (A->B then B->C becomes A->C) so old tokens land on C.
  for(const k of Object.keys(idAliases)) if(idAliases[k]===fromId) idAliases[k]=toId;
}
function verifyToken(token){ try{ const [body,sig]=String(token||'').split('.'); if(!body||!sig) return null; const exp=crypto.createHmac('sha256',AUTH_SECRET).update(body).digest('base64url'); const a=Buffer.from(sig),b=Buffer.from(exp); if(a.length!==b.length||!crypto.timingSafeEqual(a,b)) return null; const data=JSON.parse(Buffer.from(body,'base64url').toString()); if(!data.exp||data.exp<Date.now()) return null; if(String(data.id)==='1'&&data.role==='agent') return null; if(String(data.id)==='1') data.role='owner'; /* HALA_SECURITY_AUDIT4_V1: agent token id 1 never owner; owner app token still works */ if(data.role==='owner'&&String(data.id)!=='1') return null; if(data.id&&data.role!=='owner'&&data.role!=='agent'){ const resolved=resolveAccountId(data.id); if(resolved!==String(data.id)){ data.originalId=String(data.id); data.id=resolved; } } const privileged=String(data.id)==='1'||['owner','super','agent'].includes(data.role);if(privileged&&Number(data.tv)!==tokenVersionOf(data))return null;if(!privileged&&Number(data.tv)!==tokenVersionOf(data))return null; /* AUDIT4: legacy no-tv tokens rejected */return data; }catch(e){ return null; } }
function bearer(req){ return String(req.headers.authorization||'').replace(/^Bearer\s+/i,''); }
function hashPass(password,salt){ return crypto.scryptSync(String(password).slice(0,256),salt,64).toString('hex'); } /* AUDIT4 CPU cap */
function liveListeners(roomId){
  const seen=new Set(); let anon=0;
  for(const key of [String(roomId),'hala-room-'+String(roomId)]){
    const room=rooms[key]; if(!room||!room.users) continue;
    for(const [sid,u] of room.users.entries()){
      if(u&&u.userId) seen.add(String(u.userId)); else anon++;
    }
  }
  return seen.size+anon;
}
function publicRoom(r){ const oid=String(r.ownerId||''); return {roomId:r.roomId,name:r.name,ownerId:r.ownerId,ownerName:r.ownerName,cover:r.cover||null,category:r.category||null,hasPassword:!!r.passHash,vipMinLevel:cleanRoomVipMin(r.vipMinLevel),vipOnly:cleanRoomVipMin(r.vipMinLevel)>0,entrance:r.entrance||'none',seatCount:[8,12,20,5,9,10,15,24,30].includes(Number(r.seatCount))?Number(r.seatCount):8,listeners:liveListeners(r.roomId),ownerLevel:(oid&&typeof userLevels==='function')?userLevels(oid).main.level:1,ownerBadges:(oid&&typeof badgesPublic==='function')?badgesPublic(oid):null,updatedAt:r.updatedAt}; }

/* HALA_LOCKED_VIP_ROOMS_V1: قفل كلمة سر و/أو VIP للغرفة — الفرض بالخادم.
   المدير (صاحب الغرفة، مشرف غرفة بآيدي حقيقي، أو المالك ID 1) بيتجاوز.
   غيره: لازم مستوى VIP الخادمي يكفي وكلمة السر صح، إذا تنيناتن مضبوطين.
   الغرفة غير المسجلة بالسجل بتضل مفتوحة متل قبل (حفاظ على الغرف الحالية). */
function cleanRoomVipMin(v){ const n=Math.floor(Number(v)||0); return n<0?0:(n>5?5:n); }
function roomAdminIds(r){ return Array.isArray(r&&r.adminIds)?r.adminIds.map(String).filter(x=>/^[0-9]{1,12}$/.test(x)).slice(0,30):[]; }
function isRoomManager(r,auth){ if(!r||!auth||!auth.id) return false; const id=String(auth.id); return id==='1'||auth.role==='owner'||String(r.ownerId||'')===id||roomAdminIds(r).includes(id); }
function hashRoomPassword(pw){ const salt=crypto.randomBytes(16).toString('hex'); return {passSalt:salt,passHash:hashPass(String(pw),salt)}; }
function verifyRoomPassword(r,pw){ if(!r||!r.passHash) return true; pw=String(pw||''); if(!pw) return false;
  const given=r.passSalt?hashPass(pw,r.passSalt):crypto.createHash('sha256').update(pw).digest('hex');
  const a=Buffer.from(given),b=Buffer.from(String(r.passHash)); return a.length===b.length&&crypto.timingSafeEqual(a,b); }
const roomPassFails={};
function roomPassRateLimited(key){ const now=Date.now(); const arr=(roomPassFails[key]||[]).filter(t=>now-t<10*60*1000); roomPassFails[key]=arr; return arr.length>=8; }
function noteRoomPassFail(key){ (roomPassFails[key]=roomPassFails[key]||[]).push(Date.now()); }
function registryRoomForKey(key){ const id=String(key||'').replace(/^hala-room-/,''); return roomRegistry[id]||roomRegistry[String(key||'')]||null; }
function roomAccessCheck(key,auth,password,rateKey){
  const r=registryRoomForKey(key);
  if(!r){ /* AUDIT5: deleted rooms stay closed; rooms 1/2 never open unregistered */
    const rid=String(key||'').replace(/^hala-room-/,'');
    if(roomTombstones[rid]||roomTombstones[String(key||'')]) return {ok:false,denied:true,roomId:rid,code:'room-deleted',error:'هالغرفة انحذفت',hasPassword:false,vipMinLevel:0};
    if((rid==='1'||rid==='2')&&!(auth&&String(auth.id)==='1')) return {ok:false,denied:true,roomId:rid,code:'room-protected',error:'هالغرفة محمية',hasPassword:false,vipMinLevel:0};
    return {ok:true,registered:false}; }
  const vipMinLevel=cleanRoomVipMin(r.vipMinLevel); const hasPassword=!!r.passHash;
  if(!hasPassword&&!vipMinLevel) return {ok:true,room:r};
  if(isRoomManager(r,auth)) return {ok:true,room:r,manager:true};
  const base={ok:false,denied:true,roomId:String(r.roomId),hasPassword,vipMinLevel};
  if(vipMinLevel&&(!auth||!auth.id||serverVipLevel(auth.id)<vipMinLevel))
    return {...base,code:'vip-required',error:'هالغرفة لأعضاء VIP '+vipMinLevel+' وفوق بس 👑'};
  if(hasPassword){
    const rk=String(rateKey||((auth&&auth.id)||'guest'))+':'+String(r.roomId);
    if(roomPassRateLimited(rk)) return {...base,code:'too-many-attempts',error:'محاولات كتير غلط — استنى شوي وجرّب من جديد 🔑'};
    if(!verifyRoomPassword(r,password)){ if(password) noteRoomPassFail(rk);
      return {...base,code:password?'wrong-password':'password-required',error:password?'كلمة سر الغرفة غلط 🔑':'هالغرفة مقفلة بكلمة سر 🔑'}; }
  }
  return {ok:true,room:r};
}
function roomDenialPayload(access,roomKey){
  return {denied:true,roomId:String(roomKey||access.roomId||''),code:access.code,error:access.error,hasPassword:!!access.hasPassword,vipMinLevel:cleanRoomVipMin(access.vipMinLevel)};
}
function applyRoomAccessFields(r,body){
  body=body||{};
  if(body.vipMinLevel!==undefined) r.vipMinLevel=cleanRoomVipMin(body.vipMinLevel);
  if(body.adminIds!==undefined){
    if(!Array.isArray(body.adminIds)) return 'adminIds must be array';
    r.adminIds=[...new Set(body.adminIds.map(String).filter(x=>/^[0-9]{1,12}$/.test(x)&&x!==String(r.ownerId)))].slice(0,30);
  }
  if(body.clearPassword===true){ r.passHash=null; r.passSalt=null; }
  else if(typeof body.password==='string'&&body.password){
    if(body.password.length>64) return 'password too long';
    Object.assign(r,hashRoomPassword(body.password));
  }
  return null;
}
function tombstoneRoom(roomId,ownerId,name){ roomId=String(roomId||''); if(!roomId) return; roomTombstones[roomId]={roomId,ownerId:String(ownerId||''),name:String(name||'').slice(0,60),at:Date.now()}; }
function roomTombstoned(roomId,name,ownerId){ const t=roomTombstones[String(roomId||'')]; if(!t) return false; return (!t.name||!name||t.name===String(name).trim())&&(!t.ownerId||!ownerId||String(t.ownerId)===String(ownerId)); }



// Durable persistence: Postgres snapshot when DATABASE_URL is set (Railway Postgres).
let dbPool=null, saveTimer=null;
let dbHealthy=null, dbLastSaveOkAt=0, dbLastSaveError=''; // null=unknown yet
let adminCollections={hosts:[],agencies:[],plans:[],games:[],banner:[],themes:[],songs:[],posts:[],video:[],store:[],levels:[],ads:[],languages:[],contests:[]}; let giftCatalog=[]; let topupRequests=[]; let auditLog=[]; let banned={}; /* HALA_BAN_FIX7_V1: radical identity-linked ban.
   A ban captures every identifier of the person (id, names, special id,
   phone, google sub, email). Any duplicate account sharing one of them,
   any old token, and any guest claim of that identity is denied.
   Enforcement is global: HTTP middleware + every socket packet + sweep. */
function normBanName(v){ /* HALA_BAN_FIX8_V1: fold Arabic letter variants (إ/ا ة/ه ى/ي ک/ك ی/ي ؤ/و ئ/ي), presentation forms and accents so a duplicate account with a look-alike spelling of a banned name still matches */ return String(v||'').normalize('NFKD').toLowerCase().replace(/[\u0640\u064b-\u065f\u0670\u0300-\u036f]/g,'').replace(/[أإآٱ]/g,'ا').replace(/ة/g,'ه').replace(/[ىی]/g,'ي').replace(/ؤ/g,'و').replace(/ئ/g,'ي').replace(/ک/g,'ك').replace(/گ/g,'ك').replace(/پ/g,'ب').replace(/چ/g,'ج').replace(/ڤ/g,'ف').replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/[^\p{L}\p{N}]+/gu,' ').trim().replace(/\s+/g,' '); }
function compactBanName(v){ return normBanName(v).replace(/\s+/g,''); } /* HALA_BAN_FIX8_V1 */
function reservedDisplayName(name){ const n=normBanName(name); return n===normBanName('محمد')||n===normBanName('كونان')||/^[0-9+]{5,}$/.test(String(name||'').trim()); } /* AUDIT4 */
function displayNameTaken(name,exceptId){ const n=normBanName(name); if(!n) return true;
 return Object.entries(authAccounts).some(([id,a])=>String(id)!==String(exceptId||'')&&(normBanName(a.name)===n||String(a.specialId||'').toLowerCase()===String(name).trim().toLowerCase()||String(id)===String(name).trim())); }
function uniqueDisplayName(name,id){ let n=String(name||'مستخدم حلا').replace(/[<>]/g,'').trim().slice(0,30)||'مستخدم حلا';
 if(reservedDisplayName(n)) n='مستخدم حلا';
 if(displayNameTaken(n,id)) n=(n.slice(0,24)+' '+String(id).slice(-4)).slice(0,30);
 return n; }
function banKeysOf(id){ id=String(id); const a=authAccounts[id]||{}, c=accounts[id]||{}; const keys={ids:[id],names:[],special:[],phones:[],google:[],emails:[]};
  [a.name,c.name].forEach(n=>{ const nn=normBanName(n); if(nn&&!keys.names.includes(nn)) keys.names.push(nn); });
  [a.specialId,c.specialId].forEach(n=>{ const nn=String(n||'').trim().toLowerCase(); if(nn&&!keys.special.includes(nn)) keys.special.push(nn); });
  const ph=String(a.phone||'').replace(/[^+0-9]/g,''); if(ph.replace(/\D/g,'').length>=8) keys.phones.push(ph);
  if(a.googleSub) keys.google.push(String(a.googleSub));
  const em=String(a.email||'').trim().toLowerCase(); if(em) keys.emails.push(em);
  return keys; }
function mergeBanKeys(x,y){ const out={ids:[],names:[],special:[],phones:[],google:[],emails:[]};
  [x,y].forEach(k=>{ if(!k) return; for(const f of Object.keys(out)) (k[f]||[]).forEach(v=>{ if(v&&!out[f].includes(v)) out[f].push(v); }); }); return out; }
function rawBan(id){ id=String(id); let b=banned[id]||(authAccounts[id]&&authAccounts[id].ban)||(accounts[id]&&accounts[id].ban)||null;
  if(!b) return null;
  if(b.until&&b.until<=Date.now()){ delete banned[id]; if(authAccounts[id])delete authAccounts[id].ban; if(accounts[id])delete accounts[id].ban; return null; }
  banned[id]=b; return b; }
function banKeysMatch(k,claim){ if(!k||!claim) return false;
  if(claim.id&&k.ids.includes(String(claim.id))) return true;
  const nn=compactBanName(claim.name); if(nn&&k.names.some(n=>{const cn=compactBanName(n); return cn&&(cn===nn||(cn.length>=8&&nn.includes(cn)));})) return true; /* HALA_BAN_FIX8_V1: «كايتو كيد الرسمي» / look-alike spelling still the banned person */
  const sp=String(claim.specialId||'').trim().toLowerCase(); if(sp&&k.special.includes(sp)) return true;
  const ph=String(claim.phone||'').replace(/[^+0-9]/g,''); if(ph.replace(/\D/g,'').length>=8&&k.phones.includes(ph)) return true;
  if(claim.googleSub&&k.google.includes(String(claim.googleSub))) return true;
  const em=String(claim.email||'').trim().toLowerCase(); if(em&&k.emails.includes(em)) return true;
  return false; }
function bannedByIdentity(claim){ if(!claim) return null;
  const _bids=new Set(Object.keys(banned)); for(const [bid,a] of Object.entries(authAccounts)) if(a&&a.ban) _bids.add(bid); for(const [bid,a] of Object.entries(accounts)) if(a&&a.ban) _bids.add(bid); /* HALA_BAN_FIX8_V1 */
  for(const bid of _bids){ if(bid==='1') continue; const b=rawBan(bid); if(!b) continue;
    const keys=mergeBanKeys(b.keys,banKeysOf(bid));
    if(banKeysMatch(keys,claim)) return {id:bid,ban:b}; }
  return null; }
function isBanned(id){ id=String(id); if(id==='1') return null; const direct=rawBan(id); if(direct) return direct;
  const a=authAccounts[id]||{}, c=accounts[id]||{};
  const hit=bannedByIdentity({name:a.name||c.name,specialId:a.specialId||c.specialId,phone:a.phone,googleSub:a.googleSub,email:a.email});
  return hit?hit.ban:null; }
function setBanRecord(id,rec){ id=String(id);
  if(rec){ rec.keys=mergeBanKeys(rec.keys,banKeysOf(id)); banned[id]=rec;
    if(authAccounts[id])authAccounts[id].ban=rec; if(accounts[id])accounts[id].ban=rec; }
  else{ delete banned[id]; if(authAccounts[id])delete authAccounts[id].ban; if(accounts[id])delete accounts[id].ban; } }
function linkedAccountIds(id){ id=String(id); const mine=banKeysOf(id); const out=new Set([id]);
  for(const oid of new Set([...Object.keys(authAccounts),...Object.keys(accounts)])){ if(oid==='1'||oid===id) continue;
    const k=banKeysOf(oid);
    const share=(f)=>mine[f].some(v=>k[f].includes(v));
    if(share('phones')||share('google')||share('emails')||share('special')||share('names')) out.add(oid); }
  return [...out]; }
function banDeny(res,id){ const b=isBanned(id); if(!b) return false;
  res.status(403).json({ok:false,error:'account banned',message:'حسابك محظور حالياً',banUntil:b.until||null,reason:b.reason||''}); return true; }
function bannedIdentityClaim(payload){ if(!payload||typeof payload!=='object') return null;
  const claimedId=payload.userId!=null?resolveAccountId(String(payload.userId).trim()):'';
  if(claimedId&&claimedId!=='1'&&isBanned(claimedId)) return claimedId;
  const claim={name:payload.name||(payload.meta&&payload.meta.name),specialId:payload.specialId,phone:payload.phone,googleSub:payload.googleSub,email:payload.email};
  const hit=bannedByIdentity(claim); if(hit) return hit.id;
  const nm=normBanName(claim.name);
  if(nm){ for(const [bid,ba] of Object.entries(authAccounts)){ if(bid!=='1'&&ba&&normBanName(ba.name)===nm&&isBanned(bid)) return bid; }
    for(const [bid,ba] of Object.entries(accounts)){ if(bid!=='1'&&ba&&normBanName(ba.name)===nm&&isBanned(bid)) return bid; } }
  return null; }
function banSocketDeny(socket,ack,id){ const b=isBanned(id);
  const denial={ok:false,error:'account banned',message:'حسابك محظور حالياً',banUntil:(b&&b.until)||null};
  try{socket.emit('account-banned',denial);}catch(e){}
  try{socket.emit('room-denied',denial);}catch(e){}
  if(typeof ack==='function') ack(denial); return denial; }
let topupAgents={}; let agentCharges=[]; let phoneCodes={}; let adminPassHash=null; let superAdmins={}; let casinoConfig=null; let casinoLog=[]; let casinoSessions={}; let minesSessions={}; let giftRainSessions={}; let towerSessions={}; let threeSessions={}; let gamesConfig=null; let wealthLevelConfig=null; let migrations={}; let processedOps={}; let contestClaims={}; let gameStatsStore=null; let lampRooms={}; let level100Log=[]; let socialTasks=null; let socialClaims={}; let inviteConfig=null; let invites={}; /* HALA_INVITE_FRIEND_V1 */ let youtubeConfig=null; let salaryConfig=null; let salaryPayouts={}; /* HALA_SALARIES_V1 */ let youtubePerms={}; let youtubeLog=[]; /* HALA_YOUTUBE_FOLLOW_V1 */
function snapshotState(){ return {adminCollections,giftCatalog,authAccounts,accounts,roomRegistry,roomTombstones,ledger,reports,messages,groups,agencies,pushSubs,pushVapid,pushQueue,topupRequests,auditLog,banned,topupAgents,agentCharges,adminPassHash,superAdmins,casinoConfig,casinoLog,casinoSessions,minesSessions,giftRainSessions,towerSessions,threeSessions,gamesConfig,wealthLevelConfig,migrations,processedOps,contestClaims,rewardClaims,serverEnvelopes,gameStatsStore,lampRooms,level100Log,socialTasks,socialClaims,inviteConfig,invites,youtubeConfig,youtubePerms,youtubeLog,salaryConfig,salaryPayouts,idAliases,securityState,blocks:Object.fromEntries(Object.entries(blocks).map(([k,v])=>[k,[...v]]))}; }
function applyState(st){ if(!st) return; adminCollections={hosts:[],agencies:[],plans:[],games:[],banner:[],themes:[],songs:[],posts:[],video:[],store:[],levels:[],ads:[],languages:[],contests:[],...(st.adminCollections||{})}; giftCatalog=st.giftCatalog||[]; authAccounts=st.authAccounts||{}; accounts=st.accounts||{}; roomRegistry=st.roomRegistry||{}; roomTombstones=st.roomTombstones||{}; ledger=st.ledger||[]; reports=st.reports||[]; messages=st.messages||[]; groups=st.groups||{}; agencies=st.agencies||{}; pushSubs=st.pushSubs||[]; pushVapid=st.pushVapid||null; pushQueue=st.pushQueue||{}; topupRequests=st.topupRequests||[]; auditLog=st.auditLog||[]; banned=st.banned||{}; topupAgents=st.topupAgents||{}; agentCharges=st.agentCharges||[]; adminPassHash=st.adminPassHash||null; superAdmins=st.superAdmins||{}; casinoConfig=st.casinoConfig||null; casinoLog=st.casinoLog||[]; casinoSessions=st.casinoSessions||{}; minesSessions=st.minesSessions||{}; giftRainSessions=st.giftRainSessions||{}; towerSessions=st.towerSessions||{}; threeSessions=st.threeSessions||{}; gamesConfig=st.gamesConfig||null; wealthLevelConfig=st.wealthLevelConfig||null; migrations=st.migrations||{}; processedOps=st.processedOps||{}; contestClaims=st.contestClaims||{}; rewardClaims=st.rewardClaims||{}; serverEnvelopes=st.serverEnvelopes||{}; gameStatsStore=st.gameStatsStore||null; lampRooms=st.lampRooms||{}; level100Log=st.level100Log||[]; socialTasks=st.socialTasks||null; socialClaims=st.socialClaims||{}; inviteConfig=st.inviteConfig||null; invites=st.invites||{}; youtubeConfig=st.youtubeConfig||null; youtubePerms=st.youtubePerms||{}; youtubeLog=st.youtubeLog||[]; salaryConfig=st.salaryConfig||null; salaryPayouts=st.salaryPayouts||{}; idAliases=st.idAliases||{};securityState={ownerTv:1,lastBackupAt:0,...(st.securityState||{})}; ensureKnownIdAliases(); blocks=Object.fromEntries(Object.entries(st.blocks||{}).map(([k,v])=>[k,new Set(v)])); }

/* ===== Money audit: idempotency, ownership, rankings, contest, stats =====
   Every money-moving operation may carry operationId (also accepted:
   opId/clientRequestId/requestId/idempotencyKey or Idempotency-Key header).
   A repeated operationId for the same user+kind returns the stored result
   and never debits/credits twice. Ledger entry ids are unique: pushLedger
   drops a second entry with an id that already exists. */
function cleanOpId(v){ const x=String(v||'').trim().slice(0,120); return /^[A-Za-z0-9._:\-]+$/.test(x)?x:null; }
function opIdFromReq(req){ const b=(req&&req.body)||{}; return cleanOpId(b.operationId||b.opId||b.clientRequestId||b.requestId||b.idempotencyKey||(req&&req.headers&&req.headers['idempotency-key'])); }
function opKey(kind,userId,opId){ return kind+':'+String(userId)+':'+opId; }
function processedResult(kind,userId,opId){ if(!opId) return null; const r=processedOps[opKey(kind,userId,opId)]; return r?JSON.parse(JSON.stringify(r.result)):null; }
function rememberProcessed(kind,userId,opId,result){
  if(!opId) return result;
  processedOps[opKey(kind,userId,opId)]={at:Date.now(),result:JSON.parse(JSON.stringify(result,(k,v)=>(k==='photo'||(typeof v==='string'&&v.length>10000))?undefined:v))}; /* AUDIT4 */
  const keys=Object.keys(processedOps);
  if(keys.length>20000){ keys.sort((a,b)=>(processedOps[a].at||0)-(processedOps[b].at||0)); for(const k of keys.slice(0,keys.length-20000)) delete processedOps[k]; }
  return result;
}
function pushLedger(entry){
  if(!entry||!entry.id) return null;
  const existing=ledger.find(e=>e.id===entry.id);
  if(existing) return existing;
  ledger.push(entry); return entry;
}
function ensureAccount(id){
  id=String(id); if(['__proto__','constructor','prototype'].includes(id)) id='invalid'; /* AUDIT4 */
  accounts[id]=accounts[id]||{coins:0,diamonds:0,name:(authAccounts[id]&&authAccounts[id].name)||null,photo:null,updatedAt:Date.now()};
  if(!Number.isFinite(Number(accounts[id].coins))) accounts[id].coins=0;
  accounts[id].diamonds=Math.max(0,Math.floor(Number(accounts[id].diamonds)||0)); /* HALA_DIAMONDS_V1 */
  return accounts[id];
}
function monthlyTopupCoins(id,since){
  const from=since||(Date.now()-30*24*60*60*1000);
  return ledger.filter(e=>String(e.userId)===String(id)&&e.at>=from&&['topup','agent-topup'].includes(e.type))
    .reduce((sum,e)=>sum+Math.max(0,Number(e.amount)||0),0);
}
function topupLeader(femaleOnly,since){
  const from=since||(Date.now()-30*24*60*60*1000); const totals={};
  for(const e of ledger){
    if(e.at<from||!['topup','agent-topup'].includes(e.type)) continue;
    if(femaleOnly){
      const a=authAccounts[e.userId];
      const g=String((a&&a.gender)||(accounts[e.userId]&&accounts[e.userId].gender)||'').toLowerCase();
      if(!['female','f','girl','أنثى','بنت'].includes(g)) continue;
    }
    totals[e.userId]=(totals[e.userId]||0)+Math.max(0,Number(e.amount)||0);
  }
  const ranked=Object.entries(totals).sort((a,b)=>b[1]-a[1]);
  return ranked.length&&ranked[0][1]>0?{id:String(ranked[0][0]),coins:ranked[0][1]}:null;
}
const VIP_TIERS_SERVER=[
  {id:'bronze',level:1,name:'VIP 1 · برونزي',price:5000},
  {id:'silver',level:2,name:'VIP 2 · فضي',price:15000},
  {id:'gold',level:3,name:'VIP 3 · ذهبي',price:30000},
  {id:'platinum',level:4,name:'VIP 4 · بلاتيني',price:60000},
  {id:'royal',level:5,name:'VIP 5 · ملكي',price:120000}];
function serverVipLevel(id){
  id=String(id); if(id==='1') return 5;
  const a=accounts[id]||{}; const vipExpired=!!(a.vipExpiresAt&&a.vipExpiresAt<=Date.now());
  let lvl=vipExpired?0:Math.min(5,Math.max(0,Math.floor(Number(a.vip)||0))); /* AUDIT5: expired VIP stays expired */
  const tier=VIP_TIERS_SERVER.find(t=>t.id===a.vipTier); if(tier&&!vipExpired) lvl=Math.max(lvl,tier.level);
  const grants=Array.isArray(a.grants)?a.grants:[];
  if(grants.includes('vip5')||grants.includes('st_frame_vip5')) lvl=Math.max(lvl,5);
  for(const t of VIP_TIERS_SERVER) if(grants.includes('vip'+t.level)) lvl=Math.max(lvl,t.level);
  return lvl;
}
/* Server price catalog (mirrors the client store; client-sent prices are
   never trusted). exclusive = not for sale, eligibility checked server-side. */
const STORE_CATALOG={
  st_frame_vip5:{name:'إطار VIP5 الملكي',price:0,exclusive:'vip5'},
  st_frame_welcome_lion:{name:'إطار الأسد الترحيبي',price:0,exclusive:'welcome'},
  st_frame_queen:{name:'إطار الملكة الذهبي',price:150000,days:30},
  st_frame_top1:{name:'إطار بطل الشحن الشهري TOP1',price:0,exclusive:'top1'},
  st_frame_top_girl:{name:'عرش ملكة الشحن',price:0,exclusive:'top-girl'},
  st_frame_walaa:{name:'إطار Walaa الخاص',price:0,exclusive:'walaa'},
  st_frame_agency:{name:'إطار وكالة المضيفين',price:0,exclusive:'agency'},
  st_frame_3d_crown:{name:'إطار التاج الذهبي 3D',price:90000,days:30},
  st_frame_old_halo:{name:'هالة النور الذهبية',price:100000},
  st_frame_old_rock:{name:'إطار صخرة الروك',price:200000},
  st_frame_old_dragon:{name:'إطار تنين النار',price:400000},
  st_frame_old_sapphire:{name:'إطار حارس الياقوت',price:600000},
  st_frame_gif_diamond:{name:'إطار أجنحة الماس',price:250000},
  st_frame_gif_hearts:{name:'إطار القلوب الذهبية',price:250000},
  st_frame_gif_fox:{name:'إطار الملك الثعلب',price:350000},
  st_frame_gif_lion:{name:'إطار الأسد الأزرق',price:350000},
  st_frame_gif_agency:{name:'إطار الوكالة الرسمي',price:300000},
  st_frame_gif_pinkqueen:{name:'إطار الملكة الوردية',price:300000},
  st_frame_gif_queengold:{name:'إطار الملكة الذهبية المتحرك',price:300000},
  st_frame_gif_royalred:{name:'إطار الملكي الأحمر',price:400000},
  st_frame_gif_superadmin:{name:'إطار السوبر أدمن',price:500000},
  st_frame_gif_throne:{name:'إطار العرش الأبيض',price:400000},
  st_entry_none:{name:'بدون دخولية',price:0},
  st_entry_chess_king:{name:'ملك الشطرنج',price:0,exclusive:'chess-king'},
  st_entry_horse_king:{name:'الحصان الملكي',price:300000},
  st_entry_3d_goldcar:{name:'سيارة ذهبية 3D',price:150000},
  st_entry_3d_horse:{name:'حصان 3D',price:180000},
  st_entry_3d_dragon:{name:'تنين 3D',price:260000},
  st_entry_3d_palace:{name:'قصر حلا الملكي 3D',price:320000},
  st_entry_3d_fireworks:{name:'سماء حلا النارية 3D',price:120000},
  st_entry_3d_crown:{name:'تاج الملوك 3D',price:200000},
  st_entry_3d_yacht:{name:'يخت حلا اللازوردي 3D',price:380000},
  st_entry_3d_plane:{name:'طائرة حلا الخاصة 3D',price:450000},
  st_bubble_rose:{name:'فقاعة وردية',price:50000},st_bubble_gold:{name:'فقاعة ذهبية',price:100000},
  st_bubble_neon:{name:'فقاعة نيون',price:200000},st_bubble_royal:{name:'فقاعة ملكية',price:400000},
  st_luck_green:{name:'بطاقة الحظ الخضراء',price:60000},st_luck_treasure:{name:'بطاقة الكنز',price:120000},
  st_luck_diamond:{name:'بطاقة الماس',price:300000},st_luck_king:{name:'بطاقة الملك',price:500000},
  st_bg_default:{name:'الخلفية الافتراضية',price:0}, /* HALA_KAITO_FREE_BG_V1 */ st_bg_night:{name:'خلفية ليل الشام',price:70000},st_bg_sunset:{name:'خلفية غروب وردي',price:140000},
  st_bg_sea:{name:'خلفية بحر الياقوت',price:280000},st_bg_palace:{name:'خلفية قصر ذهبي',price:480000},
  st_medal_star:{name:'وسام النجم',price:50000},st_medal_generous:{name:'وسام الكرم',price:150000},
  st_medal_hero:{name:'وسام البطل',price:300000},st_medal_king:{name:'وسام الملك',price:600000},
  st_title_star:{name:'لقب نجم السهرة',price:60000},st_title_voice:{name:'لقب صوت الشام',price:160000},
  st_title_king:{name:'لقب ملك الغرف',price:320000},st_title_legend:{name:'لقب أسطورة حلا',price:600000},
  st_wave_rose:{name:'موجة وردية',price:50000},st_wave_gold:{name:'موجة ذهبية',price:120000},
  st_wave_neon:{name:'موجة نيون',price:240000},st_wave_royal:{name:'موجة ملكية',price:420000}};
function exclusiveEligible(id,exclusive){
  id=String(id); const grants=(accounts[id]&&accounts[id].grants)||[];
  switch(exclusive){
    case 'welcome': return true;
    case 'vip5': return id==='1'||serverVipLevel(id)>=5;
    case 'walaa': return id==='2';
    case 'agency': return id==='1'||Object.values(agencies).some(a=>String(a.ownerId)===id);
    case 'top1': { const top=topupLeader(false); return id==='1'||(!!top&&top.id===id); }
    case 'top-girl': { const top=topupLeader(true); return id==='1'||(!!top&&top.id===id); }
    case 'chess-king': return id==='1'||grants.includes('chess-king')||grants.includes('st_entry_chess_king')||monthlyTopupCoins(id)>=30000000;
    default: return false;
  }
}
function ownershipOf(id){
  id=String(id); const a=ensureAccount(id);
  a.owned=(a.owned&&typeof a.owned==='object')?a.owned:{};
  const now=Date.now(); const owned={};
  for(const [pid,rec] of Object.entries(a.owned)){
    if(rec&&rec.expiresAt&&rec.expiresAt<=now) continue;
    owned[pid]=rec||{at:null};
  }
  for(const g of (Array.isArray(a.grants)?a.grants:[])){
    if(STORE_CATALOG[g]&&!owned[g]) owned[g]={at:null,grant:true};
    if(g==='chess-king'&&!owned.st_entry_chess_king) owned.st_entry_chess_king={at:null,grant:true};
    if(g==='vip5'&&!owned.st_frame_vip5) owned.st_frame_vip5={at:null,grant:true};
  }
  if(id==='1'){ owned.st_frame_vip5=owned.st_frame_vip5||{at:null,owner:true}; owned.st_entry_chess_king=owned.st_entry_chess_king||{at:null,owner:true}; }
  const active=(a.active&&typeof a.active==='object')?a.active:{};
  const inventory={};
  if(a.inventory&&typeof a.inventory==='object')
    for(const [gid,n] of Object.entries(a.inventory)){ const c=Math.max(0,Math.floor(Number(n)||0)); if(c>0) inventory[gid]=c; }
  const vipHistory=ledger.filter(e=>(e.type==='vip-purchase'&&String(resolveAccountId(e.userId))===id)||(e.type==='vip-gift'&&(String(resolveAccountId(e.userId))===id||String(resolveAccountId(e.toId||''))===id)))
    .slice(-50).reverse().map(e=>({id:e.id,ref:e.id,at:e.at,type:e.type,tier:e.note||'VIP',price:Math.abs(Number(e.amount)||0),durationDays:30,
      expiresAt:(e.at||0)+30*864e5,
      kind:e.type==='vip-purchase'?'تفعيل':(String(resolveAccountId(e.toId||''))===id?'وصلتك هدية':'إهداء'),toId:e.toId||null,fromId:e.type==='vip-gift'?String(e.userId):null}));
  const vipLvlNow=serverVipLevel(id);
  const vipCurrent=vipLvlNow?{level:vipLvlNow,tier:(VIP_TIERS_SERVER[vipLvlNow-1]||{}).name||('VIP '+vipLvlNow),
    price:(VIP_TIERS_SERVER[vipLvlNow-1]||{}).price||0,durationDays:30,
    since:vipHistory.length?vipHistory[0].at:(a.updatedAt||null),
    expiresAt:vipHistory.length?vipHistory[0].expiresAt:null}:null;
  return {owned,active,activeFrame:active.frame||null,activeEntrance:active.entry||null,inventory,vipHistory,vipCurrent,
    vip:serverVipLevel(id),vipTier:a.vipTier||(serverVipLevel(id)?VIP_TIERS_SERVER[serverVipLevel(id)-1].id:null),
    grants:Array.isArray(a.grants)?a.grants:[]};
}
function ownsProduct(id,productId){
  const prod=Object.prototype.hasOwnProperty.call(STORE_CATALOG,productId)?STORE_CATALOG[productId]:null; if(!prod) return false;
  if(prod.exclusive) return exclusiveEligible(id,prod.exclusive);
  return !!ownershipOf(id).owned[productId];
}
/* Rankings: built from ledger activity in the period, never from balances.
   Scores are bucketed so no exact coin amount (and no balance) is exposed. */
function scoreBucket(score){
  score=Math.max(0,Math.floor(Number(score)||0));
  const steps=[0,1000,5000,10000,25000,50000,100000,250000,500000,1000000,2500000,5000000,10000000,25000000,50000000,100000000,250000000,500000000,1000000000];
  const fmtStep=v=>v>=1000000?((v/1000000)%1?(v/1000000).toFixed(1):(v/1000000))+'M':v>=1000?(v/1000)+'K':String(v);
  let i=0; for(let k=0;k<steps.length;k++) if(score>=steps[k]) i=k;
  const lo=steps[i], hi=steps[i+1];
  const label=hi?('نطاق '+fmtStep(lo)+' – '+fmtStep(hi)):('نطاق '+fmtStep(lo)+'+');
  return {bucket:lo,label};
}
function rankingData(period,category,limit,myId){
  const now=new Date(); let since;
  if(period==='all'){ since=0; }
  else if(period==='monthly'){ since=new Date(now.getFullYear(),now.getMonth(),1).getTime(); }
  else if(period==='weekly'){ since=Date.now()-7*864e5; }
  else { const d=new Date(now); d.setHours(0,0,0,0); since=d.getTime(); period='daily'; }
  const totals={};
  const isTestAcct=(uid)=>{ uid=String(uid); if(uid==='1') return false;
    const nm=String((authAccounts[uid]&&authAccounts[uid].name)||(accounts[uid]&&accounts[uid].name)||'');
    if(/فحص|تجريبي|test|demo/i.test(nm)) return true;
    return !authAccounts[uid]&&!nm; };
  const add=(uid,amt)=>{ uid=String(resolveAccountId(String(uid||''))); if(!uid||!(amt>0)||isTestAcct(uid)) return; totals[uid]=(totals[uid]||0)+amt; };
  for(const e of ledger){
    if(e.at<since) continue;
    const amt=Math.abs(Number(e.amount)||0);
    const giftVal=Math.max(amt,Math.floor(Number(e.giftValue)||0));
    if(category==='support'){ if(e.type==='gift-send') add(e.userId,giftVal); }
    else if(category==='attraction'){ if(e.type==='gift-host-60') add(e.userId,Math.max(Math.floor(Number(e.giftValue)||0),amt/0.6)); }
    else if(category==='charge'){ if(['topup','agent-topup'].includes(e.type)) add(e.userId,amt); }
    else if(category==='cup'){
      if(e.type==='gift-send') add(e.userId,giftVal);
      else if(e.type==='gift-host-60') add(e.userId,amt/0.6);
    }
    else if(category==='wealth'){
      // Wealth activity in a period = real coin volume (top-ups in +
      // gifts/purchases/VIP spent + prizes). Never the exact balance:
      // spending 20,100 in a day must land in the 10K-25K range.
      if(['topup','agent-topup','contest-prize','admin-adjust','adjust','lamp','level-reward','envelope'].includes(e.type)&&Number(e.amount)>0) add(e.userId,amt);
      else if(e.type==='gift-send') add(e.userId,giftVal);
      else if(['purchase','purchase-gift','vip-purchase','vip-gift','inventory-buy'].includes(e.type)) add(e.userId,amt);
      else if(/^(casino|mini)-.*-win$/.test(e.type||'')) add(e.userId,amt);
    }
    else { if(['topup','agent-topup'].includes(e.type)&&String(e.userId)!=='1') add(e.userId,amt); }
  }
  if(period==='all'&&['support','attraction','charge'].includes(category)){
    const kind=category==='attraction'?'charm':category;
    for(const uid of Object.keys(accounts)){ const pts=levels100Of(uid)[kind].points; if(pts>0&&!isTestAcct(uid)) totals[uid]=Math.max(totals[uid]||0,pts*100); }
  }
  const sorted=Object.entries(totals).filter(([,v])=>v>0).sort((a,b)=>b[1]-a[1]);
  const myRank=myId?((sorted.findIndex(([id])=>String(id)===String(resolveAccountId(String(myId))))+1)||null):null;
  const myScore=myId?Math.floor(totals[String(resolveAccountId(String(myId)))]||0):0;
  const myPoints=['support','attraction','charge','topup'].includes(category)?Math.floor(myScore/100):null;
  const rows=sorted.slice(0,Math.min(50,Math.max(1,limit||50)))
    .map(([id,score],i)=>{ const sb=scoreBucket(score); return {
      rank:i+1,id,name:(authAccounts[id]&&authAccounts[id].name)||(accounts[id]&&accounts[id].name)||('آيدي '+id),
      photo:((accounts[id]&&accounts[id].photo)&&!String(accounts[id].photo).startsWith('data:'))?accounts[id].photo:null, /* AUDIT5 lightness */
      level:(typeof userLevels==='function'?userLevels(id).main.level:null),
      vip:serverVipLevel(id),badges:badgesPublic(id),points:null, /* AUDIT5 exact points = exact coins/100, bucket label only */scoreBucket:sb.bucket,scoreLabel:sb.label,rangeLabel:sb.label}; });
  return {rows,myRank,total:sorted.length,myScore,myPoints};
}
function rankingRows(period,category,limit){ return rankingData(period,category,limit,null).rows; }
/* Real games stats: persistent aggregate (casinoLog is capped, stats are not),
   backfilled once from the existing log. */
function emptyGameStat(){ return {plays:0,wagered:0,paidOut:0,houseProfit:0,wins:0,losses:0,draws:0,players:0,lastAt:null}; }
function gameStats(){
  if(!gameStatsStore||typeof gameStatsStore!=='object') gameStatsStore={games:{},users:{},backfilled:false};
  if(!gameStatsStore.games) gameStatsStore.games={};
  if(!gameStatsStore.users) gameStatsStore.users={};
  if(!gameStatsStore.backfilled){
    for(const e of casinoLog) recordGameStat(e,true);
    gameStatsStore.backfilled=true;
  }
  if(!gameStatsStore.bestMultBackfilled){
    for(const e of casinoLog){
      if(!e.userId||!(Number(e.bet)>0)) continue;
      const u=gameStatsStore.users[e.userId];
      if(u) u.bestMult=Math.max(u.bestMult||0,(Number(e.payout)||0)/Number(e.bet));
    }
    gameStatsStore.bestMultBackfilled=true;
  }
  return gameStatsStore;
}
function recordGameStat(e,backfill){
  if(!gameStatsStore||typeof gameStatsStore!=='object') gameStatsStore={games:{},users:{},backfilled:!!backfill};
  const st=gameStatsStore;
  const g=st.games[e.game]=st.games[e.game]||emptyGameStat();
  const bet=Math.max(0,Math.floor(Number(e.bet)||0)), pay=Math.max(0,Math.floor(Number(e.payout)||0));
  g.plays++; g.wagered+=bet; g.paidOut+=pay; g.houseProfit+=bet-pay; g.lastAt=e.at||Date.now();
  if(pay>bet) g.wins++; else if(pay<bet) g.losses++; else g.draws++;
  if(e.userId){
    const u=st.users[e.userId]=st.users[e.userId]||{plays:0,wagered:0,paidOut:0,net:0,wins:0,losses:0,draws:0,bestMult:0,byGame:{}};
    u.plays++; u.wagered+=bet; u.paidOut+=pay; u.net+=pay-bet;
    if(bet>0) u.bestMult=Math.max(u.bestMult||0,pay/bet);
    if(pay>bet) u.wins++; else if(pay<bet) u.losses++; else u.draws++;
    const ug=u.byGame[e.game]=u.byGame[e.game]||emptyGameStat();
    ug.plays++; ug.wagered+=bet; ug.paidOut+=pay; ug.houseProfit+=bet-pay; ug.lastAt=e.at||Date.now();
    if(pay>bet) ug.wins++; else if(pay<bet) ug.losses++; else ug.draws++;
  }
}
/* Temporary test room: deleted by migration and never re-registrable. */
const TEMP_ROOM_NAME='فحص مؤقت لا تدخل';
const BLOCKED_ROOM_NAMES=new Set([TEMP_ROOM_NAME,'فحص حذف مؤقت']);
function isBlockedRoomName(name){ return BLOCKED_ROOM_NAMES.has(String(name||'').trim()); }
function purgeTempRooms(){
  let removed=0;
  for(const [rid,r] of Object.entries(roomRegistry)){
    if(r&&isBlockedRoomName(r.name)){ delete roomRegistry[rid]; removed++; }
  }
  return removed;
}
function runTempRoomMigration(){
  const removed=purgeTempRooms();
  if(!migrations['delete-temp-rooms-20261221b']||removed){
    migrations['delete-temp-rooms-20261221b']={at:Date.now(),removed};
    if(removed) audit('room-delete-temp','blocked test rooms x'+removed);
    scheduleSave();
  }
  return removed;
}

let saveChain=Promise.resolve(); let saveDirtySince=0; /* AUDIT5 max-wait */ function queueSave(fn){ const run=()=>fn(); saveChain=saveChain.then(run,run); return saveChain; } /* AUDIT4 serialize snapshots */
async function saveNow(){ if(!dbPool) return true; clearTimeout(saveTimer); return queueSave(async()=>{ try{ await dbPool.query('INSERT INTO hala_kv(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value',['state',JSON.stringify(snapshotState())]); dbHealthy=true; dbLastSaveOkAt=Date.now(); dbLastSaveError=''; return true; }catch(e){ dbHealthy=false; dbLastSaveError=String(e&&e.message||e).slice(0,200); console.error('db saveNow failed',e.message); return false; } }); } /* HALA_BAN_FIX6_V1 AUDIT4 */
function scheduleSave(){ if(!dbPool) return; const nowMs=Date.now(); if(!saveDirtySince) saveDirtySince=nowMs;
  const waitMs=Math.max(0,Math.min(800,5000-(nowMs-saveDirtySince))); /* AUDIT5: never starve the save */
  clearTimeout(saveTimer); saveTimer=setTimeout(()=>{ saveDirtySince=0; queueSave(async()=>{ try{ await dbPool.query('INSERT INTO hala_kv(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value',['state',JSON.stringify(snapshotState())]); if(dbHealthy!==true) console.log('db save ok'); dbHealthy=true; dbLastSaveOkAt=Date.now(); dbLastSaveError=''; }catch(e){ dbHealthy=false; dbLastSaveError=String(e&&e.message||e).slice(0,200); console.error('db save failed',e.message); } }); },800); } /* AUDIT4 */
async function initDb(){ if(!process.env.DATABASE_URL) { console.log('No DATABASE_URL: in-memory state only'); return; } try{ const {Pool}=require('pg'); dbPool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL.includes('railway')?{rejectUnauthorized:false}:undefined}); await dbPool.query('CREATE TABLE IF NOT EXISTS hala_kv(key TEXT PRIMARY KEY,value JSONB NOT NULL)'); const r=await dbPool.query('SELECT value FROM hala_kv WHERE key=$1',['state']); if(r.rows[0]) applyState(r.rows[0].value); console.log('Postgres persistence ready'); }catch(e){ console.error('db init failed',e.message); dbPool=null; } }
async function maybeDailyBackup(force){ /* HALA_SECURITY_HARDEN_V1: rotating daily snapshots, retain 7 */
 if(!dbPool)return false;const now=Date.now();if(!force&&now-(Number(securityState.lastBackupAt)||0)<20*3600000)return false;
 try{const value=JSON.stringify(snapshotState());if(value.length>20*1024*1024){console.error('daily backup skipped: state too large');return false;}
 const key='state-backup-'+new Date(now).toISOString().slice(0,10);
 await dbPool.query('INSERT INTO hala_kv(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value',[key,value]);
 await dbPool.query("DELETE FROM hala_kv WHERE key LIKE 'state-backup-%' AND key NOT IN (SELECT key FROM hala_kv WHERE key LIKE 'state-backup-%' ORDER BY key DESC LIMIT 7)");
 securityState.lastBackupAt=now;scheduleSave();return true;}catch(e){console.error('daily backup failed',e.message);return false;}
}
setInterval(()=>{maybeDailyBackup(false).catch(()=>{});},3600000).unref?.(); setTimeout(()=>{maybeDailyBackup(false).catch(()=>{});},60000).unref?.();
// One-time owner-ordered grant (2026-12-20): +1,000,000,000 coins to ID 2.
// Idempotent: the persisted migrations flag and the deterministic ledger id
// are saved in the same Postgres snapshot as the balance, so a restart
// before the save flushes replays credit+flag together and the grant lands
// exactly once. If ID 2 is not present yet, nothing is marked done and the
// caller retries.
const ID2_GRANT_KEY='id2-coins-1b-20261220';
function runId2CoinGrant(){
  if(migrations[ID2_GRANT_KEY]) return true;
  if(!authAccounts['2']) return false;
  accounts['2']=accounts['2']||{coins:0,name:authAccounts['2'].name||null,photo:null,updatedAt:Date.now()};
  if(!ledger.some(e=>e.id===ID2_GRANT_KEY)){
    accounts['2'].coins=(Number(accounts['2'].coins)||0)+1000000000;
    pushLedger({id:ID2_GRANT_KEY,userId:'2',amount:1000000000,type:'admin-adjust',note:'owner grant 2026-12-20',at:Date.now()});
    audit('adjust','2 +1000000000 (one-time grant)');
  }
  accounts['2'].updatedAt=Date.now();
  migrations[ID2_GRANT_KEY]={at:Date.now(),amount:1000000000,userId:'2'};
  scheduleSave();
  try{ notifyBalance('2',1000000000,'admin-adjust'); }catch(e){}
  console.log('One-time grant applied: ID 2 +1000000000 coins');
  return true;
}

// Removed games (owner order 2026-12-20): مطر الهدايا + جواهر deleted.
// In-flight gift-rain rounds had their entry escrowed (deducted at start,
// never settled), so refund the full entry once; deterministic ledger ids
// plus the single snapshot save make a restart-before-flush replay safe.
// casinoLog/ledger history is deliberately preserved.
const REMOVED_GAMES_KEY='removed-gift-rain-jewels-20261220';
function runRemovedGamesCleanup(){
  if(migrations[REMOVED_GAMES_KEY])return; // games re-added 2026-12-20 (four games)
  let changed=false;
  if(casinoConfig&&casinoConfig.games){for(const g of ['gift-rain','jewels'])if(casinoConfig.games[g]){delete casinoConfig.games[g];changed=true;}}
  for(const [uid,sess] of Object.entries(giftRainSessions||{})){
    if(sess&&sess.status==='playing'&&Number(sess.bet)>0){
      const bet=Math.floor(Number(sess.bet));
      const lid='gift-rain-refund-'+uid+'-'+(sess.reqId||sess.startedAt||'round');
      if(!ledger.some(e=>e.id===lid)){
        accounts[uid]=accounts[uid]||{coins:0,name:(authAccounts[uid]&&authAccounts[uid].name)||null};
        accounts[uid].coins=(Number(accounts[uid].coins)||0)+bet;
        accounts[uid].updatedAt=Date.now();
        pushLedger({id:lid,userId:uid,amount:bet,type:'casino-gift-rain-refund',note:'استرجاع رهان مطر الهدايا بعد حذف اللعبة',at:Date.now()});
        audit('gift-rain-refund',uid+' +'+bet);
        try{ notifyBalance(uid,bet,'casino-gift-rain-refund'); }catch(e){}
        console.log('Gift-rain refund: ID '+uid+' +'+bet+' coins');
      }
    }
    changed=true;
  }
  if(Object.keys(giftRainSessions||{}).length)giftRainSessions={};
  if(!migrations[REMOVED_GAMES_KEY]){migrations[REMOVED_GAMES_KEY]={at:Date.now()};changed=true;}
  if(changed)scheduleSave();
}
// Save after every mutating API request.
app.use((req,res,next)=>{ if(req.method!=='GET') res.on('finish',()=>{ if(res.statusCode<400) scheduleSave(); }); next(); }); /* AUDIT5 */

function sanitizeMeta(meta) {
  if (!meta || typeof meta !== 'object') return null;
  const out = {};
  for (const [k, v] of Object.entries(meta).slice(0, 12)) { if(['__proto__','constructor','prototype','royalBadge','accountId','id','name','userId','role','vip','level','badges'].includes(k)) continue; /* AUDIT4 identity fields server-only */
    if (typeof v === 'string') out[String(k).slice(0, 30)] = v.replace(/[<>]/g,'').slice(0, k === 'flag' ? 8 : 80);
    else if (typeof v === 'number' || typeof v === 'boolean') out[String(k).slice(0, 30)] = v;
  }
  return Object.keys(out).length ? out : null;
}

/* HALA_DEVICE_NETWORK_V1: admin-only device/network info.
   Browsers may expose model via UA-CH (Chrome/Android) and network via
   navigator.connection; iOS/Safari usually hide both. Never put this in
   room meta: meta is broadcast to other room users. */
function cleanDeviceText(v,max=80){ const t=String(v||'').replace(/[\u0000-\u001f<>]/g,' ').trim().slice(0,max); return t||null; }

/* HALA_DEVICE_INFO_V2: friendly phone name + country/ISP from the IP itself.
   Browsers hide carrier + exact model name and often report only a code
   (M2103K19C) or a fake "K"; the IP still tells country + internet company.
   Country/ISP come from ipwho.is (free, no key), cached per IP, admin-only. */
const DEVICE_MODEL_NAMES={
  'M2103K19C':'Xiaomi Redmi Note 10 5G','M2103K19G':'Xiaomi Redmi Note 10 5G',
  'M2103K19I':'Xiaomi Redmi Note 10T 5G','M2101K6G':'Xiaomi Redmi Note 10 Pro',
  'M2101K7AG':'Xiaomi Redmi Note 10','M2101K7BG':'Xiaomi Redmi Note 10S',
  'RMX3636':'realme 11 4G','RMX3710':'realme C55','RMX3834':'realme C67',
  'SM-A165':'Samsung Galaxy A16','SM-A166':'Samsung Galaxy A16 5G',
  'SM-A155':'Samsung Galaxy A15','SM-A156':'Samsung Galaxy A15 5G',
  'SM-A145':'Samsung Galaxy A14','SM-A146':'Samsung Galaxy A14 5G',
  'SM-A055':'Samsung Galaxy A05','SM-A065':'Samsung Galaxy A06',
  'SM-S918':'Samsung Galaxy S23 Ultra','SM-S928':'Samsung Galaxy S24 Ultra',
  'SM-S938':'Samsung Galaxy S25 Ultra','SM-A356':'Samsung Galaxy A35 5G',
  'SM-A556':'Samsung Galaxy A55 5G','SM-A546':'Samsung Galaxy A54 5G'
};
function friendlyModelName(model){
  const m=String(model||'').trim(); if(!m) return null;
  if(/^(k|android|mobile|wv)$/i.test(m)) return null; // Chrome's fake model
  const up=m.toUpperCase();
  if(DEVICE_MODEL_NAMES[up]) return DEVICE_MODEL_NAMES[up];
  for(const k of Object.keys(DEVICE_MODEL_NAMES)) if(up.startsWith(k)) return DEVICE_MODEL_NAMES[k];
  if(/^RMX\d/i.test(m)) return 'realme '+m;
  if(/^CPH\d/i.test(m)) return 'OPPO '+m;
  if(/^SM-/i.test(m)) return 'Samsung Galaxy '+m;
  if(/^(M\d{4}|2[123]\d{3}[A-Z])/i.test(m)) return 'Xiaomi/Redmi '+m;
  if(/^V\d{4}/i.test(m)) return 'vivo '+m;
  return m;
}
const COUNTRY_AR={DE:'ألمانيا',SY:'سوريا',EG:'مصر',TR:'تركيا',SA:'السعودية',AE:'الإمارات',IQ:'العراق',LB:'لبنان',JO:'الأردن',PS:'فلسطين',KW:'الكويت',QA:'قطر',BH:'البحرين',OM:'عُمان',YE:'اليمن',LY:'ليبيا',TN:'تونس',DZ:'الجزائر',MA:'المغرب',SD:'السودان',NL:'هولندا',SE:'السويد',FR:'فرنسا',GB:'بريطانيا',US:'أمريكا',AT:'النمسا',CH:'سويسرا',BE:'بلجيكا',DK:'الدنمارك',NO:'النرويج',FI:'فنلندا',IT:'إيطاليا',ES:'إسبانيا',GR:'اليونان',CY:'قبرص'};
function flagEmoji(code){ const c=String(code||'').toUpperCase(); if(!/^[A-Z]{2}$/.test(c)) return null; return String.fromCodePoint(0x1F1E6+c.charCodeAt(0)-65,0x1F1E6+c.charCodeAt(1)-65); }
function clientIpFromHeaders(headers={}){
  const parts=String(headers['x-forwarded-for']||'').split(',').map(x=>x.trim()).filter(Boolean);
  let ip=parts.length?parts[parts.length-1]:''; /* AUDIT4: last = appended by our one trusted proxy; first is attacker-controlled */
  ip=ip.replace(/^::ffff:/i,'');
  if(ip&&!require('net').isIP(ip)) return null;
  if(!ip||/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|localhost)/i.test(ip)) return null;
  return ip.slice(0,45);
}
const ipInfoCache=new Map(); // ip -> {at, info|null}
function lookupIpInfo(ip){
  if(!ip) return Promise.resolve(null);
  const hit=ipInfoCache.get(ip);
  if(hit&&Date.now()-hit.at<24*3600*1000) return Promise.resolve(hit.info);
  if(hit&&hit.pending) return hit.pending;
  const pending=(async()=>{
    try{
      const r=await fetch('https://ipwho.is/'+encodeURIComponent(ip),{signal:AbortSignal.timeout(4000)});
      const j=await r.json();
      if(!j||j.success===false||!j.country_code) throw new Error('no geo');
      const code=String(j.country_code).toUpperCase();
      const info={ipCountry:COUNTRY_AR[code]||cleanDeviceText(j.country),ipCountryCode:code,
        ipFlag:flagEmoji(code),ipCity:cleanDeviceText(j.city),
        isp:cleanDeviceText(j.connection&&(j.connection.isp||j.connection.org))};
      ipInfoCache.set(ip,{at:Date.now(),info}); return info;
    }catch(e){ ipInfoCache.set(ip,{at:Date.now()-23*3600*1000,info:null}); return null; }
  })();
  ipInfoCache.set(ip,{at:Date.now(),pending});
  return pending;
}
function deviceInfoFromHeaders(headers={}){
  const ua=String(headers['user-agent']||''); const out={};
  const modelHeader=cleanDeviceText(String(headers['sec-ch-ua-model']||'').replace(/^"|"$/g,''));
  if(modelHeader) out.model=modelHeader;
  const platHeader=cleanDeviceText(String(headers['sec-ch-ua-platform']||'').replace(/^"|"$/g,''));
  if(platHeader) out.platform=platHeader;
  if(!out.model){
    let m=ua.match(/Android[^;)]*;\s*([^;)]+?)(?:\s+Build\/|\))/i);
    if(m && !/^(wv|mobile)$/i.test(m[1].trim())) out.model=cleanDeviceText(m[1]);
    else if(/iPhone/i.test(ua)) out.model='iPhone';
    else if(/iPad/i.test(ua)) out.model='iPad';
  }
  if(!out.platform){
    if(/Android/i.test(ua)) out.platform='Android';
    else if(/iPhone|iPad|iPod/i.test(ua)) out.platform='iOS';
    else if(/Windows/i.test(ua)) out.platform='Windows';
    else if(/Mac OS X/i.test(ua)) out.platform='macOS';
    else if(/Linux/i.test(ua)) out.platform='Linux';
  }
  let v=ua.match(/Android\s+([0-9.]+)/i)||ua.match(/OS\s+([0-9_]+)\s+like Mac OS X/i);
  if(v) out.platformVersion=cleanDeviceText(v[1].replace(/_/g,'.'));
  let b=ua.match(/(Chrome|CriOS|Firefox|FxiOS|EdgA|SamsungBrowser)\/([0-9.]+)/i);
  if(b){ out.browser=cleanDeviceText(b[1]==='CriOS'?'Chrome':b[1]==='FxiOS'?'Firefox':b[1]==='EdgA'?'Edge':b[1]); out.browserVersion=cleanDeviceText(b[2]); }
  else if(/Safari\//i.test(ua)){ out.browser='Safari'; const sv=ua.match(/Version\/([0-9.]+)/i); if(sv) out.browserVersion=cleanDeviceText(sv[1]); }
  if(/Mobile|Android|iPhone/i.test(ua)) out.mobile=true;
  return out;
}
function sanitizeDeviceInfo(input,headers){
  const src=(input&&typeof input==='object')?input:{}; const out={...deviceInfoFromHeaders(headers||{})};
  for(const k of ['model','platform','platformVersion','architecture','bitness','browser','browserVersion','networkType','effectiveType','country','flag','device','os','entry','entryKind','timezone','language','carrier']){
    const v=cleanDeviceText(src[k]); if(v) out[k]=v;
  }
  if(typeof src.mobile==='boolean') out.mobile=src.mobile;
  if(typeof src.saveData==='boolean') out.saveData=src.saveData;
  for(const k of ['downlink','rtt']){ const n=Number(src[k]); if(Number.isFinite(n)&&n>=0&&n<100000) out[k]=Math.round(n*100)/100; }
  // Some Android Chrome builds report a generic/fake model; keep it honest.
  if(out.model && /^(android|mobile|wv|k)$/i.test(out.model)) delete out.model;
  // The Android app sends "Cellular · <carrier>"; split it into real fields.
  if(out.networkType){
    const cm=String(out.networkType).match(/^(cellular|wifi|wi-fi|ethernet)\s*[·|\-]\s*(.+)$/i);
    if(cm){ out.networkType=cm[1].toLowerCase().replace('wi-fi','wifi'); if(!out.carrier) out.carrier=cleanDeviceText(cm[2]); }
    else out.networkType=String(out.networkType).toLowerCase().replace('wi-fi','wifi');
  }
  const friendly=friendlyModelName(out.model||out.device);
  if(friendly) out.modelName=friendly;
  return Object.keys(out).length?out:null;
}
function saveDeviceInfo(userId,input,headers,source){
  const id=String(userId||''); if(!id) return null;
  const info=sanitizeDeviceInfo(input,headers)||{};
  const ip=clientIpFromHeaders(headers||{});
  if(!Object.keys(info).length&&!ip) return null;
  const prev=(authAccounts[id]&&authAccounts[id].deviceInfo)||(accounts[id]&&accounts[id].deviceInfo)||{};
  const merged={...prev,...info,updatedAt:Date.now(),source:cleanDeviceText(source,30)||prev.source||null};
  if(ip&&ip!==prev.ip){ merged.ip=ip; delete merged.ipCountry; delete merged.ipCountryCode; delete merged.ipFlag; delete merged.ipCity; delete merged.isp; }
  if(authAccounts[id]) authAccounts[id].deviceInfo=merged;
  if(accounts[id]) accounts[id].deviceInfo=merged;
  if(authAccounts[id]||accounts[id]) scheduleSave();
  if(ip&&(!merged.ipCountry||ip!==prev.ip)){
    lookupIpInfo(ip).then(geo=>{
      if(!geo) return;
      const cur=(authAccounts[id]&&authAccounts[id].deviceInfo)||(accounts[id]&&accounts[id].deviceInfo);
      if(!cur||cur.ip!==ip) return; // moved on meanwhile; don't stamp stale geo
      Object.assign(cur,geo);
      if(authAccounts[id]) authAccounts[id].deviceInfo=cur;
      if(accounts[id]) accounts[id].deviceInfo=cur;
      scheduleSave();
    }).catch(()=>{});
  }
  return merged;
}
function deviceInfoOf(id){
  const d=(authAccounts[id]&&authAccounts[id].deviceInfo)||(accounts[id]&&accounts[id].deviceInfo)||null;
  if(!d) return null;
  const out={...d};
  if(!out.modelName){ const f=friendlyModelName(out.model||out.device); if(f) out.modelName=f; }
  /* Old records (before V2) have a stored IP but no country yet: fill it
     in on read so the admin profile shows country/city/ISP without the
     user having to reopen the app first. */
  if(out.ip&&!out.ipCountry){
    lookupIpInfo(out.ip).then(geo=>{
      if(!geo) return;
      const cur=(authAccounts[id]&&authAccounts[id].deviceInfo)||(accounts[id]&&accounts[id].deviceInfo);
      if(!cur||cur.ip!==out.ip||cur.ipCountry) return;
      Object.assign(cur,geo);
      if(authAccounts[id]) authAccounts[id].deviceInfo=cur;
      if(accounts[id]) accounts[id].deviceInfo=cur;
      scheduleSave();
    }).catch(()=>{});
  }
  return out;
}

/* ===== Maintenance mode (2026-12-22, Postgres disk-full incident) =====
   ON when MAINTENANCE=1 in env, or automatically when a DB snapshot save
   has failed (MAINTENANCE_AUTO=0 disables the auto part). While ON, every
   money-moving POST is refused with 503 BEFORE it can debit/credit, so no
   new balance/gift/topup operation can be lost unsaved. Reads, login,
   rooms, chat and voice signalling keep working. New registrations are
   also refused (a new account + starting coins would not be saved).
   Nothing here deletes or rewrites existing data. */
const MAINTENANCE_MSG='حلا شات بوضع صيانة مؤقتاً لحماية رصيدك. الهدايا والشحن والشراء والألعاب موقوفة حالياً، ورصيدك محفوظ متل ما هو. جرّب بعد شوي.';
function maintenanceOn(){
  if(/^(1|true|yes)$/i.test(String(process.env.MAINTENANCE||''))) return true;
  if(process.env.MAINTENANCE_AUTO!=='0' && dbPool && dbHealthy===false) return true;
  return false;
}
const MONEY_POST=/^\/(gifts\/send|topup\/(request|approve)|agent\/charge|purchase|account\/(purchase|state|coin-log)|store\/(purchase|vip|activate)|vip\/purchase|inventory\/buy|envelope\/(create|claim)|rewards\/claim|contest\/claim|social-tasks\/request|admin\/social-tasks\/review|mini\/play|casino\/|ledger$|levels\/xp|auth\/(register|google|phone\/verify)|invite\/first-room|admin\/(user-action|withdraw-coins|grant|diamonds|agents|gifts|contests|casino|games|collections|invites\/config|levels100\/(adjust|refund)|salaries\/(config|generate|payout)))/;
app.use((req,res,next)=>{
  if(req.method==='POST' && maintenanceOn() && MONEY_POST.test(req.path)){
    return res.status(503).json({ok:false,error:'maintenance',message:MAINTENANCE_MSG});
  }
  next();
});
app.get('/maintenance',(req,res)=>res.json({ok:true,maintenance:maintenanceOn(),message:maintenanceOn()?MAINTENANCE_MSG:'',db:{configured:!!dbPool,healthy:dbHealthy,lastSaveOkAt:dbLastSaveOkAt||null}}));
app.get('/', (req, res) => res.json({ ok: true, app: 'hala-chat-server', rooms: Object.keys(roomRegistry).length })); /* AUDIT5: no live room keys */
app.get('/health', (req, res) => res.json({ ok: true, maintenance: maintenanceOn(), dbHealthy, banFix: 'HALA_BAN_FIX8_V1', gifts12: 'HALA_GIFTS_12_NEW_V1', security:'HALA_SECURITY_AUDIT5_V1', pausedGames:'HALA_PAUSE_3_GAMES_V1', authSecretConfigured:!!process.env.AUTH_SECRET, lastBackupAt:securityState.lastBackupAt||null }));

app.post('/admin-login', (req, res) => {
  /* AUDIT4: no global login bucket (one attacker could lock out the owner);
     per-IP+account rate limit in middleware applies. */
  const loginId = String((req.body && req.body.user) || '1').trim().replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d));
  if (loginId && loginId !== '1') {
    const a = authAccounts[loginId];
    const givenPw = String((req.body && req.body.password) || '');
    if (!superAdmins[loginId] || !a || !a.passHash || isBanned(loginId)) return res.status(401).json({ ok: false, error: 'not super admin or wrong password' });
    const g = Buffer.from(hashPass(givenPw, a.salt)), e = Buffer.from(a.passHash);
    if (g.length !== e.length || !crypto.timingSafeEqual(g, e)) return res.status(401).json({ ok: false, error: 'wrong password' });
    const token = signToken({ id: loginId, role: 'super', name: a.name });
    return res.json({ ok: true, token, id: loginId, role: 'super', perms: superAdmins[loginId].perms });
  }
  const expected = process.env.ADMIN_PASSWORD; const givenRaw=String((req.body && req.body.password) || '').trim(); if(adminPassHash){ const parts=adminPassHash.split(':'); const h=hashPass(givenRaw,parts[0]); const a2=Buffer.from(h),b2=Buffer.from(parts[1]); if(a2.length===b2.length&&crypto.timingSafeEqual(a2,b2)){ const token=signToken({id:'1',role:'owner',name:'محمد'}); adminTokens.add(token); return res.json({ok:true,token,id:'1',role:'owner'}); } return res.status(401).json({ok:false,error:'wrong password'}); }
  if (!expected) return res.status(503).json({ ok: false, error: 'admin login not configured' });
  const given = String((req.body && req.body.password) || '').trim().replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d));
  const a = Buffer.from(given), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ ok: false, error: 'wrong password' });
  }
  const token = signToken({id:'1',role:'owner',name:'محمد'});
  adminTokens.add(token);
  res.json({ ok: true, token, id: '1', role: 'owner' });
});

app.get('/admin/users', (req, res) => {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const vt=verifyToken(token); if (!(vt&&vt.role==='owner'&&String(vt.id)==='1')) /* AUDIT4: expired owner token never passes */ return res.status(401).json({ ok: false, error: 'unauthorized' });
  const users = [];
  for (const [roomId, room] of Object.entries(rooms)) {
    for (const [id, u] of room.users.entries()) users.push({ id, roomId, ...u });
  }
  res.json({ ok: true, users });
});


app.post('/auth/device-info',(req,res)=>{ const auth=verifyToken(bearer(req)); if(!auth||!auth.id||auth.role==='agent') return res.status(401).json({ok:false,error:'unauthorized'}); const info=saveDeviceInfo(auth.id,req.body&&req.body.deviceInfo,req.headers,'presence'); res.json({ok:true,deviceInfo:info}); });
app.post('/auth/register', (req,res)=>{
  const name=String((req.body&&req.body.name)||'').replace(/[<>]/g,'').trim().slice(0,30);
  const password=String((req.body&&req.body.password)||'');
  if(name.length<2) return res.status(400).json({ok:false,error:'name required'});
  if(reservedDisplayName(name)) return res.status(400).json({ok:false,error:'name reserved'}); /* AUDIT4 */
  if(password.length<8) return res.status(400).json({ok:false,error:'password too short'});
  if(bannedByIdentity({name})) return res.status(403).json({ok:false,error:'account banned',message:'حسابك محظور حالياً'}); /* HALA_BAN_FIX7_V1 */
  if(displayNameTaken(name)) return res.status(409).json({ok:false,error:'name taken'}); /* AUDIT4 */
  let id; do{ id=String(100000+crypto.randomInt(900000)); }while(id==='1'||authAccounts[id]||accounts[id]||Object.values(roomRegistry).some(r=>String(r.roomId)===id));
  const salt=crypto.randomBytes(16).toString('hex');
  delete idAliases[id]; authAccounts[id]={name,salt,passHash:hashPass(password,salt),createdAt:Date.now()};
  accounts[id]={coins:12450,name,photo:null,updatedAt:Date.now()}; saveDeviceInfo(id,req.body&&req.body.deviceInfo,req.headers,'register'); const inviteRec=bindInvite(id,req);
  res.json({ok:true,id,name,token:signToken({id,role:'member',name}),invite:inviteRec?inviteRecordPublic(inviteRec):null});
});
app.post('/auth/login', (req,res)=>{ /* HALA_LOGIN_SPECIAL_ID_V1: login by special/display ID too */
  const login=String((req.body&&req.body.login)||'').trim().slice(0,30).replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d));
  const password=String((req.body&&req.body.password)||'');
  const phone=login.replace(/[^+0-9]/g,'');
  const entries=Object.entries(authAccounts);
  const entry=entries.find(([id])=>id===login)
    ||entries.find(([id,a])=>String(a.specialId||accounts[id]?.specialId||'').toLowerCase()===login.toLowerCase()&&(a.specialId||accounts[id]?.specialId))
    ||(phone.length>=8?entries.find(([id,a])=>a.phone&&String(a.phone).replace(/[^+0-9]/g,'')===phone):null)
    ||entries.find(([id,a])=>a.name===login)
    ||(()=>{const r=resolveAccountId(login);return r&&r!==login&&authAccounts[r]?[r,authAccounts[r]]:null;})();
  if(!entry){ hashPass(password,'00000000000000000000000000000000'); const _bh=bannedByIdentity({name:login,phone,specialId:login}); if(_bh) return res.status(403).json({ok:false,error:'account banned',message:'حسابك محظور حالياً',banUntil:_bh.ban.until||null}); return res.status(401).json({ok:false,error:'wrong login'}); } /* HALA_BAN_FIX7_V1 */
  const [id,a]=entry; if(isBanned(id)) return res.status(403).json({ok:false,error:'account banned',message:'حسابك محظور حالياً',banUntil:(isBanned(id)||{}).until||null}); const given=Buffer.from(hashPass(password,a.salt)), expected=Buffer.from(a.passHash);
  if(given.length!==expected.length||!crypto.timingSafeEqual(given,expected)) return res.status(401).json({ok:false,error:'wrong password'}); saveDeviceInfo(id,req.body&&req.body.deviceInfo,req.headers,'login');
  res.json({ok:true,id,name:a.name,token:signToken({id,role:'member',name:a.name})});
});


app.post('/auth/phone/request',(req,res)=>{ const phone=String(req.body.phone||'').replace(/[^+0-9]/g,''); if(phone.length<8) return res.status(400).json({ok:false,error:'invalid phone'}); if(!process.env.SMS_PROVIDER_KEY) return res.status(503).json({ok:false,error:'sms_not_configured',message:'خدمة رسائل الهاتف لسا ما تفعّلت'}); const code=String(crypto.randomInt(100000,1000000)); phoneCodes[phone]={hash:crypto.createHash('sha256').update(code).digest('hex'),exp:Date.now()+10*60*1000}; res.json({ok:true,sent:true}); });
app.post('/auth/phone/verify',(req,res)=>{ const phone=String(req.body.phone||'').replace(/[^+0-9]/g,''); const code=String(req.body.code||''); const rec=phoneCodes[phone]; if(rec){rec.attempts=(rec.attempts||0)+1; if(rec.attempts>5){delete phoneCodes[phone]; return res.status(429).json({ok:false,error:'too many attempts'});}} if(!rec||rec.exp<Date.now()||rec.hash!==crypto.createHash('sha256').update(code).digest('hex')) return res.status(401).json({ok:false,error:'wrong code'}); /* AUDIT4 */ delete phoneCodes[phone]; const _pb=bannedByIdentity({phone,name:req.body.name}); /* HALA_BAN_FIX8_V1 */ if(_pb) return res.status(403).json({ok:false,error:'account banned',message:'حسابك محظور حالياً',banUntil:_pb.ban.until||null}); let entry=Object.entries(authAccounts).find(([id,a])=>a.phone===phone); /* HALA_BAN_FIX7_V1 */ if(!entry){ let id; do{ id=String(100000+crypto.randomInt(900000)); }while(id==='1'||authAccounts[id]||accounts[id]||topupAgents[id]); const name=uniqueDisplayName(req.body.name||'مستخدم حلا',id); /* AUDIT4 */ delete idAliases[id]; authAccounts[id]={name,phone,salt:'',passHash:'',createdAt:Date.now()}; accounts[id]={coins:12450,name,photo:null,updatedAt:Date.now()}; entry=[id,authAccounts[id]]; bindInvite(id,req); } const [id,a]=entry; if(isBanned(id)) return res.status(403).json({ok:false,error:'account banned',message:'حسابك محظور حالياً',banUntil:(isBanned(id)||{}).until||null}); res.json({ok:true,id,name:a.name,token:signToken({id,role:'member',name:a.name})}); });
app.get('/auth/providers',(req,res)=>res.json({ok:true,google:true,facebook:!!process.env.FACEBOOK_APP_ID,phone:!!process.env.SMS_PROVIDER_KEY}));
app.get('/auth/me',(req,res)=>{ const auth=verifyToken(bearer(req)); if(!auth||!auth.id||auth.role==='agent') return res.status(401).json({ok:false,error:'unauthorized'}); if(String(auth.id)!=='1'&&banDeny(res,auth.id)) return; const id=String(auth.id); const a=authAccounts[id]; if(id!=='1'&&!a) return res.status(401).json({ok:false,error:'account not found'}); const role=(auth.role==='owner'||auth.role==='super')?auth.role:'member'; /* AUDIT5: /auth/me never mints privilege from a member token */
 const name=(a&&a.name)||auth.name||(id==='1'?'محمد':'');
 const token=(role==='member')?signToken({id,role,name}):signToken({id,role,name,exp:auth.exp}); /* privileged expiry is absolute */ const own=ownershipOf(id); res.json({ok:true,id,name,role,token,coins:accounts[id]?accounts[id].coins:null,diamonds:ensureAccount(id).diamonds,...own,user:{id,name,role}}); });

app.post('/auth/link-phone',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const phone=String(req.body.phone||'').replace(/[^+0-9]/g,''); const password=String(req.body.password||''); if(phone.length<8||phone.length>20) return res.status(400).json({ok:false,error:'invalid phone'}); const a=authAccounts[auth.id]; if(!a) return res.status(404).json({ok:false,error:'account not found'}); if(a.passHash){ const g=Buffer.from(hashPass(password,a.salt)),e=Buffer.from(a.passHash); if(g.length!==e.length||!crypto.timingSafeEqual(g,e)) return res.status(401).json({ok:false,error:'current password required'}); } /* AUDIT4: re-auth; linking never creates/changes a password (OTP needed for that) */ const _bp=bannedByIdentity({phone}); if(_bp&&String(_bp.id)!==String(auth.id)) return res.status(403).json({ok:false,error:'phone banned'}); if(Object.entries(authAccounts).some(([id,x])=>id!==auth.id&&x.phone===phone)) return res.status(409).json({ok:false,error:'phone already linked'}); a.phone=phone; scheduleSave(); res.json({ok:true,id:auth.id,phone}); });

app.post('/auth/google',async(req,res)=>{ const credential=String(req.body.credential||''); if(!credential) return res.status(400).json({ok:false,error:'credential required'}); try{ if(credential.length>4096) return res.status(400).json({ok:false,error:'credential too long'}); const r=await fetch('https://oauth2.googleapis.com/tokeninfo?id_token='+encodeURIComponent(credential),{signal:AbortSignal.timeout(5000)}); /* AUDIT5 */ const info=await r.json(); if(!r.ok||info.aud!=='712919767026-ebbk0rd8cni58dh1ddvdvehgtn2rt75m.apps.googleusercontent.com'||!['accounts.google.com','https://accounts.google.com'].includes(info.iss)||Number(info.exp)*1000<Date.now()||!info.sub||(info.email&&info.email_verified!=='true'&&info.email_verified!==true)) return res.status(401) /* AUDIT4 */.json({ok:false,error:'invalid google token'}); const _gb=bannedByIdentity({googleSub:info.sub,email:info.email,name:info.name}); /* HALA_BAN_FIX8_V1 */ if(_gb) return res.status(403).json({ok:false,error:'account banned',message:'حسابك محظور حالياً',banUntil:_gb.ban.until||null}); let entry=Object.entries(authAccounts).find(([id,a])=>a.googleSub===info.sub); /* HALA_BAN_FIX7_V1 */ if(!entry){ let id; do{ id=String(100000+crypto.randomInt(900000)); }while(id==='1'||authAccounts[id]||accounts[id]||topupAgents[id]); const name=uniqueDisplayName(info.name||'مستخدم حلا',id); /* AUDIT4 */ delete idAliases[id]; authAccounts[id]={name,googleSub:info.sub,email:info.email||null,salt:'',passHash:'',createdAt:Date.now()}; accounts[id]={coins:12450,name,photo:info.picture||null,updatedAt:Date.now()}; entry=[id,authAccounts[id]]; bindInvite(id,req); } const [id,a]=entry; if(isBanned(id)) return res.status(403).json({ok:false,error:'account banned',message:'حسابك محظور حالياً',banUntil:(isBanned(id)||{}).until||null}); saveDeviceInfo(id,req.body&&req.body.deviceInfo,req.headers,'google-login'); res.json({ok:true,id,name:a.name,token:signToken({id,role:'member',name:a.name})}); }catch(e){ res.status(502).json({ok:false,error:'google verify failed'}); } });
app.get('/auth/id-available',(req,res)=>{ const _ia=verifyToken(bearer(req)); if(!_ia||_ia.role==='agent') return res.status(401).json({ok:false,error:'unauthorized'}); const id=String(req.query.id||'').trim(); /* AUDIT5 */ const taken=id==='1'||!!authAccounts[id]||!!accounts[id]; res.json({ok:true,id,available:!!id&&!taken}); });
function transferIdentityRefs(fromId,toId){ /* AUDIT5: blocks/groups/rooms/agencies/push follow the person on ID change */
  fromId=String(fromId); toId=String(toId);
  if(blocks[fromId]){ blocks[toId]=blocks[toId]||new Set(); for(const x of blocks[fromId]) blocks[toId].add(x); delete blocks[fromId]; }
  for(const k of Object.keys(blocks)){ if(blocks[k].has(fromId)){ blocks[k].delete(fromId); blocks[k].add(toId); } }
  for(const g of Object.values(groups||{})){ if(Array.isArray(g.members)) g.members=[...new Set(g.members.map(m=>String(m)===fromId?toId:String(m)))]; if(String(g.ownerId)===fromId) g.ownerId=toId; }
  for(const r of Object.values(roomRegistry||{})) if(String(r.ownerId)===fromId) r.ownerId=toId;
  for(const ag of Object.values(agencies||{})){ if(String(ag.ownerId)===fromId) ag.ownerId=toId; if(Array.isArray(ag.members)) for(const m of ag.members) if(String(m.userId)===fromId) m.userId=toId; }
  for(const ps of (pushSubs||[])) if(String(ps.userId)===fromId) ps.userId=toId;
}
app.post('/admin/assign-id',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); const fromId=String(req.body.fromId||''); const toId=String(req.body.toId||'').trim(); if(!/^[0-9]{1,12}$/.test(toId)||toId==='1') return res.status(400).json({ok:false,error:'id reserved'}); if(authAccounts[toId]||accounts[toId]||topupAgents[toId]) return res.status(409).json({ok:false,error:'id taken'}); /* AUDIT5 */ if(!authAccounts[fromId]) return res.status(404).json({ok:false,error:'account not found'}); authAccounts[toId]=authAccounts[fromId]; delete authAccounts[fromId]; if(accounts[fromId]){ accounts[toId]=accounts[fromId]; delete accounts[fromId]; } if(superAdmins[fromId]){ superAdmins[toId]=superAdmins[fromId]; delete superAdmins[fromId]; } { const _b=isBanned(fromId); setBanRecord(fromId,null); if(_b) setBanRecord(toId,{..._b}); } /* HALA_BAN_FIX6_V1 */ if(authAccounts[toId]) authAccounts[toId].tv=(Number(authAccounts[toId].tv)||1)+1; /* AUDIT5 old tokens die */ transferIdentityRefs(fromId,toId); rememberIdAlias(fromId,toId); audit('assign-id',fromId+'->'+toId); res.json({ok:true,id:toId}); });

function displayIdOf(id){ const sp=(accounts[id]&&accounts[id].specialId)||authAccounts[id]?.specialId||null; const mode=(accounts[id]&&accounts[id].displayIdMode)||authAccounts[id]?.displayIdMode||(sp?'special':'numeric'); return {specialId:sp,displayIdMode:(mode==='special'&&sp)?'special':'numeric',displayId:(mode==='special'&&sp)?sp:String(id)}; }
app.get('/auth/lookup',(req,res)=>{ let q=String(req.query.id||req.query.q||'').trim().replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)); if(!q) return res.status(400).json({ok:false,error:'query required'}); if(q==='1') return res.json({ok:true,user:{id:'1',...displayIdOf('1'),name:(accounts['1']&&accounts['1'].name)||'محمد',photo:(accounts['1']&&accounts['1'].photo)||null,role:'owner',level:userLevels('1').main.level,badges:badgesPublic('1')}}); const _la=verifyToken(bearer(req)); const entry=Object.entries(authAccounts).find(([id,a])=>id===q||a.name===q||String(a.specialId||accounts[id]?.specialId||'').toLowerCase()===q.toLowerCase())||((_la&&_la.role!=='agent')?Object.entries(authAccounts).find(([id,a])=>a.name&&a.name.includes(q)):undefined); /* AUDIT5 partial-name search needs login */ if(entry){ const [id,a]=entry; return res.json({ok:true,user:{id,...displayIdOf(id),name:a.name,photo:(accounts[id]&&accounts[id].photo)||null,role:'member',level:userLevels(id).main.level,badges:badgesPublic(id)}}); } const room=Object.values(roomRegistry).find(r=>(String(r.roomId)===q||r.name===q)&&!roomTombstoned(r.roomId,r.name,r.ownerId)); if(room) return res.json({ok:true,room:publicRoom(room)}); res.status(404).json({ok:false,error:'not found'}); });
app.get('/rooms', (req,res)=>{ purgeTempRooms(); res.json({ok:true,rooms:Object.values(roomRegistry).filter(r=>!roomTombstoned(r.roomId,r.name,r.ownerId)&&!(String(r.ownerId)!=='1'&&(isBanned(r.ownerId)||bannedByIdentity({name:r.ownerName})))) /* HALA_BAN_FIX8_V1: banned owner's room disappears */.sort((a,b)=>b.updatedAt-a.updatedAt).slice(0,200).map(r=>{const p=publicRoom(r); if(p.cover&&String(p.cover).startsWith('data:')) p.cover=null; return p;})}); }); /* AUDIT5 no data-url covers in public list */
app.post('/rooms', (req,res)=>{
  const auth=verifyToken(bearer(req)); if(!auth||auth.role==='agent') return res.status(401).json({ok:false,error:'unauthorized'});
  const roomId=String((req.body&&req.body.roomId)||'').slice(0,80); const name=String((req.body&&req.body.name)||'').trim().slice(0,60);
  if(!/^[A-Za-z0-9_-]{1,80}$/.test(roomId)||['__proto__','constructor','prototype'].includes(roomId)||!name) return res.status(400).json({ok:false,error:'room required'}); if(!roomRegistry[roomId]&&auth.role!=='owner'&&Object.values(roomRegistry).filter(r=>String(r.ownerId)===String(auth.id)).length>=10) return res.status(429).json({ok:false,error:'room limit'});
  if(isBlockedRoomName(name)) return res.status(410).json({ok:false,error:'هالغرفة التجريبية انحذفت نهائياً'});
  /* Deleted room stays deleted: automatic re-register (stale local copy
     syncing after refresh) is refused; only an explicit create flow
     sending recreate:true may bring the same id back. */
  if(roomTombstoned(roomId,name,auth.id)&&!(req.body&&req.body.recreate===true))
    return res.status(410).json({ok:false,error:'هالغرفة انحذفت نهائياً',deleted:true,roomId});
  const existing=roomRegistry[roomId];
  if((roomId==='1'||roomId==='2')&&auth.role!=='owner') return res.status(403).json({ok:false,error:'غرفة 1 و2 للمالك بس'}); /* AUDIT4 */
  if(req.body&&req.body.recreate===true){ const t=roomTombstones[roomId]; if(t&&auth.role!=='owner'&&String(t.ownerId||'')!==String(auth.id)) return res.status(403).json({ok:false,error:'مو صاحب الغرفة المحذوفة'}); delete roomTombstones[roomId]; }
  if(existing&&existing.ownerId!==auth.id&&auth.role!=='owner') return res.status(403).json({ok:false,error:'not owner'});
  const password=String((req.body&&req.body.password)||'');
  const nextRoom={roomId,name,ownerId:existing?existing.ownerId:auth.id,ownerName:String((req.body&&req.body.ownerName)||auth.name||'').slice(0,30),cover:(typeof req.body.cover==='string'&&req.body.cover.length<250000&&(/^(data:image\/(jpeg|png|webp|gif);base64,|https:\/\/)/.test(req.body.cover)))?req.body.cover:(existing?existing.cover:null) /* AUDIT4 */,category:String((req.body&&req.body.category)||'').slice(0,30)||null,entrance:String((req.body&&req.body.entrance)||(existing?existing.entrance:'')||'none').slice(0,60),seatCount:[8,12,20,5,9,10,15,24,30].includes(Number(req.body&&req.body.seatCount))?Number(req.body.seatCount):(existing?existing.seatCount:8),updatedAt:Date.now()};
  if(existing){ nextRoom.passHash=existing.passHash||null; nextRoom.passSalt=existing.passSalt||null; nextRoom.vipMinLevel=cleanRoomVipMin(existing.vipMinLevel); nextRoom.adminIds=roomAdminIds(existing); }
  const accessErr=applyRoomAccessFields(nextRoom,req.body||{});
  if(accessErr) return res.status(400).json({ok:false,error:accessErr});
  roomRegistry[roomId]=nextRoom;
  res.json({ok:true,room:publicRoom(roomRegistry[roomId])});
});

/* HALA_LOCKED_VIP_ROOMS_V1: إعدادات قفل/VIP الغرفة — صاحب الغرفة أو مشرفها أو المالك بس.
   الرد ما فيه هاش كلمة السر ولا أي رصيد أبداً. */
app.get('/rooms/:roomId/access',(req,res)=>{
  const auth=verifyToken(bearer(req)); if(!auth||auth.role==='agent') return res.status(401).json({ok:false,error:'unauthorized'});
  const r=roomRegistry[String(req.params.roomId).slice(0,80)];
  if(!r) return res.status(404).json({ok:false,error:'room not found'});
  if(!isRoomManager(r,auth)) return res.status(403).json({ok:false,error:'not room manager'});
  res.json({ok:true,roomId:String(r.roomId),ownerId:r.ownerId,hasPassword:!!r.passHash,vipMinLevel:cleanRoomVipMin(r.vipMinLevel),adminIds:roomAdminIds(r)});
});
app.post('/rooms/:roomId/access',(req,res)=>{
  const auth=verifyToken(bearer(req)); if(!auth||auth.role==='agent') return res.status(401).json({ok:false,error:'unauthorized'});
  const r=roomRegistry[String(req.params.roomId).slice(0,80)];
  if(!r) return res.status(404).json({ok:false,error:'room not found'});
  if(!isRoomManager(r,auth)) return res.status(403).json({ok:false,error:'not room manager'});
  const err=applyRoomAccessFields(r,req.body||{});
  if(err) return res.status(400).json({ok:false,error:err});
  r.updatedAt=Date.now();
  audit('room-access',String(r.roomId)+' by '+auth.id+' vip='+cleanRoomVipMin(r.vipMinLevel)+' pass='+(r.passHash?1:0)+' admins='+roomAdminIds(r).length);
  scheduleSave();
  res.json({ok:true,room:publicRoom(r),adminIds:roomAdminIds(r)});
});
app.post('/rooms/:roomId/join-check',(req,res)=>{
  const auth=verifyToken(bearer(req));
  const access=roomAccessCheck(req.params.roomId,auth,req.body&&req.body.password,req.ip);
  if(!access.ok) return res.status(access.code==='too-many-attempts'?429:403).json(roomDenialPayload(access,req.params.roomId));
  res.json({ok:true,roomId:String(req.params.roomId),manager:!!access.manager});
});
app.delete('/rooms/:roomId', (req,res)=>{
  const auth=verifyToken(bearer(req)); if(!auth||auth.role==='agent') return res.status(401).json({ok:false,error:'unauthorized'});
  const r=roomRegistry[req.params.roomId]; if(!r){ return res.status(404).json({ok:false,error:'room not found'}); } /* AUDIT5 no tombstone squatting */
  const isAppOwner=auth.role==='owner'||String(auth.id)==='1';
  if(String(r.ownerId)!==String(auth.id)&&!isAppOwner) return res.status(403).json({ok:false,error:'not owner'});
  tombstoneRoom(req.params.roomId,r.ownerId,r.name);
  delete roomRegistry[req.params.roomId];
  try{ for(const key of [String(req.params.roomId),'hala-room-'+req.params.roomId]){ io.to(key).emit('room-closed',{roomId:String(req.params.roomId),by:String(auth.id),deleted:true,at:Date.now()}); io.in(key).socketsLeave(key); } }catch(e){}
  delete rooms[req.params.roomId]; delete rooms['hala-room-'+req.params.roomId];
  audit('room-delete',req.params.roomId+' by '+auth.id); scheduleSave();
  res.json({ok:true,deleted:String(req.params.roomId)});
});
/* Close a room: app owner (ID 1) may close any room; a room owner may
   close their own. Removes the registry entry and evicts live sockets. */
function closeRoomHandler(req,res){
  const auth=verifyToken(bearer(req)); if(!auth||auth.role==='agent') return res.status(401).json({ok:false,error:'unauthorized'});
  const roomId=String(req.params.roomId||(req.body&&req.body.roomId)||(req.body&&req.body.id)||'').slice(0,80);
  if(!roomId) return res.status(400).json({ok:false,error:'room required'});
  const r=roomRegistry[roomId];
  const isAppOwner=auth.role==='owner'||String(auth.id)==='1';
  if(r&&!isAppOwner&&String(r.ownerId)!==String(auth.id)) return res.status(403).json({ok:false,error:'not owner'});
  if(!r&&!isAppOwner) return res.status(404).json({ok:false,error:'room not found'});
  if(req.body&&req.body.deleted===true) tombstoneRoom(roomId,r?r.ownerId:auth.id,r?r.name:'');
  delete roomRegistry[roomId];
  try{ for(const key of [roomId,'hala-room-'+roomId]){ io.to(key).emit('room-closed',{roomId,by:String(auth.id),at:Date.now()}); io.in(key).socketsLeave(key); } }catch(e){}
  delete rooms[roomId]; delete rooms['hala-room-'+roomId];
  audit('room-close',roomId+' by '+auth.id); scheduleSave();
  res.json({ok:true,closed:roomId});
}
app.post('/rooms/:roomId/close', closeRoomHandler);
app.post('/rooms/close', closeRoomHandler);
app.post('/owner/rooms/close', closeRoomHandler);

app.get('/account/state', (req, res) => {
  const id = String(req.query.id || '').slice(0, 30);
  if (!id) return res.status(400).json({ ok: false, error: 'id required' });
  { const auth=verifyToken(bearer(req)); if(!auth||auth.role==='agent'||String(auth.id)!==id) return res.status(401).json({ok:false,error:'unauthorized'}); } /* AUDIT5 own state only, agent never */
  const a = accounts[id]; const own=a?ownershipOf(id):{owned:{},active:{},vip:0,vipTier:null,grants:[]};
  res.json({ ok: true, id, coins: a ? a.coins : null, diamonds: a ? Math.max(0,Math.floor(Number(a.diamonds)||0)) : 0, name: a ? a.name : null, photo: a ? (a.photo || null) : null, updatedAt: a ? (a.updatedAt || null) : null, social: a ? (a.social || null) : null, royalBadge: a ? (a.royalBadge || null) : null, grants: own.grants, owned: own.owned, active: own.active, activeFrame: own.activeFrame, activeEntrance: own.activeEntrance, inventory: own.inventory, vipHistory: own.vipHistory, vip: own.vip, vipTier: own.vipTier });
});

app.post('/account/state', (req, res) => {
  const id = String((req.body && req.body.id) || '').slice(0, 30);
  if (!id) return res.status(400).json({ ok: false, error: 'id required' });
  { const auth=verifyToken(bearer(req)); if(!auth||auth.role==='agent'||String(auth.id)!==id||(id!=='1'&&!authAccounts[id])||!accounts[id]||typeof accounts[id].coins!=='number') return res.status(401).json({ok:false,error:'unauthorized'}); } /* AUDIT4: no mint via fresh state */
  const stateOpId=opIdFromReq(req); const stateDup=processedResult('account-state',id,stateOpId);
  if(stateDup) return res.json({...stateDup,duplicate:true});
  const coins = Number(req.body.coins);
  if (!Number.isFinite(coins) || coins < 0 || coins > 1e12) return res.status(400).json({ ok: false, error: 'invalid coins' });
  let photo = accounts[id] ? (accounts[id].photo || null) : null;
  if ('photo' in req.body) {
    const ph = req.body.photo;
    if (ph === null) photo = null;
    else if (typeof ph === 'string' && /^data:image\/(jpeg|png|webp|gif);base64,/.test(ph) && ph.length < 900000) photo = ph;
    else return res.status(400).json({ ok: false, error: 'invalid photo' });
  }
  const prev = accounts[id] || {};
  let finalCoins = Math.floor(coins);
  const delta = Number(req.body.delta), baseCoins = Number(req.body.baseCoins);
  if (Number.isFinite(delta) && Number.isFinite(baseCoins) && typeof prev.coins === 'number') {
    // Client sends only its local change on top of the last server balance it
    // saw. Apply that change to the CURRENT server balance: a top-up credited
    // meanwhile (agent/admin/approve) stays, it is never overwritten.
    // If the current balance already equals base+delta, this exact save was
    // already applied (lost response + retry): do not apply it twice.
    finalCoins = prev.coins === Math.floor(baseCoins) + Math.floor(delta)
      ? prev.coins
      : Math.max(0, prev.coins + Math.floor(delta));
  }
  if(typeof prev.coins==='number'&&finalCoins<prev.coins&&prev.coins-finalCoins>1000000)finalCoins=prev.coins;
  // Client-synced gains (tasks/rewards) are capped per save; real credits
  // (top-up/agent/admin/gift/game/contest) move server-side, not via delta.
  if(typeof prev.coins==='number'&&finalCoins>prev.coins)finalCoins=prev.coins; /* client sync can never mint: rewards/credits are server endpoints */
  { const _nn=String(req.body.name||'').replace(/[<>]/g,'').trim().slice(0,30);
    if(_nn&&id!=='1'&&(reservedDisplayName(_nn)||displayNameTaken(_nn,id))) return res.status(409).json({ok:false,error:'name taken or reserved'}); } /* AUDIT4 */
  accounts[id] = { ...prev, coins: finalCoins, name: (id!=='1'&&String(req.body.name||'').replace(/[<>]/g,'').trim()==='محمد'?prev.name:String(req.body.name || '').replace(/[<>]/g,'').trim().slice(0, 30)) || prev.name || null, photo, updatedAt: Number(req.body.updatedAt) || Date.now() };
  if (req.body.social && typeof req.body.social === 'object' && !Array.isArray(req.body.social)) { const so={}; for(const [k,v] of Object.entries(req.body.social).slice(0,20)) if(/^[A-Za-z0-9_-]{1,30}$/.test(k)&&(typeof v==='string'||typeof v==='number'||typeof v==='boolean')) so[k]=typeof v==='string'?v.replace(/[<>]/g,'').slice(0,200):v; accounts[id].social=so; }
  // Royal badge is server-granted only (ID 1/2 by default or admin grant);
  // a client-supplied badge for anyone else is ignored. Client-supplied
  // owned/vip/grants fields are likewise never copied: prev (server) wins.
  const badgeAllowed=id==='1'||id==='2'||((prev.grants||[]).includes('royal-badge'));
  if (req.body.royalBadge && typeof req.body.royalBadge === 'object' && badgeAllowed) accounts[id].royalBadge = req.body.royalBadge;
  if(!badgeAllowed) accounts[id].royalBadge = null;
  const appliedDelta=(typeof prev.coins==='number')?finalCoins-prev.coins:0;
  if(appliedDelta!==0) pushLedger({id:stateOpId?('state:'+id+':'+stateOpId):('state:'+id+':'+crypto.randomBytes(8).toString('hex')),userId:id,amount:appliedDelta,type:'account-state',note:(/^[\u0600-\u06FF0-9 \-·×+]{2,80}$/.test(String(req.body.label||'').trim())?String(req.body.label).trim():'تعديل رصيد محلي'),at:Date.now(),operationId:stateOpId});
  const ownNow=ownershipOf(id);
  const stateOut={ ok: true, id, coins: accounts[id].coins, diamonds: Math.max(0,Math.floor(Number(accounts[id].diamonds)||0)), name: accounts[id].name, photo: accounts[id].photo, updatedAt: accounts[id].updatedAt, social: accounts[id].social || null, royalBadge: accounts[id].royalBadge || null, grants: ownNow.grants, owned: ownNow.owned, active: ownNow.active, activeFrame: ownNow.activeFrame, activeEntrance: ownNow.activeEntrance, inventory: ownNow.inventory, vipHistory: ownNow.vipHistory, vip: ownNow.vip, vipTier: ownNow.vipTier };
  rememberProcessed('account-state',id,stateOpId,stateOut);
  res.json(stateOut);
});

function requireAuth(req,res){ const auth=verifyToken(bearer(req)); if(!auth||auth.role==='agent'){ res.status(401).json({ok:false,error:'unauthorized'}); return null; } if(String(auth.id)!=='1'&&banDeny(res,auth.id)) return null; return auth; } /* AUDIT4: agent tokens are not user tokens */
function requireAgent(req,res){ const auth=verifyToken(bearer(req)); if(!auth||auth.role!=='agent'||!topupAgents[auth.id]){ res.status(401).json({ok:false,error:'unauthorized'}); return null; } if(isBanned(auth.id)){ banDeny(res,auth.id); return null; } return auth; } /* AUDIT5 */ /* HALA_BAN_FIX_V1: existing token stops working when banned (DM/gifts/games/admin) */
/* Ledger writes are admin-only: a normal user must never mint coins by
   posting a positive amount. User money moves via gift/purchase/contest/
   game/topup endpoints, each idempotent by operationId. */
app.post('/ledger', (req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  if(!hasPerm(auth,'adjust')) return res.status(403).json({ok:false,error:'forbidden'});
  const opId=opIdFromReq(req); const dup=processedResult('ledger',auth.id,opId);
  if(dup) return res.json({...dup,duplicate:true});
  const amount=Math.floor(Number(req.body.amount));
  const targetId=String(req.body.userId||auth.id).slice(0,30);
  if(!Number.isFinite(amount)||amount===0||Math.abs(amount)>1e9) return res.status(400).json({ok:false,error:'invalid amount'});
  if(targetId!=='1'&&!authAccounts[targetId]) return res.status(404).json({ok:false,error:'user not found'});
  if(targetId==='1'&&auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); if(targetId===String(auth.id)&&auth.role!=='owner') return res.status(403).json({ok:false,error:'ما فيك تعدل رصيدك'}); /* AUDIT4 */
  const acct=ensureAccount(targetId);
  const entryId=opId?('ledger:'+auth.id+':'+opId):crypto.randomBytes(8).toString('hex');
  if(ledger.some(e=>e.id===entryId)) return res.json({ok:true,duplicate:true,entry:ledger.find(e=>e.id===entryId),balance:acct.coins});
  acct.coins=Math.max(0,(acct.coins||0)+amount); acct.updatedAt=Date.now();
  const entry=pushLedger({id:entryId,userId:targetId,amount,type:'adjust', /* AUDIT5 no forged ledger types */note:String(req.body.note||'').slice(0,120),at:Date.now(),operationId:opId,by:String(auth.id)});
  notifyBalance(targetId,amount,entry.type);
  const out={ok:true,entry,balance:acct.coins}; rememberProcessed('ledger',auth.id,opId,out); res.json(out);
});
/* Unified operations log: every ledger movement for the caller, once,
   with an Arabic label, unique ref and balance-after. Paired game
   bet/win ledger entries collapse into ONE operation (bet/payout/net),
   so a dice win never reads as "bet 500, payout 0, -500". */
const GAME_NAMES_AR={'mini-dice':'نرد الحظ','mini-lucky':'الرقم المحظوظ',roulette:'روليت الملكي','royal-roulette':'روليت الملكي',slots777:'سلوتس 777','slots777-fruit':'سلوتس 777 فواكه','royal-jackpot':'الجاك بوت الملكي',blackjack:'بلاك جاك',baccarat:'باكارات',dice:'نرد الحظ','crash-rocket':'صاروخ كراش',mines:'ألغام الكنز',plinko:'بلينكو',casino:'كازينو','fairy-wheel':'عجلة فيري',teenpatti:'تينباتي',slots:'سلوتس',roulette2:'روليت','dice-luck':'نرد الحظ',crash:'صاروخ كراش','gift-rain':'مطر الهدايا',jewels:'جواهر','royal-tower':'برج حلا الملكي','eagle-race':'سباق نسور حلا','treasure-auction':'مزاد الكنز','gem-memory':'ذاكرة الجواهر','king-timing':'توقيت الملك'};
function opLabel(e){
  const t=String(e.type||''), note=String(e.note||'').trim();
  const gameMatch=t.match(/^(?:casino|mini)-(.+?)(?:-(?:bet|win|refund))?$/);
  if(gameMatch&&(t.startsWith('casino-')||t.startsWith('mini-'))){
    const g=GAME_NAMES_AR[(t.startsWith('mini-')?'mini-':'')+gameMatch[1]]||GAME_NAMES_AR[gameMatch[1]]||note||'لعبة';
    return '🎮 '+g;
  }
  switch(t){
    case 'gift-send': return '🎁 هدية مرسلة'+(note?' — '+note:'')+(e.fromInventory?' (من المخزون)':'');
    case 'gift-host-60': return '🎁 هدية وصلتك (حصتك 60%)'+(note&&note!=='60%'?' — '+note:'');
    case 'gift-diamonds': return '💎 ألماس من هدية'+(note?' — '+note:''); /* HALA_DIAMONDS_GIFT_V1 */
    case 'admin-diamonds': return '💎 تعديل ألماس من الإدارة';
    case 'gift-agency-20': return '🏢 عمولة وكالة من هدية';
    case 'gift-app-20': return '👑 حصة التطبيق من هدية';
    case 'salary-host': return '💵 راتب مضيف شهري'+(note?' — '+note:'');
    case 'salary-agency': return '💵 راتب وكالة شهري'+(note?' — '+note:'');
    case 'purchase': return '🛍️ شراء من المتجر'+(note?' — '+note:'');
    case 'purchase-gift': return '🎁 إهداء منتج من المتجر'+(note?' — '+note:'');
    case 'vip-purchase': return '👑 اشتراك VIP'+(note?' — '+note:'');
    case 'vip-gift': return '👑 إهداء VIP'+(note?' — '+note:'');
    case 'inventory-buy': return '🎒 شراء هدية للمخزون'+(note?' — '+note:'');
    case 'topup': return '💳 شحن عملات';
    case 'agent-topup': return '💳 شحن عن طريق وكيل'+(note?' — '+note:'');
    case 'contest-prize': return '🏆 جائزة مسابقة'+(note?' — '+note:'');
    case 'admin-adjust': case 'adjust': return '🛡️ تعديل رصيد من الإدارة';
    case 'admin-withdraw': return '🏧 سحب رصيد من الإدارة';
    case 'account-state': return (!note||note==='مزامنة رصيد')?'🧾 عملية رصيد (سجل قديم)':note;
    case 'reward-quiz': return '❓ مكافأة تحدي الأسئلة';
    case 'reward-wheel': return '🎡 مكافأة عجلة الحظ';
    case 'reward-task': return '🎯 مكافأة مهمة'+(note?' — '+note:'');
    case 'envelope': return '🧧 مغلف أحمر'+(note?' — '+note:'');
    case 'lamp': return '🪔 مكافأة مصباح حلا'+(note?' — '+note:'');
    case 'level-reward': return '⭐ مكافأة مستوى'+(note?' — '+note:'');
    default: return note||t||'عملية عملات';
  }
}
function buildOperations(uid,limit){
  uid=String(uid);
  const mine=ledger.filter(e=>String(e.userId)===uid&&!e.clientLog);
  const byBase=new Map(); const ops=[];
  for(const e of mine){
    const m=String(e.id||'').match(/^(.*)-(bet|win)$/);
    const isGame=/^(casino|mini)-/.test(e.type||'');
    if(isGame&&m){
      const base=m[1];
      let op=byBase.get(base);
      if(!op){ op={id:base,ref:base,type:e.type.replace(/-(bet|win)$/,''),at:e.at,bet:0,payout:0,amount:0,note:e.note||'',operationId:e.operationId||null}; byBase.set(base,op); ops.push(op); }
      if(m[2]==='bet') op.bet+=Math.abs(Number(e.amount)||0); else op.payout+=Math.abs(Number(e.amount)||0);
      if(e.note) op.note=e.note;
      op.at=Math.max(op.at||0,e.at||0);
    } else {
      ops.push({id:e.id,ref:e.id,type:e.type,at:e.at,amount:Number(e.amount)||0,note:e.note||'',
        operationId:e.operationId||null,toId:e.toId||null,fromId:e.fromId||null,
        giftValue:e.giftValue||null,fromInventory:!!e.fromInventory,productId:e.productId||null,
        currency:e.currency||'coins',diamondsAfter:(e.diamondsAfter!=null?e.diamondsAfter:null)}); /* HALA_DIAMONDS_GIFT_V1 */
    }
  }
  for(const op of ops) if(op.bet!=null&&op.payout!=null&&/^(casino|mini)-/.test(op.type)) op.amount=op.payout-op.bet;
  let bal=ensureAccount(uid).coins||0;
  const out=[];
  for(let i=ops.length-1;i>=0&&out.length<(limit||200);i--){
    const op=ops[i];
    const entry={...op,delta:op.amount,net:op.amount,label:opLabel(op),balance:bal,balanceAfter:bal};
    if(op.bet!=null&&/^(casino|mini)-/.test(op.type))
      entry.detail='رهان '+op.bet+' · مردود '+op.payout+' · الصافي '+(op.amount>0?'+':'')+op.amount;
    out.push(entry);
    if(op.currency!=='diamonds') bal-=Number(op.amount)||0; /* HALA_DIAMONDS_GIFT_V1: الألماس ما بينحسب برصيد الكوينز */
  }
  return out;
}
app.get('/account/operations',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const limit=Math.min(500,Math.max(1,Number(req.query.limit)||200));
  res.json({ok:true,operations:buildOperations(auth.id,limit),balance:ensureAccount(auth.id).coins}); });
app.get('/account/coin-log', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const entries=buildOperations(auth.id,200);
  res.json({ok:true,entries,operations:entries,balance:ensureAccount(auth.id).coins}); });
/* Client coin-log posts are display history only ({delta,label,at}):
   they never move money. Deduped by operationId or delta+label+at. */
app.post('/account/coin-log', (req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  const amount=Math.floor(Number(req.body.amount!=null?req.body.amount:req.body.delta));
  if(!Number.isFinite(amount)||amount===0||Math.abs(amount)>1e12) return res.status(400).json({ok:false,error:'invalid amount'});
  const opId=opIdFromReq(req);
  const label=String(req.body.label||req.body.note||'').slice(0,120);
  const at=Math.floor(Number(req.body.at))||Date.now();
  const entryId=opId?('coinlog:'+auth.id+':'+opId):('coinlog:'+auth.id+':'+at+':'+amount+':'+crypto.createHash('sha256').update(label).digest('hex').slice(0,12));
  const existing=ledger.find(e=>e.id===entryId);
  if(existing) return res.json({ok:true,duplicate:true,entry:existing});
  res.json({ok:true,displayOnly:true}); /* لا قيد دفتر: العملية الحقيقية مسجلة أصلاً */
});
app.get('/ledger', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const list=auth.role==='owner'?ledger:ledger.filter(e=>String(e.userId)===String(auth.id)); res.json({ok:true,entries:list.slice(-200).reverse()}); });

const GIFT_POLICY={hostShare:60,agencyShare:20,appShare:20,diamondsPercentOfGiftValue:60, /* HALA_DIAMONDS_GIFT_V1 */totalShare:100,agencyCommission:20,hostRewardType:'Gifts',targetPeriod:'Weekly',hostTransfer:'Admin Approval',agencyTransfer:'Admin Approval',giftCalculation:'Server Side'};
app.get('/policy/gifts',(req,res)=>res.json({ok:true,policy:GIFT_POLICY}));
/* Gift send: exactly one debit. Sender must exist with enough balance,
   recipient must be a real account, and a repeated operationId returns the
   first result with no second debit/credit/points. */
const GIFT_CATALOG={rose:['وردة',100],star:['نجمة',250],heart:['قلب',500],golden_mic:['الميكرفون الذهبي',1000],bouquet:['باقة ورد',1200],goldmic:['مايك ذهبي',3000],crown:['تاج',5000],rocket:['صاروخ',10000],diamond:['ألماسة',20000],car:['سيارة فخمة',50000],castle:['قلعة',100000],royal_palace:['القصر الملكي',200000],voice_msg:['رسالة صوتية',990],voice_greet:['تحية صوتية',1990],voice_love:['همسة صوتية',3990],syria_flag:['علم الثورة السورية',7770],idlib_gift:['هدية إدلب',50000],lucky_clover:['برسيم الحظ',500],lucky_wheel:['عجلة الحظ',2000],lucky_box:['صندوق الحظ',5000],lucky_star:['نجمة الحظ الذهبية',10000],flag_egypt:['علم مصر',777],flag_jordan:['علم الأردن',777],flag_palestine:['علم فلسطين',777],flag_iraq:['علم العراق',777],flag_saudi:['علم السعودية',777],flag_lebanon:['علم لبنان',777],flag_uae:['علم الإمارات',777],flag_kuwait:['علم الكويت',777],flag_qatar:['علم قطر',777],flag_morocco:['علم المغرب',777],cp_million:['CP💞',1000000],cp_prince:['příŋcě🍻',10000],cp_diamond:['ألماسة CP',20000],cp_ring:['خاتم الارتباط',50000],cp_heart:['قلب العشاق',100000],cp_hearts:['قلبين CP',520],cp_lock:['قفل الحب',13140],cp_bouquet:['باقة CP',2020],custom_star:['نجمة باسمك',1000],custom_heart:['قلب مخصص',3000],custom_crown:['تاج مخصص',8000],conan:['كونان المتحرك',15000]};
app.get('/account/inventory',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  res.json({ok:true,inventory:ownershipOf(auth.id).inventory,balance:ensureAccount(auth.id).coins,
    catalog:Object.entries(GIFT_CATALOG).map(([id,[name,price]])=>({id,name,price}))}); });
app.post('/inventory/buy',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  const opId=opIdFromReq(req); const dup=processedResult('inventory-buy',auth.id,opId);
  if(dup) return res.json({...dup,duplicate:true});
  const giftId=String(req.body.giftId||req.body.id||'').slice(0,60);
  const item=Object.prototype.hasOwnProperty.call(GIFT_CATALOG,giftId)?GIFT_CATALOG[giftId]:null;
  if(!item) return res.status(404).json({ok:false,error:'الهدية مو موجودة بالمخزون'});
  const qty=Math.min(99,Math.max(1,Math.floor(Number(req.body.qty)||1)));
  const price=item[1]*qty;
  const acct=ensureAccount(auth.id);
  if((acct.coins||0)<price) return res.status(400).json({ok:false,error:'رصيدك ما بيكفي',price,balance:acct.coins});
  const entryId=opId?('inventory:'+auth.id+':'+opId):('inventory:'+auth.id+':'+giftId+':'+crypto.randomBytes(6).toString('hex'));
  if(!ledger.some(e=>e.id===entryId)){
    acct.coins-=price; acct.updatedAt=Date.now();
    acct.inventory=(acct.inventory&&typeof acct.inventory==='object')?acct.inventory:{};
    acct.inventory[giftId]=(Math.max(0,Math.floor(Number(acct.inventory[giftId])||0))+qty);
    pushLedger({id:entryId,userId:String(auth.id),amount:-price,type:'inventory-buy',note:item[0]+(qty>1?' ×'+qty:''),at:Date.now(),operationId:opId,giftId,qty});
    addSupportPoints(auth.id,price); notifyBalance(auth.id,-price,'inventory-buy');
  }
  const out={ok:true,giftId,name:item[0],qty,price,balance:acct.coins,inventory:ownershipOf(auth.id).inventory};
  rememberProcessed('inventory-buy',auth.id,opId,out); scheduleSave(); res.json(out);
});
/* Gift history: sent + received from the ledger, once each. */
app.get('/account/gifts',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const uid=String(resolveAccountId(String(auth.id)));
  const nameOf=(id)=>{ id=String(resolveAccountId(String(id||'')));
    return (authAccounts[id]&&authAccounts[id].name)||(accounts[id]&&accounts[id].name)||('آيدي '+id); };
  const sent=ledger.filter(e=>e.type==='gift-send'&&String(resolveAccountId(e.userId))===uid)
    .slice(-100).reverse().map(e=>({id:e.id,ref:e.id,at:e.at,kind:'sent',gift:e.note||'هدية',
      value:Math.floor(Number(e.giftValue)||Math.abs(Number(e.amount)||0)),qty:e.qty||1,
      fromInventory:!!e.fromInventory,toId:e.toId||null,toName:e.toId?nameOf(e.toId):''}));
  const received=ledger.filter(e=>e.type==='gift-host-60'&&String(resolveAccountId(e.userId))===uid)
    .slice(-100).reverse().map(e=>({id:e.id,ref:e.id,at:e.at,kind:'received',
      gift:'هدية وصلتك',share:Math.abs(Number(e.amount)||0),
      fromId:e.fromId||null,fromName:e.fromId?nameOf(e.fromId):''}));
  const all=sent.concat(received).sort((a,b)=>(b.at||0)-(a.at||0)).slice(0,100);
  res.json({ok:true,sent,received,gifts:all}); });
/* Magic lamp (server): energy from real gifts in a room, capped at the
   level target, contributors by account. Opening pays the final sender
   10% of the triggering gift only — always less than the gift price —
   once per round, ledgered as type 'lamp'. */
const LAMP_TARGETS=[1000,2500,6000,12000,25000];
function lampRoomState(roomId){
  const k=String(roomId||'').slice(0,80)||'room';
  let st=lampRooms[k];
  if(!st||typeof st!=='object') st=lampRooms[k]={level:1,energy:0,contrib:{},round:1,lastResult:null,refreshAt:Date.now()+5*3600*1000};
  if(!st.contrib||typeof st.contrib!=='object') st.contrib={};
  if(st.refreshAt&&st.refreshAt<Date.now()){ st.energy=0; st.contrib={}; st.round=(st.round||1)+1; st.refreshAt=Date.now()+5*3600*1000; }
  st.level=Math.min(5,Math.max(1,Math.floor(Number(st.level)||1)));
  const target=LAMP_TARGETS[st.level-1];
  st.energy=Math.min(target,Math.max(0,Math.floor(Number(st.energy)||0)));
  return st;
}
function lampPublic(roomId,myId){
  const st=lampRoomState(roomId); const target=LAMP_TARGETS[st.level-1];
  const contributors=Object.entries(st.contrib).map(([id,v])=>({id:String(id),
    name:(authAccounts[id]&&authAccounts[id].name)||(accounts[id]&&accounts[id].name)||('آيدي '+id),
    value:Math.floor(Number(v)||0)})).filter(x=>x.value>0).sort((a,b)=>b.value-a.value).slice(0,10);
  return {roomId:String(roomId||''),level:st.level,target,energy:Math.min(target,st.energy),
    round:st.round||1,refreshAt:st.refreshAt||null,contributors,
    myContribution:myId?Math.floor(Number(st.contrib[String(myId)])||0):0,
    lastResult:st.lastResult||null,rewardPct:10};
}
app.get('/lamp',(req,res)=>res.status(410).json({ok:false,error:'lamp-removed'})); /* HALA_REMOVE_LAMP_V1 */

/* ===== HALA_TRANSPARENT_GIFTS_V1: هدايا شفافة متحركة من لوحة التحكم =====
   الهدية الشفافة = سجل في giftCatalog فيه mediaUrl (webm/gif/mp4 برابط
   https) وcategory='transparent'. افتراضياً موقّفة وبلا سعر (price=0 يعني
   «السعر لسا ما تحدّد» — ما منخترع سعر). التفعيل والسعر للمالك (محمد) بس.
   الإرسال عبر /gifts/send الحالي نفسه: الخادم بياخد السعر من الكتالوج
   وبيتجاهل amount الجاي من العميل، والخصم مرة وحدة بالـoperationId
   الحالي. بعد نجاح الخصم الخادم نفسه بيبثّ الأنيميشن لغرفة الهدية،
   فما في أنيميشن بلا دفع، والتكرار ما بيخصم ولا بيبثّ مرة تانية. */
function tgValidMediaUrl(u){
  u=String(u||'').trim();
  if(u.length<12||u.length>500||/[\s"'<>\\]/.test(u)) return '';
  let p; try{ p=new URL(u); }catch(e){ return ''; }
  if(p.protocol!=='https:') return '';
  if(!/\.(webm|gif|mp4)$/i.test(p.pathname)) return '';
  return u;
}
function tgIsTransparent(g){ return !!(g&&(g.category==='transparent'||g.mediaUrl)); }
function tgSendable(g){ return !!(g&&tgIsTransparent(g)&&g.enabled===true&&Math.floor(Number(g.price)||0)>0&&tgValidMediaUrl(g.mediaUrl)); }
function tgPublic(g){
  const mediaUrl=tgValidMediaUrl(g&&g.mediaUrl);
  return {id:String(g.id||''),name:String(g.name||''),price:Math.max(0,Math.floor(Number(g.price)||0)),
    category:String(g.category||'custom'),icon:String(g.icon||'🎁').slice(0,10),
    mediaUrl:mediaUrl||null,transparent:tgIsTransparent(g),
    enabled:tgIsTransparent(g)?tgSendable(g):g.enabled!==false};
}
/* HALA_EXACT_11_GIFTS_V1: الهدايا الـ11 اللي بعتها محمد 2026-12-29 */
const HALA_11_GIFTS=[["tg_hala_1","قلب الحب","💗"],["tg_hala_2","رقصة القصر","💃"],["tg_hala_3","زهرة اللوتس","🪷"],["tg_hala_4","الغيتار الذهبي","🎸"],["tg_hala_5","الصاروخ الذهبي","🚀"],["tg_hala_6","قهوة ملكية","☕"],["tg_hala_7","الميكروفون الذهبي","🎤"],["tg_hala_8","خاتم الألماس","💍"],["tg_hala_9","وردة حمراء","🌹"],["tg_hala_10","الألماسة","💎"],["tg_hala_11","التاج الملكي","👑"]];
/* HALA_GIFTS_12_NEW_V1: 12 هدية جديدة بعتها محمد 2027-01-01 18:31،
   نفس فيديوهاته بالضبط (gifts/gift-12..23.mp4). السعر 100000 ومفعلة
   بأمره. الأسماء من صور الفيديو وقابلة للتعديل من اللوحة. */
const HALA_12_NEW_GIFTS=[["tg_hala_12","قصر الكريستال","🏰"],["tg_hala_13","يخت الأحلام","⛵"],["tg_hala_14","الأسد الذهبي","🦁"],["tg_hala_15","محاربا الكريستال","⚔️"],["tg_hala_16","التنين الكريستالي","🐉"],["tg_hala_17","مرآة القصر","🪞"],["tg_hala_18","أميرة الورود","🌸"],["tg_hala_19","عناق الأمير","💞"],["tg_hala_20","بحيرة اللوتس","🪷"],["tg_hala_21","نجم الغيتار","🎸"],["tg_hala_22","عرش القمر","🌙"],["tg_hala_23","تاج الملوك","👑"]];
const HALA_ALL_TG_GIFTS=HALA_11_GIFTS.concat(HALA_12_NEW_GIFTS);
/* HALA_GIFTS_PRICE_10000_V1: محمد حدد سعر الـ11 كل وحدة 10000 ومفعلة 2027-01-01
   والـ12 الجدد 100000 ومفعلة بأمره بنفس اليوم. */
function seedTransparentGifts(){ /* AUDIT5: never delete owner-added transparent gifts on restart */
  HALA_ALL_TG_GIFTS.forEach((x,n)=>{ const url="https://muhammad-hala.github.io/hala-chat-live/gifts/gift-"+(n+1)+".mp4";
    let g=giftCatalog.find(y=>String(y.id)===x[0]);
    if(g){ g.name=x[1]; g.icon=x[2]; g.category="transparent"; g.mediaUrl=url; }
    else giftCatalog.push({id:x[0],name:x[1],price:n<11?10000:100000,category:"transparent",icon:x[2],mediaUrl:url,enabled:true}); });
}
seedTransparentGifts();
function runExact11PriceMigration(){ seedTransparentGifts(); let changed=false;
  if(!migrations['exact11-price10000-20270101']){
    HALA_11_GIFTS.forEach(x=>{ const g=giftCatalog.find(y=>String(y.id)===x[0]); if(g){ g.price=10000; g.enabled=true; } });
    migrations['exact11-price10000-20270101']={at:Date.now(),price:10000,enabled:true}; changed=true;
    console.log('Exact 11 gifts: price 10000 enabled');
  }
  if(!migrations['gifts12-price100000-20270101']){
    HALA_12_NEW_GIFTS.forEach(x=>{ const g=giftCatalog.find(y=>String(y.id)===x[0]); if(g){ g.price=100000; g.enabled=true; } });
    migrations['gifts12-price100000-20270101']={at:Date.now(),price:100000,enabled:true}; changed=true;
    console.log('12 new gifts: price 100000 enabled');
  }
  if(changed) scheduleSave();
}
function tgFind(id){ id=String(id||''); return giftCatalog.find(g=>String(g.id)===id)||null; }
app.post('/gifts/send',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  const opId=opIdFromReq(req); const dup=processedResult('gift-send',auth.id,opId);
  if(dup) return res.json({...dup,duplicate:true});
  const fromInventory=!!(req.body.fromInventory||req.body.useInventory);
  const invGiftId=String(req.body.giftId||'').slice(0,60);
  const invQty=Math.min(99,Math.max(1,Math.floor(Number(req.body.qty)||1)));
  let amount=Math.floor(Number(req.body.amount));
  const sendQty=Math.min(520,Math.max(1,Math.floor(Number(req.body.qty)||1)));
  const catalogGift=tgFind(invGiftId);
  const transparentGift=(catalogGift&&tgIsTransparent(catalogGift))?catalogGift:null;
  if(!catalogGift&&/^tg_/.test(invGiftId)) return res.status(404).json({ok:false,error:'الهدية مو موجودة'});
  if(transparentGift){
    if(fromInventory) return res.status(400).json({ok:false,error:'الهدايا الشفافة ما بتنبعت من المخزون'});
    if(!tgSendable(transparentGift)) return res.status(400).json({ok:false,error:'هالهدية موقّفة حالياً أو سعرها لسا ما تحدّد'});
    amount=Math.floor(Number(transparentGift.price))*sendQty; /* سعر الخادم بس، amount العميل بينتجاهل */
  } else if(fromInventory){
    const item=Object.prototype.hasOwnProperty.call(GIFT_CATALOG,invGiftId)?GIFT_CATALOG[invGiftId]:null;
    if(!item) return res.status(404).json({ok:false,error:'الهدية مو موجودة بمخزونك'});
    amount=item[1]*invQty;
  } else if(Object.prototype.hasOwnProperty.call(GIFT_CATALOG,invGiftId)){
    amount=GIFT_CATALOG[invGiftId][1]*sendQty; /* هدية معروفة: السعر من الخادم مو من العميل */
  } else if(catalogGift&&Math.floor(Number(catalogGift.price)||0)>0){
    if(catalogGift.enabled===false) return res.status(400).json({ok:false,error:'هالهدية موقفة حالياً'});
    amount=Math.floor(Number(catalogGift.price))*sendQty;
  } else return res.status(404).json({ok:false,error:'الهدية مو موجودة'}); /* AUDIT4: client amount never trusted */
  let toId=resolveAccountId(String(req.body.toId||'').slice(0,30));
  if(!toId||(!authAccounts[toId]&&toId!=='1')){ const nm=String(req.body.toName||'').trim().slice(0,30);
    const hits=Object.entries(authAccounts).filter(([id,a])=>a.name===nm);
    if(hits.length===1) toId=hits[0][0]; else if(nm==='محمد') toId='1'; }
  if(!toId||!Number.isFinite(amount)||amount<=0||amount>1e9) return res.status(400).json({ok:false,error:'invalid gift'});
  if(toId===String(auth.id)) return res.status(400).json({ok:false,error:'ما فيك تهدي حالك'});
  if(toId!=='1'&&!authAccounts[toId]) return res.status(404).json({ok:false,error:'المستلم مو موجود'});
  if(banned[auth.id]&&(!banned[auth.id].until||banned[auth.id].until>Date.now())) return res.status(403).json({ok:false,error:'حسابك محظور حالياً'});
  const dmGift=!!req.body.dm; /* HALA_DM_GIFT_V1 */
  if(isBanned(toId)) return res.status(403).json({ok:false,error:'المستلم محظور'}); if(typeof dmBlocked==='function'&&dmBlocked(auth.id,toId)) /* AUDIT4 */ return res.status(403).json({ok:false,error:'blocked'}); /* HALA_DM_GIFT_V1 */
  const sender=accounts[auth.id];
  if(!sender) return res.status(400).json({ok:false,error:'ما عندك رصيد بالخادم'});
  if(fromInventory){
    const have=Math.max(0,Math.floor(Number((sender.inventory||{})[invGiftId])||0));
    if(have<invQty) return res.status(400).json({ok:false,error:'مخزونك ما فيه هالهدية — اشتريها من المتجر أولاً',inventory:ownershipOf(auth.id).inventory});
  } else if((sender.coins||0)<amount) return res.status(400).json({ok:false,error:'insufficient balance'});
  const giftId=opId?('gift:'+auth.id+':'+opId):crypto.randomBytes(8).toString('hex');
  if(ledger.some(e=>e.id===giftId+'-send')){
    const out={ok:true,duplicate:true,giftId,amount,balance:sender.coins};
    rememberProcessed('gift-send',auth.id,opId,out); return res.json(out);
  }
  const host=Math.floor(amount*0.60);
  let agencyShare=Math.floor(amount*0.20);
  let appShare=amount-host-agencyShare;
  const agencyId=String(req.body.agencyId||'').slice(0,40);
  const agency=Object.values(agencies).find(a=>a.members&&a.members.some(m=>String(m.userId)===toId)&&(!agencyId||String(a.id)===agencyId)); /* HALA_SECURITY_AUDIT3_V1 */
  if(!agency){ appShare+=agencyShare; agencyShare=0; }
  const at=Date.now();
  if(fromInventory){
    sender.inventory=sender.inventory||{};
    sender.inventory[invGiftId]=Math.max(0,Math.floor(Number(sender.inventory[invGiftId])||0)-invQty);
    if(!sender.inventory[invGiftId]) delete sender.inventory[invGiftId];
  } else sender.coins-=amount;
  sender.updatedAt=at; addSupportPoints(auth.id,amount); const lvlBefore=levels100Of(auth.id); awardLevel100(auth.id,'support',amount,giftId,'gift-send');
  const recipient=ensureAccount(toId); recipient.coins=(recipient.coins||0)+host; recipient.updatedAt=at;
  /* HALA_DIAMONDS_GIFT_V1: المستلم بياخد ألماس = 60% من قيمة الهدية الكاملة
     (هدية 1000 كوينز = 600 ألماسة) بمحفظة الألماس، إضافةً لحصة الكوينز.
     خصم المرسل وتقسيم 60/20/20 للكوينز ما بيتغيروا. */
  const diamondsEarned=Math.floor(amount*0.60);
  recipient.diamonds=Math.max(0,Math.floor(Number(recipient.diamonds)||0))+diamondsEarned;
  addAttractionPoints(toId,amount); awardLevel100(toId,'charm',amount,giftId,'gift-receive');
  if(agency){ agency.earnings=(agency.earnings||0)+agencyShare; const mem=agency.members.find(m=>String(m.userId)===toId); if(mem) mem.points=(mem.points||0)+host; }
  const giftName=transparentGift?String(transparentGift.name).slice(0,60):(Object.prototype.hasOwnProperty.call(GIFT_CATALOG,invGiftId)?GIFT_CATALOG[invGiftId][0]:String(req.body.giftName||req.body.gift||'gift').slice(0,60)); /* HALA_DM_GIFT_V1 */
  pushLedger({id:giftId+'-send',userId:String(auth.id),amount:fromInventory?0:-amount,type:'gift-send',note:giftName,at,operationId:opId,toId,giftId:invGiftId||null,qty:transparentGift?sendQty:invQty,giftValue:amount,fromInventory});
  pushLedger({id:giftId+'-host',userId:toId,amount:host,type:'gift-host-60',note:'60%',at,operationId:opId,fromId:String(auth.id),giftValue:amount});
  if(diamondsEarned>0&&!ledger.some(e=>e.id===giftId+'-diamonds')) pushLedger({id:giftId+'-diamonds',userId:toId,amount:diamondsEarned,currency:'diamonds',type:'gift-diamonds',note:giftName,at,operationId:opId,fromId:String(auth.id),giftValue:amount,diamondsAfter:recipient.diamonds}); /* HALA_DIAMONDS_GIFT_V1 */
  if(agency&&agencyShare) pushLedger({id:giftId+'-agency',userId:String(agency.ownerId),amount:agencyShare,type:'gift-agency-20',note:agency.name,at,operationId:opId,agencyId:String(agency.id),hostId:toId,giftValue:amount}); /* HALA_SALARIES_V1 attribution */
  if(appShare) pushLedger({id:giftId+'-app',userId:'1',amount:appShare,type:'gift-app-20',note:'app share',at,operationId:opId,agencyId:agency?String(agency.id):null,hostId:toId,giftValue:amount}); /* HALA_SALARIES_V1 attribution */
  notifyBalance(toId,host,'gift-host-60'); notifyBalance(auth.id,fromInventory?0:-amount,'gift-send');
  const lampRoomId=String(req.body.roomId||'').slice(0,80); /* HALA_REMOVE_LAMP_V1: no lamp energy/reward */
  const lvlAfter=levels100Of(auth.id); const levelUps=['support','charm','charge'].filter(k=>lvlAfter[k].level>lvlBefore[k].level).map(k=>({kind:k,from:lvlBefore[k].level,to:lvlAfter[k].level})); const out={ok:true,giftId,amount,fromInventory,transparentGift:transparentGift?{...tgPublic(transparentGift),qty:sendQty}:null,levels100:lvlAfter,levelUps,split:{host,agency:agencyShare,app:appShare},diamondsEarned,policy:GIFT_POLICY,balance:sender.coins,inventory:ownershipOf(auth.id).inventory};
  rememberProcessed('gift-send',auth.id,opId,out);
  if(dmGift){ /* HALA_DM_GIFT_V1: رسالة هدية بالخاص بعد الخصم مرة وحدة */
    const dmMsg={id:crypto.randomBytes(8).toString('hex'),fromId:String(auth.id),
      fromName:(authAccounts[auth.id]&&authAccounts[auth.id].name)||sender.name||'',
      toId:String(toId),groupId:null,text:'',at,readAt:null,readBy:[String(auth.id)],
      gift:{giftId:invGiftId||null,name:giftName,icon:String(req.body.giftIcon||'🎁').slice(0,10),value:amount,qty:transparentGift?sendQty:invQty,coinsReceived:host,diamondsEarned,giftTxId:giftId}};
    messages.push(dmMsg); out.dmMessage=dmMsg;
    try{ io.to('user:'+toId).emit('dm-message',dmMsg); io.to('user:'+auth.id).emit('dm-message',dmMsg);
      sendPushToUser(toId,{title:'🎁 '+(dmMsg.fromName||'هدية'),body:'وصلك '+giftName+' بالخاص · +'+diamondsEarned+' ألماسة 💎',tag:'hala-dm-gift-'+auth.id}); }catch(e){}
  }
  scheduleSave();
  const _tgRoomId=String(lampRoomId).replace(/^hala-room-/,'');
  const _tgSenderInRoom=[_tgRoomId,'hala-room-'+_tgRoomId].some(k=>rooms[k]&&[...rooms[k].users.values()].some(u=>String(u.userId||'')===String(auth.id)));
  if(transparentGift&&lampRoomId&&_tgSenderInRoom){ /* AUDIT5: animation only into a room the sender is actually in */
    const tgPayload={from:'server:'+auth.id,fromName:(authAccounts[auth.id]&&authAccounts[auth.id].name)||sender.name||'',
      to:(authAccounts[toId]&&authAccounts[toId].name)||recipient.name||'',toId,
      gift:transparentGift.id,price:amount,qty:sendQty,giftTxId:giftId,
      transparentGift:{...tgPublic(transparentGift),qty:sendQty},at};
    try{ io.to('hala-room-'+_tgRoomId).emit('gift',tgPayload); io.to(_tgRoomId).emit('gift',tgPayload); }catch(e){}
  }
  res.json(out);
});

/* Mini room games (dice/lucky): server decides, one debit, payout, net. */

/* ===== Server rewards: quiz / wheel / tasks / envelopes =====
   One operationId = one credit. Daily caps + cooldowns server-side;
   client can no longer mint via local coins+= or account-state delta. */
const QUIZ_ANSWERS=[1,2,0,1,0,1];
const WHEEL_PRIZES_S=[{label:'٥٠ عملة',coins:50},{label:'٢٥٠ عملة',coins:250},{label:'وردة 🎁',gift:'rose'},{label:'١٠٠٠ عملة',coins:1000},{label:'١٠٠ عملة',coins:100},{label:'نجمة 🎁',gift:'star'},{label:'٥٠٠ عملة',coins:500},{label:'صندوق مفاجأة 🎁',coins:333}];
const TASK_REWARDS={t_gift3:150,t_gift10:500,t_mic:100,t_voice:200,t_charge:250};
function dayKey(){ return new Date().toISOString().slice(0,10); }
function rewardState(id){ const k=id+':'+dayKey(); if(!rewardClaims[k])rewardClaims[k]={quizCoins:0,quizAt:0,wheel:0,tasks:{}}; return rewardClaims[k]; }
/* Cap/cooldown/spins come from the real ledger (incl. earnings from an
   earlier session today), never only from this session's counter. */
function startOfToday(){ const d=new Date(); d.setHours(0,0,0,0); return d.getTime(); }
function rewardLedgerToday(id,type){ const from=startOfToday(); return ledger.filter(e=>String(resolveAccountId(String(e.userId||'')))===String(id)&&e.type===type&&e.at>=from); }
function syncRewardState(id){ const st=rewardState(String(id));
  const quiz=rewardLedgerToday(id,'reward-quiz');
  st.quizCoins=Math.max(st.quizCoins||0,quiz.reduce((a,e)=>a+Math.max(0,Number(e.amount)||0),0));
  const lastQuiz=quiz.reduce((a,e)=>Math.max(a,e.at||0),0);
  st.quizAt=Math.max(st.quizAt||0,lastQuiz);
  st.wheel=Math.max(st.wheel||0,rewardLedgerToday(id,'reward-wheel').length);
  return st; }
app.get('/rewards/state',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const st=syncRewardState(String(auth.id));
  res.json({ok:true,quiz:{earnedToday:st.quizCoins,cap:3600,cooldownUntil:st.quizAt?st.quizAt+60000:0},wheel:{spinsLeft:Math.max(0,3-st.wheel)},balance:ensureAccount(auth.id).coins}); });
app.post('/rewards/claim',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const kind=String(req.body.kind||''); const opId=opIdFromReq(req);
  if(!opId) return res.status(400).json({ok:false,error:'operationId required'});
  const dup=processedResult('reward-'+kind,auth.id,opId); if(dup) return res.json({...dup,duplicate:true});
  const acct=ensureAccount(auth.id), st=syncRewardState(String(auth.id)); let amount=0,note='',extra={};
  if(kind==='quiz'){ const qi=Math.floor(Number(req.body.questionId)), ans=Math.floor(Number(req.body.answerIndex));
    if(!(qi>=0&&qi<QUIZ_ANSWERS.length)) return res.status(400).json({ok:false,error:'سؤال غير صالح'});
    if(st.quizCoins>=3600) return res.status(429).json({ok:false,error:'وصلت سقف أسئلة اليوم (3,600) — ارجع بكرا',earnedToday:st.quizCoins,cap:3600});
    if(Date.now()-st.quizAt<60000) return res.status(429).json({ok:false,error:'استنى دقيقة بين كل سؤال وسؤال',retryAfterMs:60000-(Date.now()-st.quizAt),earnedToday:st.quizCoins,cap:3600});
    st.quizAt=Date.now();
    if(ans!==QUIZ_ANSWERS[qi]){ const out={ok:true,correct:false,amount:0,balance:acct.coins,earnedToday:st.quizCoins,cap:3600}; rememberProcessed('reward-quiz',auth.id,opId,out); scheduleSave(); return res.json(out); }
    amount=Math.min(1200,3600-st.quizCoins); st.quizCoins+=amount; note='إجابة صحيحة'; extra={correct:true,earnedToday:st.quizCoins,cap:3600};
  } else if(kind==='wheel'){ if(st.wheel>=3) return res.status(429).json({ok:false,error:'خلصت لفّات اليوم — ارجع بكرا',spinsLeft:0});
    const idx=crypto.randomInt(WHEEL_PRIZES_S.length), pr=WHEEL_PRIZES_S[idx]; st.wheel++;
    amount=pr.coins||0; note=pr.label; extra={index:idx,prize:pr,spinsLeft:3-st.wheel};
    if(pr.gift){ acct.inventory=acct.inventory||{}; acct.inventory[pr.gift]=(acct.inventory[pr.gift]||0)+1; }
  } else if(kind==='task'){ const tid=String(req.body.taskId||''); if(!(tid in TASK_REWARDS)) return res.status(400).json({ok:false,error:'مهمة غير صالحة'});
    if(st.tasks[tid]) return res.status(429).json({ok:false,error:'جمعت مكافأة هالمهمة اليوم'});
    { /* AUDIT5: verify the task from the real ledger today */
      const from=startOfToday(); const mine=ledger.filter(e=>String(e.userId)===String(auth.id)&&e.at>=from);
      const giftCount=mine.filter(e=>e.type==='gift-send').reduce((a,e)=>a+Math.max(1,Math.floor(Number(e.qty)||1)),0);
      const charged=mine.some(e=>e.type==='topup'||e.type==='agent-topup');
      const seatedNow=Object.values(rooms).some(r=>r&&r.users&&[...r.users.values()].some(u=>String(u.userId||'')===String(auth.id)&&u.seat!==null&&u.seat!==undefined)); const done={t_gift3:giftCount>=3,t_gift10:giftCount>=10,t_charge:charged,t_mic:seatedNow,t_voice:seatedNow}[tid]; /* AUDIT5 mic/voice need server-seen seat */
      if(!done) return res.status(403).json({ok:false,error:'لسا ما كملت هالمهمة اليوم'});
    }
    st.tasks[tid]=Date.now(); amount=TASK_REWARDS[tid]; note=tid;
  } else return res.status(400).json({ok:false,error:'نوع مكافأة غير صالح'});
  const eid='reward:'+kind+':'+auth.id+':'+opId;
  if(!ledger.some(e=>e.id===eid)){ acct.coins=(acct.coins||0)+amount; acct.updatedAt=Date.now();
    pushLedger({id:eid,userId:String(auth.id),amount,type:'reward-'+kind,note,at:Date.now(),operationId:opId}); }
  if(kind==='quiz'||kind==='wheel'){ const ge={id:eid,userId:String(auth.id),game:kind==='quiz'?'quiz':'wheel',bet:0,payout:amount,net:amount,result:kind==='quiz'?'تحدي أسئلة — إجابة صحيحة':'عجلة الحظ — '+note,detail:{},clientRequestId:opId,at:Date.now()};
    if(!casinoLog.some(e=>e.id===eid)){ try{gameStats();}catch(e){} casinoLog.push(ge); if(casinoLog.length>5000)casinoLog=casinoLog.slice(-5000); try{recordGameStat(ge);}catch(e){} } }
  const out={ok:true,amount,balance:acct.coins,...extra}; rememberProcessed('reward-'+kind,auth.id,opId,out); scheduleSave(); res.json(out); });
app.post('/envelope/create',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const opId=opIdFromReq(req); if(!opId) return res.status(400).json({ok:false,error:'operationId required'});
  const dup=processedResult('envelope-create',auth.id,opId); if(dup) return res.json({...dup,duplicate:true});
  const total=Math.floor(Number(req.body.total)),count=Math.floor(Number(req.body.count));
  if(!(total>=50&&count>=1&&count<=20&&total>=count)) return res.status(400).json({ok:false,error:'مغلف غير صالح'});
  const acct=ensureAccount(auth.id); if((acct.coins||0)<total) return res.status(400).json({ok:false,error:'رصيدك ما بيكفي',balance:acct.coins});
  const parts=[]; let left=total; const equal=req.body.type==='equal';
  for(let i=0;i<count;i++){ if(i===count-1)parts.push(left); else if(equal){const v=Math.floor(total/count);parts.push(v);left-=v;}
    else{const mx=Math.max(1,Math.min(Math.floor(left/(count-i)*1.8),left-(count-i-1)));const v=1+crypto.randomInt(mx);parts.push(v);left-=v;} }
  acct.coins-=total; acct.updatedAt=Date.now();
  const env={id:'ENV-'+crypto.randomBytes(6).toString('hex').toUpperCase(),senderId:String(auth.id),sender:auth.name||'',total,count,msg:String(req.body.msg||'').slice(0,120),parts,claimed:{},at:Date.now(),roomId:String(req.body.roomId||'').slice(0,40)};
  serverEnvelopes[env.id]=env;
  pushLedger({id:'envelope-create:'+auth.id+':'+opId,userId:String(auth.id),amount:-total,type:'envelope',note:'إنشاء مغلف أحمر',at:Date.now(),operationId:opId});
  const out={ok:true,envelope:{id:env.id,total,count,left:parts.length},balance:acct.coins};
  rememberProcessed('envelope-create',auth.id,opId,out); scheduleSave(); res.json(out); });
app.post('/envelope/claim',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const env=serverEnvelopes[String(req.body.id||'')]; if(!env) return res.status(404).json({ok:false,error:'المغلف مو موجود'});
  if(env.senderId===String(auth.id)) return res.status(400).json({ok:false,error:'مغلفك أنت — ما فيك تفتحه'});
  if(env.claimed[auth.id]!=null) return res.json({ok:true,duplicate:true,amount:env.claimed[auth.id],left:env.parts.length,balance:ensureAccount(auth.id).coins});
  if(!env.parts.length) return res.status(400).json({ok:false,error:'خلص المغلف',left:0});
  const amt=env.parts.shift(); env.claimed[auth.id]=amt; const acct=ensureAccount(auth.id);
  acct.coins=(acct.coins||0)+amt; acct.updatedAt=Date.now();
  pushLedger({id:'envelope-claim:'+env.id+':'+auth.id,userId:String(auth.id),amount:amt,type:'envelope',note:'فتح مغلف أحمر من '+(env.sender||env.senderId),at:Date.now()});
  scheduleSave(); res.json({ok:true,amount:amt,left:env.parts.length,balance:acct.coins}); });

app.post('/mini/play',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  const opId=opIdFromReq(req); const dup=processedResult('mini-play',auth.id,opId);
  if(dup) return res.json({...dup,duplicate:true});
  const game=String(req.body.game||'');
  const base={dice:{name:'نرد الحظ'},lucky:{name:'الرقم المحظوظ'}}[game];
  if(base&&gamesCfg()['mini-'+game]===false) return res.status(403).json({ok:false,error:'هاللعبة موقوفة حالياً'}); /* AUDIT5 mini has an off switch */
  const betRaw=Math.floor(Number(req.body.bet)||100);
  const conf=base?{name:base.name,bet:Math.min(100000,Math.max(100,betRaw))}:null;
  if(!conf) return res.status(400).json({ok:false,error:'لعبة غير معروفة'});
  const acct=ensureAccount(auth.id);
  if((acct.coins||0)<conf.bet) return res.status(400).json({ok:false,error:'رصيدك ما بيكفي',balance:acct.coins});
  let payout=0,result='',detail={};
  if(game==='dice'){ const a=1+crypto.randomInt(6),b=1+crypto.randomInt(6),sum=a+b;
    payout=sum>=9?conf.bet*3:sum===7?conf.bet*2:0; result='المجموع '+sum; detail={a,b,sum}; }
  else { const pick=Math.min(6,Math.max(1,Math.floor(Number(req.body.pick)||1)));
    const n=1+crypto.randomInt(6);
    payout=n===pick?conf.bet*5:Math.abs(n-pick)===1?Math.floor(conf.bet*1.5):0; result='طلع '+n; detail={n,pick}; }
  const at=Date.now(); const eid='mini:'+auth.id+':'+(opId||crypto.randomBytes(8).toString('hex'));
  acct.coins-=conf.bet; pushLedger({id:eid+'-bet',userId:String(auth.id),amount:-conf.bet,type:'mini-'+game+'-bet',note:conf.name,at,operationId:opId});
  if(payout>0){ acct.coins+=payout; pushLedger({id:eid+'-win',userId:String(auth.id),amount:payout,type:'mini-'+game+'-win',note:result,at,operationId:opId}); }
  acct.updatedAt=at;
  const entry={id:eid,userId:String(auth.id),game:'mini-'+game,bet:conf.bet,payout,net:payout-conf.bet,result,detail,clientRequestId:opId||null,at};
  try{ gameStats(); }catch(e){} /* تهيئة backfill قبل التسجيل حتى ما تنحسب مرتين */
  casinoLog.push(entry); if(casinoLog.length>2000)casinoLog=casinoLog.slice(-2000);
  try{ recordGameStat(entry); }catch(e){}
  notifyBalance(auth.id,payout-conf.bet,'mini-'+game);
  const out={ok:true,game,bet:conf.bet,payout,net:payout-conf.bet,result,detail,balance:acct.coins};
  rememberProcessed('mini-play',auth.id,opId,out); scheduleSave(); res.json(out);
});

/* ===== Store / VIP / frame ownership (server-checked) ===== */
app.get('/store/catalog',(req,res)=>res.json({ok:true,products:Object.entries(STORE_CATALOG).map(([id,p])=>({id,...p})),vipTiers:VIP_TIERS_SERVER}));
app.get('/account/ownership',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const own=ownershipOf(auth.id); res.json({ok:true,id:String(auth.id),...own,balance:ensureAccount(auth.id).coins}); });
function purchaseHandler(req,res){
  const auth=requireAuth(req,res); if(!auth) return;
  const opId=opIdFromReq(req); const dup=processedResult('purchase',auth.id,opId);
  if(dup) return res.json({...dup,duplicate:true});
  const productId=String(req.body.productId||req.body.id||req.body.item||'').slice(0,60);
  const prod=Object.prototype.hasOwnProperty.call(STORE_CATALOG,productId)?STORE_CATALOG[productId]:null;
  if(!prod) return res.status(404).json({ok:false,error:'المنتج مو موجود'});
  const acct=ensureAccount(auth.id);
  const giftToId=req.body.toId?resolveAccountId(String(req.body.toId).slice(0,30)):'';
  if(giftToId&&giftToId!==String(auth.id)){
    if(prod.exclusive) return res.status(403).json({ok:false,error:'«'+prod.name+'» حصري ومو قابل للإهداء'});
    if(giftToId!=='1'&&!authAccounts[giftToId]) return res.status(404).json({ok:false,error:'المستلم مو موجود'});
    const recip=ensureAccount(giftToId);
    if(ownershipOf(giftToId).owned[productId]){
      const out={ok:true,alreadyOwned:true,productId,name:prod.name,price:0,balance:acct.coins,toId:giftToId,...ownershipOf(auth.id)};
      rememberProcessed('purchase',auth.id,opId,out); return res.json(out);
    }
    const giftPrice=prod.price;
    if((acct.coins||0)<giftPrice) return res.status(400).json({ok:false,error:'رصيدك ما بيكفي',price:giftPrice,balance:acct.coins});
    const giftEntryId=opId?('purchase:'+auth.id+':'+opId):('purchase:'+auth.id+':'+productId+':gift:'+crypto.randomBytes(6).toString('hex'));
    if(giftPrice>0&&ledger.some(e=>e.id===giftEntryId)){
      const out={ok:true,duplicate:true,productId,name:prod.name,price:giftPrice,balance:acct.coins,toId:giftToId,...ownershipOf(auth.id)};
      rememberProcessed('purchase',auth.id,opId,out); return res.json(out);
    }
    if(giftPrice>0){
      acct.coins-=giftPrice; acct.updatedAt=Date.now();
      pushLedger({id:giftEntryId,userId:String(auth.id),amount:-giftPrice,type:'purchase-gift',note:prod.name,at:Date.now(),operationId:opId,productId,toId:giftToId});
      addSupportPoints(auth.id,giftPrice); notifyBalance(auth.id,-giftPrice,'purchase-gift');
    }
    recip.owned=(recip.owned&&typeof recip.owned==='object')?recip.owned:{};
    recip.owned[productId]={at:Date.now(),price:giftPrice,expiresAt:prod.days?Date.now()+prod.days*864e5:null,operationId:opId,giftFrom:String(auth.id)};
    recip.updatedAt=Date.now(); notifyBalance(giftToId,0,'gift-product');
    const out={ok:true,productId,name:prod.name,price:giftPrice,balance:acct.coins,toId:giftToId,...ownershipOf(auth.id)};
    rememberProcessed('purchase',auth.id,opId,out); scheduleSave(); return res.json(out);
  }
  if(prod.exclusive&&!exclusiveEligible(auth.id,prod.exclusive))
    return res.status(403).json({ok:false,error:'«'+prod.name+'» حصري ومو للبيع — ما عندك الأهلية'});
  const ownBefore=ownershipOf(auth.id);
  if(ownBefore.owned[productId]&&!prod.exclusive){
    const out={ok:true,alreadyOwned:true,productId,name:prod.name,price:0,balance:acct.coins,...ownershipOf(auth.id)};
    rememberProcessed('purchase',auth.id,opId,out); return res.json(out);
  }
  const price=prod.exclusive?0:prod.price;
  if((acct.coins||0)<price) return res.status(400).json({ok:false,error:'رصيدك ما بيكفي',price,balance:acct.coins});
  const entryId=opId?('purchase:'+auth.id+':'+opId):('purchase:'+auth.id+':'+productId+':'+crypto.randomBytes(6).toString('hex'));
  if(price>0&&ledger.some(e=>e.id===entryId)){
    const out={ok:true,duplicate:true,productId,name:prod.name,price,balance:acct.coins,...ownershipOf(auth.id)};
    rememberProcessed('purchase',auth.id,opId,out); return res.json(out);
  }
  if(price>0){
    acct.coins-=price;
    pushLedger({id:entryId,userId:String(auth.id),amount:-price,type:'purchase',note:prod.name,at:Date.now(),operationId:opId,productId});
    addSupportPoints(auth.id,price); notifyBalance(auth.id,-price,'purchase');
  }
  acct.owned=(acct.owned&&typeof acct.owned==='object')?acct.owned:{};
  acct.owned[productId]={at:Date.now(),price,expiresAt:prod.days?Date.now()+prod.days*864e5:null,operationId:opId};
  acct.active=(acct.active&&typeof acct.active==='object')?acct.active:{};
  const cat=productId.startsWith('st_frame_')?'frame':productId.startsWith('st_entry_')?'entry':null;
  if(cat) acct.active[cat]=productId;
  acct.updatedAt=Date.now();
  const out={ok:true,productId,name:prod.name,price,balance:acct.coins,...ownershipOf(auth.id)};
  rememberProcessed('purchase',auth.id,opId,out); scheduleSave(); res.json(out);
}
app.post('/store/purchase',purchaseHandler);
app.post('/purchase',purchaseHandler);
app.post('/account/purchase',purchaseHandler);
app.post('/store/activate',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  const productId=String(req.body.productId||req.body.id||req.body.item||'').slice(0,60);
  const prod=Object.prototype.hasOwnProperty.call(STORE_CATALOG,productId)?STORE_CATALOG[productId]:null;
  if(!prod) return res.status(404).json({ok:false,error:'المنتج مو موجود'});
  if(!ownsProduct(auth.id,productId))
    return res.status(403).json({ok:false,error:'«'+prod.name+'» مو ملكك أو ما عندك أهليته'});
  const acct=ensureAccount(auth.id);
  acct.active=(acct.active&&typeof acct.active==='object')?acct.active:{};
  const cat=productId.startsWith('st_frame_')?'frame':productId.startsWith('st_entry_')?'entry':'item';
  acct.active[cat]=productId; acct.updatedAt=Date.now(); scheduleSave();
  res.json({ok:true,productId,active:acct.active,...ownershipOf(auth.id)});
});
function vipPurchaseHandler(req,res){
  const auth=requireAuth(req,res); if(!auth) return;
  const opId=opIdFromReq(req); const dup=processedResult('vip-purchase',auth.id,opId);
  if(dup) return res.json({...dup,duplicate:true});
  const wanted=String(req.body.tier||req.body.id||'').toLowerCase();
  const level=Math.floor(Number(req.body.level||req.body.vip||0));
  const tier=VIP_TIERS_SERVER.find(t=>t.id===wanted||t.level===level);
  if(!tier) return res.status(400).json({ok:false,error:'مستوى VIP غير صحيح'});
  const acct=ensureAccount(auth.id);
  const giftToId=req.body.toId?resolveAccountId(String(req.body.toId).slice(0,30)):'';
  if(giftToId&&giftToId!==String(auth.id)){
    if(giftToId!=='1'&&!authAccounts[giftToId]) return res.status(404).json({ok:false,error:'المستلم مو موجود'});
    const recip=ensureAccount(giftToId);
    if(serverVipLevel(giftToId)>=tier.level){
      const out={ok:true,alreadyOwned:true,tier:tier.id,level:tier.level,price:0,balance:acct.coins,toId:giftToId,...ownershipOf(auth.id)};
      rememberProcessed('vip-purchase',auth.id,opId,out); return res.json(out);
    }
    if((acct.coins||0)<tier.price) return res.status(400).json({ok:false,error:'رصيدك ما بيكفي',price:tier.price,balance:acct.coins});
    const giftEntryId=opId?('vip:'+auth.id+':'+opId):('vip:'+auth.id+':'+tier.id+':gift:'+crypto.randomBytes(6).toString('hex'));
    if(ledger.some(e=>e.id===giftEntryId)){
      const out={ok:true,duplicate:true,tier:tier.id,level:tier.level,price:tier.price,balance:acct.coins,toId:giftToId,...ownershipOf(auth.id)};
      rememberProcessed('vip-purchase',auth.id,opId,out); return res.json(out);
    }
    acct.coins-=tier.price; acct.updatedAt=Date.now();
    recip.vip=tier.level; recip.vipTier=tier.id; recip.vipExpiresAt=Date.now()+30*864e5; recip.updatedAt=Date.now();
    pushLedger({id:giftEntryId,userId:String(auth.id),amount:-tier.price,type:'vip-gift',note:tier.name,at:Date.now(),operationId:opId,toId:giftToId});
    addSupportPoints(auth.id,tier.price); notifyBalance(auth.id,-tier.price,'vip-gift'); notifyBalance(giftToId,0,'vip-gift');
    const out={ok:true,tier:tier.id,level:tier.level,price:tier.price,balance:acct.coins,toId:giftToId,...ownershipOf(auth.id)};
    rememberProcessed('vip-purchase',auth.id,opId,out); scheduleSave(); return res.json(out);
  }
  const current=serverVipLevel(auth.id);
  if(current>=tier.level){
    if(current===tier.level) acct.vipTier=tier.id;
    acct.updatedAt=Date.now();
    const out={ok:true,alreadyOwned:true,tier:tier.id,level:tier.level,price:0,balance:acct.coins,...ownershipOf(auth.id)};
    rememberProcessed('vip-purchase',auth.id,opId,out); scheduleSave(); return res.json(out);
  }
  if((acct.coins||0)<tier.price) return res.status(400).json({ok:false,error:'رصيدك ما بيكفي',price:tier.price,balance:acct.coins});
  const entryId=opId?('vip:'+auth.id+':'+opId):('vip:'+auth.id+':'+tier.id+':'+crypto.randomBytes(6).toString('hex'));
  if(ledger.some(e=>e.id===entryId)){
    const out={ok:true,duplicate:true,tier:tier.id,level:tier.level,price:tier.price,balance:acct.coins,...ownershipOf(auth.id)};
    rememberProcessed('vip-purchase',auth.id,opId,out); return res.json(out);
  }
  acct.coins-=tier.price; acct.vip=tier.level; acct.vipTier=tier.id; acct.vipExpiresAt=Date.now()+30*864e5; acct.updatedAt=Date.now();
  pushLedger({id:entryId,userId:String(auth.id),amount:-tier.price,type:'vip-purchase',note:tier.name,at:Date.now(),operationId:opId});
  addSupportPoints(auth.id,tier.price); notifyBalance(auth.id,-tier.price,'vip-purchase');
  const out={ok:true,tier:tier.id,level:tier.level,price:tier.price,balance:acct.coins,...ownershipOf(auth.id)};
  rememberProcessed('vip-purchase',auth.id,opId,out); scheduleSave(); res.json(out);
}
app.post('/vip/purchase',vipPurchaseHandler);
app.post('/store/vip',vipPurchaseHandler);

/* ===== Contest: server-defined prize, claimable once per user =====
   Owner defines contests via POST /admin/contests (or admin collections
   section "contests": title + value/price = prize coins). Client-sent
   amounts are ignored. Legacy contests (box/challenge/bigwin + admin
   single-prize contests) are preserved exactly as before. */
/* ===== HALA_RANKED_CONTESTS_V1: daily/weekly ranked contests =====
   Recurring contests defined by the owner (Mohamed) only:
   - periodType 'daily'  = Berlin calendar day (Europe/Berlin, DST-safe)
   - periodType 'weekly' = Berlin week, Monday 00:00 to next Monday 00:00
   - metric: 'gifts-sent' | 'gifts-received' | 'topup' | 'games'
     Leaderboard is computed from the real server ledger for the period:
       gifts-sent     gift-send value (max(|amount|, giftValue))
       gifts-received gift-host-60 full gift value (giftValue, else
                      received/0.6) — same basis as the attraction ranking
       topup          topup + agent-topup credits only (admin-adjust and
                      contest prizes never count)
       games          total wagered: |(casino|mini)-*-bet| amounts
     Owner ID 1 never ranks. Ties: higher score, then whoever reached
     their total earlier (last contributing ledger entry), then lower ID.
   - prizes: per-rank coins set by Mohamed. NO default prizes exist and a
     ranked contest is DISABLED by default; enabling without at least one
     rank prize is refused. Prize/enabled changes are timestamped in
     prizeHistory/enabledHistory, so editing after a period ends never
     changes what that finished period owes, and disabling after the
     period ends does not cancel winners' claims. Disabling BEFORE the
     period ends cancels that period.
   - counting window: [max(period start, contest creation, first enable),
     period end). The first partial period only counts activity after the
     contest was created/enabled; later periods count in full.
   - claim: POST /contest/claim {contestId, periodKey?} after the period
     ends (default: the most recent finished period; older finished
     periods stay claimable by explicit periodKey). Once per user per
     period, idempotent by operationId + claim key + deterministic ledger
     id, credited as type 'contest-prize'. */
const DEFAULT_CONTESTS=[
  {id:'box',title:'🎁 صندوق فعالية حلا',prizeCoins:250,enabled:true,endsAt:null},
  {id:'challenge',title:'🎮 تحدي ألعاب الليلة',prizeCoins:500,enabled:true,endsAt:null},
  {id:'bigwin',title:'👑 فعالية الفائز الكبير',prizeCoins:1000,enabled:true,endsAt:null}];
const RANKED_METRICS=['gifts-sent','gifts-received','topup','games'];
const RANKED_PERIODS=['daily','weekly'];
function contestNow(){ return Date.now(); }
const BERLIN_TZ='Europe/Berlin';
const berlinFmt=new Intl.DateTimeFormat('en-GB',{timeZone:BERLIN_TZ,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
function berlinParts(ts){ const o={}; for(const p of berlinFmt.formatToParts(new Date(ts))) if(p.type!=='literal') o[p.type]=Number(p.value); return o; }
function berlinOffsetMs(ts){ const p=berlinParts(ts); return Date.UTC(p.year,p.month-1,p.day,p.hour,p.minute,p.second)-Math.floor(ts/1000)*1000; }
function berlinMidnightUtc(y,m,d){
  let start=Date.UTC(y,m-1,d)-berlinOffsetMs(Date.UTC(y,m-1,d,12,0,0));
  for(let k=0;k<3;k++){
    const p=berlinParts(start);
    const diff=Date.UTC(y,m-1,d)-Date.UTC(p.year,p.month-1,p.day,p.hour,p.minute,p.second);
    if(!diff) break; start+=diff;
  }
  return start;
}
function berlinDateKey(y,m,d){ return y+'-'+String(m).padStart(2,'0')+'-'+String(d).padStart(2,'0'); }
function addBerlinDays(y,m,d,n){ const t=new Date(Date.UTC(y,m-1,d+n)); return [t.getUTCFullYear(),t.getUTCMonth()+1,t.getUTCDate()]; }
function contestPeriodFromDate(periodType,y,m,d){
  let days=1;
  if(periodType==='weekly'){
    const dow=new Date(Date.UTC(y,m-1,d)).getUTCDay();
    [y,m,d]=addBerlinDays(y,m,d,-((dow+6)%7)); days=7;
  }
  const [ey,em,ed]=addBerlinDays(y,m,d,days);
  return {key:berlinDateKey(y,m,d),periodType,startsAt:berlinMidnightUtc(y,m,d),endsAt:berlinMidnightUtc(ey,em,ed),timezone:BERLIN_TZ};
}
function contestPeriod(periodType,ts){ const p=berlinParts(ts); return contestPeriodFromDate(periodType,p.year,p.month,p.day); }
function contestPeriodFromKey(periodType,key){
  const mt=/^(\d{4})-(\d{2})-(\d{2})$/.exec(String(key||''));
  if(!mt) return null;
  const y=Number(mt[1]),m=Number(mt[2]),d=Number(mt[3]);
  const chk=new Date(Date.UTC(y,m-1,d));
  if(chk.getUTCFullYear()!==y||chk.getUTCMonth()!==m-1||chk.getUTCDate()!==d) return null;
  const period=contestPeriodFromDate(periodType,y,m,d);
  if(period.key!==key) return null; // weekly keys must be the Monday
  return period;
}
function normalizeRankPrizes(raw){
  let entries=[];
  if(Array.isArray(raw)) entries=raw.map(p=>[p&&(p.rank),p&&(p.prizeCoins!==undefined?p.prizeCoins:(p.coins!==undefined?p.coins:p.amount))]);
  else if(raw&&typeof raw==='object') entries=Object.entries(raw);
  else if(raw===undefined||raw===null) entries=[];
  else return null;
  const seen=new Set(), out=[];
  for(const [rankRaw,coinsRaw] of entries){
    const rank=Math.floor(Number(rankRaw)), coins=Math.floor(Number(coinsRaw));
    if(!Number.isFinite(rank)||rank<1||rank>50||seen.has(rank)) return null;
    if(!Number.isFinite(coins)||coins<=0||coins>1e9) return null;
    seen.add(rank); out.push({rank,prizeCoins:coins});
  }
  return out.sort((a,b)=>a.rank-b.rank);
}
function prizesAt(contest,ts){
  const hist=Array.isArray(contest.prizeHistory)?contest.prizeHistory:[];
  let chosen=null;
  for(const h of hist) if(h&&h.at<ts&&Array.isArray(h.prizes)) chosen=h.prizes;
  if(chosen) return chosen;
  return (contest.createdAt&&contest.createdAt<ts&&Array.isArray(contest.prizes))?contest.prizes:[];
}
function enabledAt(contest,ts){
  const hist=Array.isArray(contest.enabledHistory)?contest.enabledHistory:[];
  let chosen=null;
  for(const h of hist) if(h&&h.at<ts) chosen=!!h.enabled;
  if(chosen!==null) return chosen;
  return !!(contest.createdAt&&contest.createdAt<ts&&contest.enabled);
}
function legacyContestRaw(){ return ((adminCollections&&adminCollections.contests)||[]).filter(c=>c&&c.kind!=='ranked'); }
function rankedContestRaw(){ return ((adminCollections&&adminCollections.contests)||[]).filter(c=>c&&c.kind==='ranked'); }
function contestList(){
  const fromCollections=legacyContestRaw().map(c=>({
    id:String(c.id),title:String(c.title||'مسابقة'),prizeCoins:Math.max(0,Math.floor(Number(c.prizeCoins||c.value||c.price)||0)),
    enabled:c.enabled!==false,endsAt:c.endsAt||null}));
  const adminIds=new Set(fromCollections.map(c=>c.id));
  return DEFAULT_CONTESTS.filter(c=>!adminIds.has(c.id)).concat(fromCollections)
    .filter(c=>c.id&&c.prizeCoins>0);
}
function contestMetricScore(e,metric){
  const amt=Math.abs(Number(e.amount)||0);
  if(metric==='gifts-sent') return e.type==='gift-send'?Math.max(amt,Math.floor(Number(e.giftValue)||0)):0;
  if(metric==='gifts-received') return e.type==='gift-host-60'?Math.max(Math.floor(Number(e.giftValue)||0),Math.round(amt/0.6)):0;
  if(metric==='topup') return (['topup','agent-topup'].includes(e.type)&&Number(e.amount)>0)?Math.floor(Number(e.amount)):0;
  if(metric==='games') return (/^(casino|mini)-.+-bet$/.test(String(e.type||''))&&Number(e.amount)<0)?amt:0;
  return 0;
}
function contestStandings(contest,period){
  const windowStart=Math.max(period.startsAt,contest.createdAt||0,contest.firstEnabledAt||0);
  if(windowStart>=period.endsAt) return [];
  const totals={};
  for(const e of ledger){
    if(!e||e.at<windowStart||e.at>=period.endsAt) continue;
    const score=contestMetricScore(e,contest.metric);
    if(!(score>0)) continue;
    const uid=String(resolveAccountId(String(e.userId||'')));
    if(!uid||uid==='1') continue; // owner never ranks in his own contest
    if(!authAccounts[uid]&&!(accounts[uid]&&accounts[uid].name)) continue;
    const t=totals[uid]=totals[uid]||{id:uid,score:0,achievedAt:0};
    t.score+=score; if(e.at>t.achievedAt) t.achievedAt=e.at;
  }
  return Object.values(totals).filter(t=>t.score>0)
    .sort((a,b)=>(b.score-a.score)||(a.achievedAt-b.achievedAt)||(Number(a.id)-Number(b.id)))
    .map((t,idx)=>({rank:idx+1,id:t.id,score:Math.floor(t.score),achievedAt:t.achievedAt}));
}
function contestPrizeForRank(prizes,rank){ const p=(prizes||[]).find(x=>x.rank===rank); return p?p.prizeCoins:0; }
function contestPublicRow(contest,row,prizes,exact){
  const sb=scoreBucket(row.score);
  return {rank:row.rank,id:row.id,...displayIdOf(row.id),
    name:(authAccounts[row.id]&&authAccounts[row.id].name)||(accounts[row.id]&&accounts[row.id].name)||('آيدي '+row.id),
    photo:(accounts[row.id]&&accounts[row.id].photo)||null,
    level:(typeof userLevels==='function'?userLevels(row.id).main.level:null),
    vip:serverVipLevel(row.id),badges:badgesPublic(row.id),
    // Exact top-up totals reveal what someone spent: bucketed in public,
    // exact only for the owner (admin) and for your own score.
    score:(exact||contest.metric!=='topup')?row.score:null,
    scoreLabel:sb.label,prizeCoins:contestPrizeForRank(prizes,row.rank)};
}
function rankedContestView(contest,authId,exact){
  const now=contestNow();
  const period=contestPeriod(contest.periodType,now);
  const prev=contestPeriod(contest.periodType,period.startsAt-1);
  const curRows=contestStandings(contest,period);
  const prevRows=contestStandings(contest,prev);
  const prevPrizes=prizesAt(contest,prev.endsAt);
  const myCur=authId?curRows.find(r=>r.id===String(authId)):null;
  const myPrev=authId?prevRows.find(r=>r.id===String(authId)):null;
  const claim=authId?contestClaims[contest.id+':'+prev.key+':'+authId]:null;
  const prevPrize=myPrev?contestPrizeForRank(prevPrizes,myPrev.rank):0;
  const claimable=(authId&&enabledAt(contest,prev.endsAt)&&(prevPrize>0||claim))
    ? {periodKey:prev.key,rank:claim?claim.rank:(myPrev?myPrev.rank:null),
       prizeCoins:claim?claim.prizeCoins:prevPrize,claimed:!!claim}
    : null;
  return {id:String(contest.id),title:String(contest.title||'مسابقة'),kind:'ranked',
    periodType:contest.periodType,metric:contest.metric,enabled:contest.enabled===true,
    prizes:Array.isArray(contest.prizes)?contest.prizes:[],
    createdAt:contest.createdAt||null,period,
    leaderboard:curRows.slice(0,50).map(r=>contestPublicRow(contest,r,contest.prizes,exact)),
    totalRanked:curRows.length,
    my:authId?{rank:myCur?myCur.rank:null,score:myCur?myCur.score:0}:null,
    previous:{period:prev,prizes:prevPrizes,enabled:enabledAt(contest,prev.endsAt),
      leaderboard:prevRows.slice(0,exact?50:10).map(r=>contestPublicRow(contest,r,prevPrizes,exact)),
      totalRanked:prevRows.length,
      myRank:myPrev?myPrev.rank:null,myScore:myPrev?myPrev.score:0},
    claimable};
}
app.get('/contests',(req,res)=>{
  const auth=verifyToken(bearer(req));
  const now=contestNow();
  const ranked=rankedContestRaw()
    .filter(c=>c.enabled===true||enabledAt(c,contestPeriod(c.periodType,contestPeriod(c.periodType,now).startsAt-1).endsAt))
    .map(c=>rankedContestView(c,auth?String(auth.id):null,false));
  res.json({ok:true,contests:contestList().filter(c=>c.enabled).map(c=>({...c,
    claimed:auth?!!contestClaims[c.id+':'+auth.id]:false})),ranked});
});
app.get('/contests/:id/leaderboard',(req,res)=>{
  const auth=verifyToken(bearer(req));
  const isOwner=!!(auth&&auth.role==='owner');
  const contest=rankedContestRaw().find(c=>String(c.id)===String(req.params.id));
  if(!contest) return res.status(404).json({ok:false,error:'المسابقة مو موجودة'});
  const now=contestNow();
  const cur=contestPeriod(contest.periodType,now);
  const wanted=String(req.query.period||'current');
  let period=null;
  if(wanted==='current') period=cur;
  else if(wanted==='previous') period=contestPeriod(contest.periodType,cur.startsAt-1);
  else period=contestPeriodFromKey(contest.periodType,wanted);
  if(!period) return res.status(400).json({ok:false,error:'فترة غير صحيحة'});
  if(period.startsAt>now) return res.status(400).json({ok:false,error:'هالفترة لسا ما بلشت'});
  const ended=period.endsAt<=now;
  if(!isOwner&&contest.enabled!==true&&!(ended&&enabledAt(contest,period.endsAt)))
    return res.status(404).json({ok:false,error:'المسابقة مو مفعّلة'});
  const prizes=ended?prizesAt(contest,period.endsAt):(contest.prizes||[]);
  const rows=contestStandings(contest,period);
  const my=auth?rows.find(r=>r.id===String(auth.id)):null;
  const claim=auth?contestClaims[contest.id+':'+period.key+':'+auth.id]:null;
  res.json({ok:true,contest:{id:String(contest.id),title:String(contest.title||'مسابقة'),kind:'ranked',
      periodType:contest.periodType,metric:contest.metric,enabled:contest.enabled===true,prizes},
    period,ended,enabledForPeriod:ended?enabledAt(contest,period.endsAt):contest.enabled===true,
    leaderboard:rows.slice(0,50).map(r=>contestPublicRow(contest,r,prizes,isOwner)),
    totalRanked:rows.length,
    my:auth?{rank:my?my.rank:null,score:my?my.score:0,
      prizeCoins:my?contestPrizeForRank(prizes,my.rank):0,claimed:!!claim}:null});
});
app.get('/admin/contests',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'});
  const ranked=rankedContestRaw().map(c=>({...rankedContestView(c,null,true),
    firstEnabledAt:c.firstEnabledAt||null,updatedAt:c.updatedAt||null,
    claims:Object.entries(contestClaims)
      .filter(([,v])=>v&&v.contestId===String(c.id))
      .map(([key,v])=>({key,...v,
        name:(authAccounts[v.userId]&&authAccounts[v.userId].name)||(accounts[v.userId]&&accounts[v.userId].name)||('آيدي '+v.userId)}))
      .sort((a,b)=>(b.at||0)-(a.at||0)).slice(0,200)}));
  res.json({ok:true,contests:contestList(),legacy:legacyContestRaw(),ranked});
});
app.post('/admin/contests',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'});
  const isRanked=req.body.kind==='ranked'||req.body.metric!==undefined||req.body.periodType!==undefined;
  adminCollections.contests=adminCollections.contests||[];
  if(isRanked){
    const id=String(req.body.id||'').trim().slice(0,60)||('ranked-'+crypto.randomBytes(4).toString('hex'));
    if(!/^[A-Za-z0-9_-]{1,60}$/.test(id)) return res.status(400).json({ok:false,error:'آيدي المسابقة لازم أحرف/أرقام إنجليزية بس'});
    if(DEFAULT_CONTESTS.some(c=>c.id===id)) return res.status(409).json({ok:false,error:'هالآيدي مستخدم لمسابقة افتراضية'});
    const title=String(req.body.title||'').trim().slice(0,120);
    if(!title) return res.status(400).json({ok:false,error:'اكتب اسم المسابقة'});
    const periodType=String(req.body.periodType||'');
    const metric=String(req.body.metric||'');
    if(!RANKED_PERIODS.includes(periodType)) return res.status(400).json({ok:false,error:'اختر يومية أو أسبوعية'});
    if(!RANKED_METRICS.includes(metric)) return res.status(400).json({ok:false,error:'اختر نوع الترتيب'});
    const prizes=normalizeRankPrizes(req.body.prizes);
    if(!prizes) return res.status(400).json({ok:false,error:'الجوائز غير صحيحة: كل مركز مرة وحدة وجائزة أكبر من صفر'});
    const enabled=req.body.enabled===true; // default DISABLED, never on by omission
    if(enabled&&!prizes.length)
      return res.status(400).json({ok:false,error:'حدد جائزة مركز واحد على الأقل قبل التفعيل — ما في جوائز افتراضية'});
    let item=adminCollections.contests.find(c=>String(c.id)===id);
    if(item&&item.kind!=='ranked') return res.status(409).json({ok:false,error:'هالآيدي مستخدم لمسابقة قديمة'});
    const now=contestNow();
    if(item){
      if(item.periodType!==periodType||item.metric!==metric)
        return res.status(400).json({ok:false,error:'نوع الفترة والترتيب ما بيتغيروا بعد الإنشاء — اعمل مسابقة جديدة'});
      if(JSON.stringify(item.prizes||[])!==JSON.stringify(prizes)){
        item.prizeHistory=Array.isArray(item.prizeHistory)?item.prizeHistory:[];
        item.prizeHistory.push({at:now,prizes});
      }
      if((item.enabled===true)!==enabled){
        item.enabledHistory=Array.isArray(item.enabledHistory)?item.enabledHistory:[];
        item.enabledHistory.push({at:now,enabled});
      }
      item.title=title; item.prizes=prizes; item.enabled=enabled; item.updatedAt=now;
      if(enabled&&!item.firstEnabledAt) item.firstEnabledAt=now;
    } else {
      item={id,title,kind:'ranked',periodType,metric,prizes,enabled,
        createdAt:now,updatedAt:now,firstEnabledAt:enabled?now:null,
        prizeHistory:[{at:now,prizes}],enabledHistory:[{at:now,enabled}]};
      adminCollections.contests.push(item);
    }
    audit('contest-ranked-save',id+' '+periodType+' '+metric+' enabled='+enabled+' prizes='+prizes.map(p=>p.rank+':'+p.prizeCoins).join(','));
    scheduleSave(); try{io.emit('content-update',{section:'contests',at:Date.now()});}catch(e){}
    return res.json({ok:true,contest:item,ranked:rankedContestView(item,null,true),contests:contestList()});
  }
  const id=String(req.body.id||'').trim().slice(0,60)||('contest-'+crypto.randomBytes(4).toString('hex'));
  if(rankedContestRaw().some(c=>String(c.id)===id))
    return res.status(409).json({ok:false,error:'هالآيدي مستخدم لمسابقة ترتيب يومية/أسبوعية'});
  const title=String(req.body.title||'مسابقة').trim().slice(0,120);
  const prizeCoins=Math.floor(Number(req.body.prizeCoins||req.body.value||req.body.price));
  if(!Number.isFinite(prizeCoins)||prizeCoins<=0||prizeCoins>1e9) return res.status(400).json({ok:false,error:'جائزة غير صحيحة'});
  let item=adminCollections.contests.find(c=>String(c.id)===id);
  const data={id,title,prizeCoins,value:String(prizeCoins),price:prizeCoins,enabled:req.body.enabled!==false,
    endsAt:req.body.endsAt?Math.floor(Number(req.body.endsAt))||null:null,updatedAt:Date.now()};
  if(item) Object.assign(item,data); else { item={...data,createdAt:Date.now()}; adminCollections.contests.push(item); }
  audit('contest-save',id+' '+prizeCoins); scheduleSave();
  res.json({ok:true,contest:item,contests:contestList()});
});
app.post('/contest/claim',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  const opId=opIdFromReq(req); const dup=processedResult('contest-claim',auth.id,opId);
  if(dup) return res.json({...dup,duplicate:true});
  const contestId=String(req.body.contestId||req.body.id||'').slice(0,60);
  const ranked=rankedContestRaw().find(c=>String(c.id)===contestId);
  if(ranked){
    if(banned[auth.id]&&(!banned[auth.id].until||banned[auth.id].until>Date.now()))
      return res.status(403).json({ok:false,error:'حسابك محظور حالياً'});
    const now=contestNow();
    const cur=contestPeriod(ranked.periodType,now);
    const periodKey=String(req.body.periodKey||'').trim();
    const period=periodKey?contestPeriodFromKey(ranked.periodType,periodKey)
      :contestPeriod(ranked.periodType,cur.startsAt-1);
    if(!period) return res.status(400).json({ok:false,error:'فترة غير صحيحة'});
    if(period.endsAt>now)
      return res.status(409).json({ok:false,error:'المسابقة لسا ما خلصت — الاستلام بعد نهاية الفترة',period,endsAt:period.endsAt});
    if(!enabledAt(ranked,period.endsAt))
      return res.status(403).json({ok:false,error:'هالفترة ما كانت المسابقة مفعّلة فيها',period});
    const rows=contestStandings(ranked,period);
    const me=rows.find(r=>r.id===String(auth.id));
    const acct=ensureAccount(auth.id);
    const claimKey=contestId+':'+period.key+':'+auth.id;
    const entryId='contest:'+contestId+':'+period.key+':'+auth.id;
    const existingEntry=ledger.find(e=>e.id===entryId);
    if(contestClaims[claimKey]||existingEntry){
      const prevClaim=contestClaims[claimKey]||{at:existingEntry.at,prizeCoins:existingEntry.amount,rank:existingEntry.rank||(me?me.rank:null)};
      if(!contestClaims[claimKey])
        contestClaims[claimKey]={at:prevClaim.at,prizeCoins:prevClaim.prizeCoins,rank:prevClaim.rank,
          contestId,periodKey:period.key,userId:String(auth.id),operationId:opId};
      const out={ok:true,alreadyClaimed:true,contestId,periodKey:period.key,rank:prevClaim.rank,
        prizeCoins:prevClaim.prizeCoins,balance:acct.coins,claimedAt:prevClaim.at};
      rememberProcessed('contest-claim',auth.id,opId,out); scheduleSave(); return res.json(out);
    }
    if(!me||!(me.score>0))
      return res.status(403).json({ok:false,error:'ما إلك ترتيب بهالفترة',period,rank:null,score:0});
    const prizeCoins=contestPrizeForRank(prizesAt(ranked,period.endsAt),me.rank);
    if(!prizeCoins)
      return res.status(403).json({ok:false,error:'مركزك '+me.rank+' ما إله جائزة بهالمسابقة',period,rank:me.rank,score:me.score});
    contestClaims[claimKey]={at:now,prizeCoins,rank:me.rank,score:me.score,
      contestId,periodKey:period.key,userId:String(auth.id),operationId:opId};
    acct.coins=(acct.coins||0)+prizeCoins; acct.updatedAt=Date.now();
    pushLedger({id:entryId,userId:String(auth.id),amount:prizeCoins,type:'contest-prize',
      note:ranked.title+' · '+period.key,at:now,operationId:opId,contestId,periodKey:period.key,rank:me.rank});
    notifyBalance(auth.id,prizeCoins,'contest-prize');
    const out={ok:true,contestId,periodKey:period.key,rank:me.rank,score:me.score,prizeCoins,balance:acct.coins};
    rememberProcessed('contest-claim',auth.id,opId,out); scheduleSave(); return res.json(out);
  }
  const contest=contestList().find(c=>c.id===contestId&&c.enabled);
  if(!contest) return res.status(404).json({ok:false,error:'المسابقة مو موجودة أو موقوفة'});
  if(contest.endsAt&&contest.endsAt<Date.now()) return res.status(410).json({ok:false,error:'المسابقة خلصت'});
  if(contestId==='challenge'||contestId==='bigwin'){
    const me=gameStats().users[String(auth.id)]||{};
    if(contestId==='challenge'&&(me.plays||0)<5)
      return res.status(403).json({ok:false,error:'العب 5 ألعاب أولاً لتجمع مكافأة التحدي',plays:me.plays||0});
    if(contestId==='bigwin'&&!((me.bestMult||0)>=5))
      return res.status(403).json({ok:false,error:'حقّق مردود ×5 أو أكثر بأي لعبة أولاً',bestMult:me.bestMult||0});
  }
  const claimKey=contestId+':'+auth.id;
  const acct=ensureAccount(auth.id);
  if(contestClaims[claimKey]){
    const out={ok:true,alreadyClaimed:true,contestId,prizeCoins:contest.prizeCoins,balance:acct.coins,claimedAt:contestClaims[claimKey].at};
    rememberProcessed('contest-claim',auth.id,opId,out); return res.json(out);
  }
  const entryId='contest:'+contestId+':'+auth.id;
  contestClaims[claimKey]={at:Date.now(),prizeCoins:contest.prizeCoins,operationId:opId};
  if(!ledger.some(e=>e.id===entryId)){
    acct.coins=(acct.coins||0)+contest.prizeCoins; acct.updatedAt=Date.now();
    pushLedger({id:entryId,userId:String(auth.id),amount:contest.prizeCoins,type:'contest-prize',note:contest.title,at:Date.now(),operationId:opId,contestId});
    notifyBalance(auth.id,contest.prizeCoins,'contest-prize');
  }
  const out={ok:true,contestId,prizeCoins:contest.prizeCoins,balance:acct.coins};
  rememberProcessed('contest-claim',auth.id,opId,out); scheduleSave(); res.json(out);
});

/* ===== Rankings daily/monthly (no balance, bucketed scores) ===== */
app.get('/rankings',(req,res)=>{
  const period=['daily','weekly','monthly','all'].includes(req.query.period)?req.query.period:'daily';
  const category=['support','attraction','topup','charge','wealth','cup'].includes(req.query.category)?req.query.category:'support';
  const auth=verifyToken(bearer(req));
  const data=rankingData(period,category,Number(req.query.limit)||50,auth?auth.id:null);
  res.json({ok:true,period,category,rankings:data.rows,myRank:data.myRank,total:data.total,myScore:data.myScore,myPoints:data.myPoints});
});
app.get('/rankings/weekly',(req,res)=>res.json({ok:true,period:'weekly',
  support:rankingRows('weekly','support',50),attraction:rankingRows('weekly','attraction',50),
  wealth:rankingRows('weekly','wealth',50),cup:rankingRows('weekly','cup',50)}));
app.get('/rankings/daily',(req,res)=>res.json({ok:true,period:'daily',
  support:rankingRows('daily','support',50),attraction:rankingRows('daily','attraction',50),
  wealth:rankingRows('daily','wealth',50),cup:rankingRows('daily','cup',50)}));
app.get('/rankings/monthly',(req,res)=>res.json({ok:true,period:'monthly',
  support:rankingRows('monthly','support',50),attraction:rankingRows('monthly','attraction',50),
  wealth:rankingRows('monthly','wealth',50),cup:rankingRows('monthly','cup',50)}));

app.post('/topup/request',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const opId=opIdFromReq(req); if(opId){ const ex=topupRequests.find(r=>r.userId===String(auth.id)&&r.operationId===opId); if(ex) return res.json({ok:true,duplicate:true,request:ex}); } const coins=Math.floor(Number(req.body.coins)); if(!Number.isFinite(coins)||coins<=0||coins>1e8) return res.status(400).json({ok:false,error:'invalid coins'}); if(topupRequests.filter(x=>x.userId===String(auth.id)&&x.status==='pending').length>=5) return res.status(429).json({ok:false,error:'عندك طلبات شحن معلقة كتيرة'}); const r={id:'TOP-'+crypto.randomBytes(6).toString('hex').toUpperCase(),userId:String(auth.id),name:auth.name||'',coins,price:String(req.body.price||'').slice(0,30),method:String(req.body.method||'agent').slice(0,30),status:'pending',at:Date.now(),operationId:opId}; topupRequests.push(r); res.json({ok:true,request:r}); });
app.get('/topup/requests',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const list=auth.role==='owner'?topupRequests:topupRequests.filter(r=>r.userId===auth.id); res.json({ok:true,requests:list.slice(-200).reverse()}); });
app.post('/topup/approve',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(!hasPerm(auth,'adjust')) return res.status(403).json({ok:false,error:'forbidden'}); const r=topupRequests.find(x=>x.id===String(req.body.id||req.body.requestId||'')); if(!r) return res.status(404).json({ok:false,error:'not found'}); if(String(r.userId)===String(auth.id)&&auth.role!=='owner') return res.status(403).json({ok:false,error:'ما فيك تعتمد شحنك'}); /* AUDIT4 */ if(r.status!=='pending') return res.json({ok:true,duplicate:true,request:r,balance:ensureAccount(r.userId).coins}); r.status=(req.body.reject||req.body.action==='reject')?'rejected':'approved'; r.decidedAt=Date.now(); if(r.status==='approved'&&!ledger.some(e=>e.id===r.id)){ const acct=ensureAccount(r.userId); acct.coins=(acct.coins||0)+r.coins; acct.updatedAt=Date.now(); awardLevel100(r.userId,'charge',r.coins,r.id,'topup-approved'); pushLedger({id:r.id,userId:String(r.userId),amount:r.coins,type:'topup',note:r.price,at:Date.now(),operationId:opIdFromReq(req)}); notifyBalance(r.userId,r.coins,'topup'); } res.json({ok:true,request:r,balance:ensureAccount(r.userId).coins}); });
app.post('/topup/agent-login',(req,res)=>{ const code=String(req.body.code||''); const expected=process.env.AGENT_CODE||''; if(!expected||code!==expected) return res.status(401).json({ok:false,error:'invalid agent code'}); res.json({ok:true,agent:true}); });
app.post('/reports', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(reports.filter(x=>String(x.fromId)===String(auth.id)&&x.status==='open').length>=20) return res.status(429).json({ok:false,error:'عندك بلاغات مفتوحة كتيرة'}); const r={id:crypto.randomBytes(8).toString('hex'),fromId:auth.id,targetId:String(req.body.targetId||'').slice(0,30),reason:String(req.body.reason||'').slice(0,300),status:'open',at:Date.now()}; reports.push(r); if(reports.length>2000){ const closed=reports.filter(x=>x.status!=='open'); const open=reports.filter(x=>x.status==='open'); reports=open.concat(closed.slice(-Math.max(0,2000-open.length))); if(reports.length>2000)reports=reports.slice(-2000); } /* AUDIT5 evict closed first */ scheduleSave(); res.json({ok:true,report:r}); });
app.get('/admin/reports', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(!hasPerm(auth,'reports')) return res.status(403).json({ok:false,error:'forbidden'}); res.json({ok:true,reports:reports.slice().reverse()}); });
app.post('/admin/reports/:id', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(!hasPerm(auth,'reports')) return res.status(403).json({ok:false,error:'forbidden'}); const r=reports.find(x=>x.id===req.params.id); if(r) r.status=String(req.body.status||'closed').slice(0,20); res.json({ok:true,report:r||null}); });
app.post('/blocks', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const raw=String(req.body.targetId||'').slice(0,40); const target=dmResolveId(raw); blocks[auth.id]=blocks[auth.id]||new Set(); if(req.body.unblock){ blocks[auth.id].delete(raw); if(target)blocks[auth.id].delete(String(target)); } else { if(!target) return res.status(404).json({ok:false,error:'user not found'}); if(String(target)===String(auth.id)) return res.status(400).json({ok:false,error:'cannot block yourself'}); blocks[auth.id].add(String(target)); } /* AUDIT5 canonical ID */ scheduleSave(); res.json({ok:true,blocked:[...blocks[auth.id]]}); });
app.get('/blocks', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; res.json({ok:true,blocked:[...(blocks[auth.id]||[])]}); });
/* HALA_DM_REAL_V1: رسائل خاصة حقيقية — قائمة محادثات، غير مقروء،
   حظر فعلي بالاتجاهين، مجموعات للأعضاء بس، بث فوري + إشعار دفع. */
function dmResolveId(raw){
  const q=String(raw||'').trim().slice(0,40).replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d));
  if(!q) return null;
  if(q==='1') return '1';
  if(authAccounts[q]) return q;
  const alias=resolveAccountId(q);
  if(alias&&authAccounts[alias]) return String(alias);
  const bySpecial=Object.entries(authAccounts).find(([id,a])=>String(a.specialId||accounts[id]?.specialId||'').toLowerCase()===q.toLowerCase()&&(a.specialId||accounts[id]?.specialId));
  if(bySpecial) return bySpecial[0];
  const byName=Object.entries(authAccounts).find(([id,a])=>a.name===q);
  return byName?byName[0]:null;
}
function dmPeer(id){
  id=String(id);
  const a=authAccounts[id]||{};
  return {id,name:a.name||(accounts[id]&&accounts[id].name)||(id==='1'?'محمد':'مستخدم حلا'),
    photo:(accounts[id]&&accounts[id].photo)||a.photo||null,
    level:userLevels(id).main.level,...displayIdOf(id)};
}
function dmBlocked(a,b){
  const ca=dmResolveId(a)||String(a), cb=dmResolveId(b)||String(b);
  const has=(x,y)=>!!(blocks[String(x)]&&(blocks[String(x)].has(String(y))||blocks[String(x)].has(String(y===cb?b:a))));
  return has(ca,cb)||has(cb,ca)||has(a,b)||has(b,a); /* AUDIT5 alias/special blocks count */
}
function dmUnreadFor(auth,m){
  if(String(m.fromId)===String(auth.id)) return false;
  if(m.groupId) return !(Array.isArray(m.readBy)&&m.readBy.map(String).includes(String(auth.id)));
  return String(m.toId)===String(auth.id)&&!m.readAt;
}
function dmConversations(auth){
  const me=String(auth.id); const map=new Map();
  for(const m of messages){
    if(!m||m.groupId) continue;
    const from=String(m.fromId),to=String(m.toId||'');
    if(from!==me&&to!==me) continue;
    const peerId=from===me?to:from;
    if(!peerId||peerId===me) continue;
    let c=map.get('dm:'+peerId);
    if(!c){ c={kind:'dm',peer:dmPeer(peerId),lastText:'',lastAt:0,unread:0}; map.set('dm:'+peerId,c); }
    if((m.at||0)>=c.lastAt){ c.lastAt=m.at||0; c.lastText=dmPreview(m); c.lastFromMe=from===me; }
    if(dmUnreadFor(auth,m)) c.unread++;
  }
  for(const g of Object.values(groups)){
    if(!g||!Array.isArray(g.members)||!g.members.map(String).includes(me)) continue;
    const c={kind:'group',group:{id:g.id,name:g.name,members:g.members.map(String),ownerId:String(g.ownerId||'')},
      lastText:'',lastAt:g.createdAt||0,unread:0};
    for(const m of messages){
      if(!m||m.groupId!==g.id||(String(m.fromId)!==me&&dmBlocked(me,m.fromId))) continue; /* AUDIT5 */
      if((m.at||0)>=c.lastAt){ c.lastAt=m.at||0; c.lastText=dmPreview(m); c.lastFromMe=String(m.fromId)===me; }
      if(dmUnreadFor(auth,m)) c.unread++;
    }
    map.set('group:'+g.id,c);
  }
  const list=[...map.values()].sort((a,b)=>b.lastAt-a.lastAt).slice(0,100);
  return {conversations:list,totalUnread:list.reduce((s,c)=>s+c.unread,0)};
}
function dmMarkRead(auth,withId,groupId){
  let changed=false; const now=Date.now();
  for(const m of messages){
    if(!dmUnreadFor(auth,m)) continue;
    if(groupId&&m.groupId===groupId){ m.readBy=[...(Array.isArray(m.readBy)?m.readBy:[]),String(auth.id)]; changed=true; }
    else if(!groupId&&!m.groupId&&String(m.fromId)===String(withId)){ m.readAt=now; changed=true; }
  }
  if(changed) scheduleSave();
  return changed;
}
/* HALA_DM_MEDIA_V1: صورة/صوت بالخاص بس — تخزين محدود بجدول منفصل
   عن سنابشوت الحالة، والمحتوى للمرسل والمستلم بس. */
const DM_MEDIA_CAPS={
  imageBytes:400*1024, voiceBytes:600*1024, durationSec:65,
  perUserItems:Math.max(1,Number(process.env.HALA_DM_MEDIA_PER_USER_ITEMS)||40),
  perUserBytes:Math.max(1024,Number(process.env.HALA_DM_MEDIA_PER_USER_BYTES)||16*1024*1024),
  globalItems:Math.max(1,Number(process.env.HALA_DM_MEDIA_GLOBAL_ITEMS)||2000),
  globalBytes:Math.max(1024,Number(process.env.HALA_DM_MEDIA_GLOBAL_BYTES)||256*1024*1024),
  ttlMs:30*24*3600*1000};
const dmMediaMem=new Map(); let dmMediaSeq=0; // local/no-DB only: id -> {fromId,toId,kind,mime,bytes,at,buf}
let dmMediaTableReady=null;
function dmMediaDbReady(){
  if(!dbPool) return Promise.resolve(false);
  if(!dmMediaTableReady) dmMediaTableReady=dbPool.query(
    'CREATE TABLE IF NOT EXISTS hala_dm_media(id TEXT PRIMARY KEY,from_id TEXT NOT NULL,to_id TEXT NOT NULL,kind TEXT NOT NULL,mime TEXT NOT NULL,bytes INT NOT NULL,at BIGINT NOT NULL,seq BIGSERIAL,data BYTEA NOT NULL)')
    .then(()=>dbPool.query('CREATE INDEX IF NOT EXISTS hala_dm_media_from_at ON hala_dm_media(from_id,at DESC)'))
    .then(()=>true).catch(e=>{ dmMediaTableReady=null; throw e; });
  return dmMediaTableReady;
}
function dmPreview(m){
  const t=String((m&&m.text)||'').trim();
  if(t) return t.slice(0,160);
  if(m&&m.gift) return '🎁 هدية: '+(m.gift.name||'هدية')+' · +'+(m.gift.diamondsEarned||0)+' ألماسة 💎'; /* HALA_DM_GIFT_V1 */
  if(m&&m.media) return m.media.kind==='voice'?'🎤 رسالة صوتية':'📷 صورة';
  return '';
}
function dmMediaMagicOk(kind,mime,buf){
  if(buf.length<12) return false;
  if(kind==='image'){
    if(mime==='image/jpeg') return buf[0]===0xff&&buf[1]===0xd8&&buf[2]===0xff;
    if(mime==='image/png') return buf[0]===0x89&&buf[1]===0x50&&buf[2]===0x4e&&buf[3]===0x47;
    if(mime==='image/webp') return buf.toString('ascii',0,4)==='RIFF'&&buf.toString('ascii',8,12)==='WEBP';
    return false;
  }
  if(mime==='audio/webm') return buf[0]===0x1a&&buf[1]===0x45&&buf[2]===0xdf&&buf[3]===0xa3;
  if(mime==='audio/ogg') return buf.toString('ascii',0,4)==='OggS';
  if(mime==='audio/mp4'||mime==='audio/x-m4a') return buf.toString('ascii',4,8)==='ftyp';
  return false;
}
function dmMediaValidate(raw){
  if(!raw||typeof raw!=='object') return {error:'invalid media'};
  const kind=String(raw.kind||'');
  if(kind!=='image'&&kind!=='voice') return {error:'invalid media kind'};
  const mime=String(raw.mime||'').toLowerCase().split(';')[0].trim();
  const allowed=kind==='image'?['image/jpeg','image/png','image/webp']
                             :['audio/webm','audio/ogg','audio/mp4','audio/x-m4a'];
  if(!allowed.includes(mime)) return {error:'unsupported media type'};
  let data=String(raw.data||'');
  const comma=data.indexOf(',');
  if(data.startsWith('data:')&&comma>0) data=data.slice(comma+1);
  data=data.replace(/\s+/g,'');
  const cap=kind==='image'?DM_MEDIA_CAPS.imageBytes:DM_MEDIA_CAPS.voiceBytes;
  if(!data||data.length>Math.ceil(cap*4/3)+8||!/^[A-Za-z0-9+/]+={0,2}$/.test(data))
    return {error:'media too large',status:413};
  const buf=Buffer.from(data,'base64');
  if(buf.length<12) return {error:'invalid media'};
  if(buf.length>cap) return {error:'media too large',status:413};
  if(!dmMediaMagicOk(kind,mime,buf)) return {error:'media content mismatch'};
  const meta={kind,mime,bytes:buf.length};
  if(kind==='voice'){
    const d=Math.round(Number(raw.duration)||0);
    if(d<1||d>DM_MEDIA_CAPS.durationSec) return {error:'invalid voice duration'};
    meta.duration=d;
  }else{
    const w=Math.floor(Number(raw.width)||0),h=Math.floor(Number(raw.height)||0);
    if(w>0&&w<=8000) meta.width=w;
    if(h>0&&h<=8000) meta.height=h;
  }
  return {meta,buf};
}
async function dmMediaPrune(senderId){
  const cutoff=Date.now()-DM_MEDIA_CAPS.ttlMs;
  if(dbPool){
    await dmMediaDbReady();
    await dbPool.query('DELETE FROM hala_dm_media WHERE at<$1',[cutoff]);
    for(const [where,params,maxItems,maxBytes] of [
      ['from_id=$1',[String(senderId)],DM_MEDIA_CAPS.perUserItems,DM_MEDIA_CAPS.perUserBytes],
      ['TRUE',[],DM_MEDIA_CAPS.globalItems,DM_MEDIA_CAPS.globalBytes]]){
      const r=await dbPool.query(
        'SELECT id,bytes FROM hala_dm_media WHERE '+where+' ORDER BY seq DESC',params);
      let kept=0,keptBytes=0; const drop=[];
      for(const row of r.rows){
        if(kept<maxItems&&keptBytes+Number(row.bytes)<=maxBytes){ kept++; keptBytes+=Number(row.bytes); }
        else drop.push(row.id);
      }
      if(drop.length) await dbPool.query('DELETE FROM hala_dm_media WHERE id=ANY($1)',[drop]);
    }
    return;
  }
  for(const [id,r] of dmMediaMem) if(r.at<cutoff) dmMediaMem.delete(id);
  for(const [mine,maxItems,maxBytes] of [
    [true,DM_MEDIA_CAPS.perUserItems,DM_MEDIA_CAPS.perUserBytes],
    [false,DM_MEDIA_CAPS.globalItems,DM_MEDIA_CAPS.globalBytes]]){
    const rows=[...dmMediaMem.entries()]
      .filter(([,r])=>!mine||String(r.fromId)===String(senderId))
      .sort((a,b)=>b[1].seq-a[1].seq);
    let kept=0,keptBytes=0;
    for(const [id,r] of rows){
      if(kept<maxItems&&keptBytes+r.bytes<=maxBytes){ kept++; keptBytes+=r.bytes; }
      else dmMediaMem.delete(id);
    }
  }
}
async function dmMediaPut(id,fromId,toId,meta,buf){
  const rec={fromId:String(fromId),toId:String(toId),kind:meta.kind,mime:meta.mime,
             bytes:buf.length,at:Date.now()};
  if(dbPool){
    await dmMediaDbReady();
    await dbPool.query(
      'INSERT INTO hala_dm_media(id,from_id,to_id,kind,mime,bytes,at,data) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',
      [id,rec.fromId,rec.toId,rec.kind,rec.mime,rec.bytes,rec.at,buf]);
  }else{
    if(process.env.DATABASE_URL) throw new Error('media storage unavailable');
    dmMediaMem.set(id,{...rec,seq:++dmMediaSeq,buf});
  }
  await dmMediaPrune(fromId).catch(()=>{});
  return rec;
}
async function dmMediaGet(id){
  const cutoff=Date.now()-DM_MEDIA_CAPS.ttlMs;
  if(dbPool){
    await dmMediaDbReady();
    const r=await dbPool.query('SELECT mime,at,data FROM hala_dm_media WHERE id=$1',[id]);
    if(!r.rows[0]) return null;
    if(Number(r.rows[0].at)<cutoff){
      await dbPool.query('DELETE FROM hala_dm_media WHERE id=$1',[id]).catch(()=>{});
      return null;
    }
    return {mime:r.rows[0].mime,buf:r.rows[0].data};
  }
  const r=dmMediaMem.get(id);
  if(!r) return null;
  if(r.at<cutoff){ dmMediaMem.delete(id); return null; }
  return {mime:r.mime,buf:r.buf};
}
app.get('/messages/media/:id',async(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const id=String(req.params.id||'').slice(0,40);
  const m=messages.find(x=>x&&!x.groupId&&x.media&&x.media.id===id);
  if(!m) return res.status(404).json({ok:false,error:'media not found'});
  if(String(m.fromId)!==String(auth.id)&&String(m.toId)!==String(auth.id))
    return res.status(403).json({ok:false,error:'forbidden'});
  try{
    const got=await dmMediaGet(id);
    if(!got) return res.status(410).json({ok:false,error:'media expired'});
    res.set({'Content-Type':got.mime,'Content-Length':got.buf.length,
      'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff',
      'Content-Disposition':'inline'});
    return res.send(got.buf);
  }catch(e){ return res.status(503).json({ok:false,error:'media storage unavailable'}); }
});
app.get('/messages/conversations',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  res.json({ok:true,...dmConversations(auth)}); });
app.post('/messages/read',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const groupId=String((req.body&&req.body.groupId)||'').slice(0,40);
  const withId=groupId?null:dmResolveId(req.body&&(req.body.withId||req.body.with||req.body.toId));
  if(groupId&&(!groups[groupId]||!groups[groupId].members.map(String).includes(String(auth.id))))
    return res.status(403).json({ok:false,error:'not a group member'});
  if(!groupId&&!withId) return res.status(404).json({ok:false,error:'user not found'});
  dmMarkRead(auth,withId,groupId);
  res.json({ok:true,...dmConversations(auth)}); });
app.post('/messages', async(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const groupId=String((req.body&&req.body.groupId)||'').slice(0,40);
  const text=String((req.body&&req.body.text)||'').trim().slice(0,1000);
  const rawMedia=req.body&&req.body.media?req.body.media:null; /* HALA_DM_MEDIA_V1 */
  if(rawMedia&&groupId) return res.status(400).json({ok:false,error:'media is private only'});
  if(!text&&!rawMedia) return res.status(400).json({ok:false,error:'message required'});
  let media=null;
  if(rawMedia){
    const v=dmMediaValidate(rawMedia);
    if(v.error) return res.status(v.status||400).json({ok:false,error:v.error});
    media=v;
  }
  let toId=null;
  if(groupId){
    const g=groups[groupId];
    if(!g) return res.status(404).json({ok:false,error:'group not found'});
    if(!g.members.map(String).includes(String(auth.id))) return res.status(403).json({ok:false,error:'not a group member'});
  }else{
    toId=dmResolveId(req.body&&(req.body.toId||req.body.withId||req.body.with));
    if(!toId) return res.status(404).json({ok:false,error:'user not found'});
    if(String(toId)===String(auth.id)) return res.status(400).json({ok:false,error:'cannot message yourself'});
    if(dmBlocked(auth.id,toId)) return res.status(403).json({ok:false,error:'blocked'});
  }
  const m={id:crypto.randomBytes(8).toString('hex'),fromId:String(auth.id),
    fromName:(authAccounts[auth.id]&&authAccounts[auth.id].name)||auth.name||'',
    toId:toId||null,groupId:groupId||null,text,at:Date.now(),readAt:null,readBy:[String(auth.id)]};
  if(media){
    m.media={id:crypto.randomBytes(12).toString('hex'),...media.meta};
    try{ await dmMediaPut(m.media.id,auth.id,toId,media.meta,media.buf); }
    catch(e){ return res.status(503).json({ok:false,error:'media storage unavailable'}); }
  }
  messages.push(m);
  try{
    if(toId){
      io.to('user:'+toId).emit('dm-message',m);
      io.to('user:'+auth.id).emit('dm-message',m);
      sendPushToUser(toId,{title:'💬 '+(m.fromName||'رسالة جديدة'),body:dmPreview(m).slice(0,120),tag:'hala-dm-'+auth.id});
    }else{
      for(const mem of groups[groupId].members){
        if(String(mem)!==String(auth.id)&&dmBlocked(auth.id,mem)) continue; /* AUDIT5 blocked member gets nothing */
        io.to('user:'+mem).emit('dm-message',m);
        if(String(mem)!==String(auth.id))
          sendPushToUser(mem,{title:'💬 '+(groups[groupId].name||'مجموعة'),body:(m.fromName||'')+': '+text.slice(0,100),tag:'hala-group-'+groupId});
      }
    }
  }catch(e){}
  scheduleSave(); res.json({ok:true,message:m}); });
app.get('/messages', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const groupId=String(req.query.groupId||'').slice(0,40);
  if(groupId){
    const g=groups[groupId];
    if(!g) return res.status(404).json({ok:false,error:'group not found'});
    if(!g.members.map(String).includes(String(auth.id))) return res.status(403).json({ok:false,error:'not a group member'});
    const list=messages.filter(m=>m.groupId===groupId&&(String(m.fromId)===String(auth.id)||!dmBlocked(auth.id,m.fromId))).slice(-200); /* AUDIT5 */
    dmMarkRead(auth,null,groupId);
    return res.json({ok:true,messages:list,group:{id:g.id,name:g.name,members:g.members.map(String)}});
  }
  const withRaw=String(req.query.with||'').trim();
  if(!withRaw) return res.json({ok:true,messages:[],...dmConversations(auth)});
  const withId=dmResolveId(withRaw);
  if(!withId) return res.status(404).json({ok:false,error:'user not found'});
  const list=messages.filter(m=>!m.groupId&&((String(m.fromId)===String(auth.id)&&String(m.toId)===withId)||(String(m.fromId)===withId&&String(m.toId)===String(auth.id)))).slice(-200);
  dmMarkRead(auth,withId,null);
  res.json({ok:true,messages:list,peer:dmPeer(withId)}); });

// HALA_ADMIN_PRIVATE_MESSAGES_V1 owner-only private messages viewer
app.get('/admin/private-messages',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
 const q=String(req.query.q||'').trim().toLowerCase().slice(0,80);const userId=String(req.query.userId||'').trim().slice(0,30);
 const limit=Math.min(500,Math.max(1,Math.floor(Number(req.query.limit)||200)));
 const nameOf=id=>{const a=authAccounts[id]||{};const b=accounts[id]||{};return a.name||b.name||''};
 let list=messages.filter(m=>m&&m.toId&&!m.groupId);
 if(userId)list=list.filter(m=>String(m.fromId)===userId||String(m.toId)===userId);
 if(q)list=list.filter(m=>[m.fromId,m.toId,m.fromName,nameOf(String(m.fromId)),nameOf(String(m.toId)),m.text].join(' ').toLowerCase().includes(q));
 const total=list.length;
 const out=list.slice(-limit).reverse().map(m=>({id:m.id,fromId:String(m.fromId),fromName:m.fromName||nameOf(String(m.fromId)),toId:String(m.toId),toName:nameOf(String(m.toId)),text:String(m.text||''),mediaKind:m.media?m.media.kind:null,at:m.at||0}));
 const conv={};for(const m of list){const k=[String(m.fromId),String(m.toId)].sort().join(':');if(!conv[k])conv[k]={a:String(m.fromId),aName:m.fromName||nameOf(String(m.fromId)),b:String(m.toId),bName:nameOf(String(m.toId)),count:0,lastAt:0,lastText:''};conv[k].count++;if((m.at||0)>=conv[k].lastAt){conv[k].lastAt=m.at||0;conv[k].lastText=String(m.text||'').slice(0,120)}}
 const conversations=Object.values(conv).sort((x,y)=>y.lastAt-x.lastAt).slice(0,100);
 res.json({ok:true,total,messages:out,conversations});});
app.post('/groups', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const name=String(req.body.name||'').trim().slice(0,60); if(!name) return res.status(400).json({ok:false,error:'name required'}); if(Object.values(groups).filter(g=>String(g.ownerId)===String(auth.id)).length>=50) return res.status(429).json({ok:false,error:'وصلت حد المجموعات'}); const id='g'+crypto.randomBytes(6).toString('hex'); const memberIds=[String(auth.id)]; /* AUDIT5 */ for(const raw of (Array.isArray(req.body.memberIds)?req.body.memberIds:[]).slice(0,50)){ const mid=dmResolveId(raw); if(mid&&!memberIds.includes(String(mid))&&!dmBlocked(auth.id,mid)) memberIds.push(String(mid)); } groups[id]={id,name,ownerId:auth.id,members:memberIds,createdAt:Date.now()}; scheduleSave(); res.json({ok:true,group:groups[id]}); });
app.get('/groups', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; res.json({ok:true,groups:Object.values(groups).filter(g=>g.members.map(String).includes(String(auth.id)))}); }); /* AUDIT5 owner sees own groups only here */
app.post('/groups/:id/join', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const g=groups[req.params.id]; if(!g) return res.status(404).json({ok:false,error:'not found'}); if(!g.members.map(String).includes(String(auth.id))) return res.status(403).json({ok:false,error:'المجموعة بالدعوة بس'}); /* AUDIT5 */ res.json({ok:true,group:g}); });

/* ===== HALA_SALARIES_V1: أرباح شهرية ورواتب المضيفين والوكالات =====
   التوزيع 60/20/20 ما بيتغير أبداً: المضيف بياخد 60% فوراً متل قبل،
   وحصة الوكالة 20% بتنسجل بالدفتر متل قبل. الراتب هون مكافأة إضافية
   بالكوينز بيحددها المالك من اللوحة (الافتراضي: موقوف وبلا أي مبالغ)،
   وبتندفع مرة وحدة بس بعد اعتماد المالك. الأرباح الشهرية بتنحسب من
   الدفتر فقط (gift-host-60 / gift-agency-20) بشهر تقويمي بتوقيت برلين. */
function salaryCfg(){ return salaryConfig&&typeof salaryConfig==='object'
  ? {enabled:!!salaryConfig.enabled,
     hostLevels:Array.isArray(salaryConfig.hostLevels)?salaryConfig.hostLevels:[],
     agencyLevels:Array.isArray(salaryConfig.agencyLevels)?salaryConfig.agencyLevels:[]}
  : {enabled:false,hostLevels:[],agencyLevels:[]}; }
function salaryPeriodNow(){ const p=new Intl.DateTimeFormat('en-CA',{timeZone:'Europe/Berlin',year:'numeric',month:'2-digit'}).formatToParts(new Date());
  const g=t=>p.find(x=>x.type===t).value; return g('year')+'-'+g('month'); }
function salaryValidPeriod(v){ const s=String(v||''); return /^\d{4}-(0[1-9]|1[0-2])$/.test(s)?s:null; }
/* UTC instant of Berlin-local midnight on y-m-01 (iterative offset fix). */
function berlinMonthStart(y,m){
  let guess=Date.UTC(y,m-1,1);
  for(let i=0;i<3;i++){
    const p=new Intl.DateTimeFormat('en-CA',{timeZone:'Europe/Berlin',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).formatToParts(new Date(guess));
    const g=t=>Number(p.find(x=>x.type===t).value);
    const asUTC=Date.UTC(g('year'),g('month')-1,g('day'),g('hour')%24,g('minute'),g('second'));
    const diff=Date.UTC(y,m-1,1)-asUTC; if(!diff) break; guess+=diff;
  }
  return guess;
}
function salaryRange(period){
  const p=salaryValidPeriod(period)||salaryPeriodNow();
  const y=Number(p.slice(0,4)), m=Number(p.slice(5,7));
  const start=berlinMonthStart(y,m);
  const end=m===12?berlinMonthStart(y+1,1):berlinMonthStart(y,m+1);
  return {period:p,start,end};
}
function salaryLevelFor(levels,giftCoins){
  let cur=null,next=null;
  for(const l of [...levels].sort((a,b)=>a.minGiftCoins-b.minGiftCoins)){
    if(giftCoins>=l.minGiftCoins) cur=l; else if(!next) next=l;
  }
  return {level:cur,next,remainingToNext:next?Math.max(0,next.minGiftCoins-giftCoins):0};
}
function hostMonthly(uid,range){
  uid=String(resolveAccountId(String(uid)));
  let giftCoins=0,hostShare=0,count=0;
  for(const e of ledger){
    if(e.type!=='gift-host-60'||e.at<range.start||e.at>=range.end) continue;
    if(String(resolveAccountId(String(e.userId)))!==uid) continue;
    const amt=Math.abs(Number(e.amount)||0);
    hostShare+=amt; count++;
    giftCoins+=Math.max(Math.floor(Number(e.giftValue)||0),Math.round(amt/0.6));
  }
  return {userId:uid,giftCoins,hostShare,count};
}
function agencyMonthly(agency,range){
  let giftCoins=0,agencyShare=0,count=0,legacyCount=0;
  for(const e of ledger){
    if(e.type!=='gift-agency-20'||e.at<range.start||e.at>=range.end) continue;
    const mine=e.agencyId?String(e.agencyId)===String(agency.id)
      :(String(resolveAccountId(String(e.userId)))===String(resolveAccountId(String(agency.ownerId)))&&String(e.note||'')===String(agency.name||''));
    if(!mine) continue;
    if(!e.agencyId) legacyCount++;
    const amt=Math.abs(Number(e.amount)||0);
    agencyShare+=amt; count++;
    giftCoins+=Math.max(Math.floor(Number(e.giftValue)||0),Math.round(amt/0.2));
  }
  const members=(agency.members||[]).map(mem=>{
    const h=hostMonthly(mem.userId,range);
    return {userId:String(mem.userId),role:mem.role||'member',
      name:(authAccounts[mem.userId]&&authAccounts[mem.userId].name)||(accounts[mem.userId]&&accounts[mem.userId].name)||('آيدي '+mem.userId),
      giftCoins:h.giftCoins,hostShare:h.hostShare,count:h.count};
  }).sort((a,b)=>b.giftCoins-a.giftCoins);
  return {agencyId:String(agency.id),name:agency.name,ownerId:String(agency.ownerId),
    giftCoins,agencyShare,count,legacyCount,members};
}
function salaryNameOf(id){ id=String(id);
  return (authAccounts[id]&&authAccounts[id].name)||(accounts[id]&&accounts[id].name)||(id==='1'?'محمد':'آيدي '+id); }
function salaryPublicLevels(cfg){ return cfg.enabled
  ? {enabled:true,hostLevels:cfg.hostLevels,agencyLevels:cfg.agencyLevels}
  : {enabled:false,hostLevels:[],agencyLevels:[]}; }
function salaryPayoutPublic(p){ return {...p,payeeName:salaryNameOf(p.payeeId)}; }

app.get('/salaries/me',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  const range=salaryRange(req.query.period); const cfg=salaryCfg();
  const host=hostMonthly(auth.id,range);
  const hostLevel=cfg.enabled?salaryLevelFor(cfg.hostLevels,host.giftCoins):{level:null,next:null,remainingToNext:0};
  const myAgencies=Object.values(agencies)
    .filter(a=>String(a.ownerId)===String(auth.id)||(a.members||[]).some(m=>String(m.userId)===String(auth.id)))
    .map(a=>{ const s=agencyMonthly(a,range);
      const isOwner=String(a.ownerId)===String(auth.id);
      return {...s,isOwner,
        members:isOwner?s.members:s.members.filter(m=>String(m.userId)===String(auth.id)),
        level:cfg.enabled?salaryLevelFor(cfg.agencyLevels,s.giftCoins):{level:null,next:null,remainingToNext:0}}; });
  const payouts=Object.values(salaryPayouts)
    .filter(p=>String(p.payeeId)===String(auth.id))
    .sort((a,b)=>(b.generatedAt||0)-(a.generatedAt||0)).slice(0,60).map(salaryPayoutPublic);
  res.json({ok:true,period:range.period,config:salaryPublicLevels(cfg),
    host:{...host,...hostLevel},agencies:myAgencies,payouts,
    split:{host:60,agency:20,app:20}});
});
app.get('/salaries/agency/:id',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  const a=agencies[req.params.id]; if(!a) return res.status(404).json({ok:false,error:'not found'});
  const isOwner=String(a.ownerId)===String(auth.id)||auth.role==='owner';
  const isMember=(a.members||[]).some(m=>String(m.userId)===String(auth.id));
  if(!isOwner&&!isMember) return res.status(403).json({ok:false,error:'forbidden'});
  const range=salaryRange(req.query.period); const cfg=salaryCfg();
  const s=agencyMonthly(a,range);
  res.json({ok:true,period:range.period,config:salaryPublicLevels(cfg),
    agency:{...s,isOwner:!!isOwner,
      members:isOwner?s.members:s.members.filter(m=>String(m.userId)===String(auth.id)),
      level:cfg.enabled?salaryLevelFor(cfg.agencyLevels,s.giftCoins):{level:null,next:null,remainingToNext:0}}});
});
app.get('/admin/salaries',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth||auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'});
  const range=salaryRange(req.query.period); const cfg=salaryCfg();
  const hostIds=new Set();
  let appShare=0,giftCoinsTotal=0;
  for(const e of ledger){
    if(e.at<range.start||e.at>=range.end) continue;
    if(e.type==='gift-host-60') hostIds.add(String(resolveAccountId(String(e.userId))));
    if(e.type==='gift-app-20') appShare+=Math.abs(Number(e.amount)||0);
    if(e.type==='gift-send') giftCoinsTotal+=Math.max(Math.floor(Number(e.giftValue)||0),Math.abs(Number(e.amount)||0));
  }
  const hosts=[...hostIds].map(id=>{ const h=hostMonthly(id,range);
    return {...h,name:salaryNameOf(id),
      level:cfg.enabled?salaryLevelFor(cfg.hostLevels,h.giftCoins):{level:null,next:null,remainingToNext:0}}; })
    .sort((a,b)=>b.giftCoins-a.giftCoins);
  const agencyRows=Object.values(agencies).map(a=>{ const s=agencyMonthly(a,range);
    return {...s,ownerName:salaryNameOf(a.ownerId),
      level:cfg.enabled?salaryLevelFor(cfg.agencyLevels,s.giftCoins):{level:null,next:null,remainingToNext:0}}; })
    .sort((a,b)=>b.giftCoins-a.giftCoins);
  const payouts=Object.values(salaryPayouts).filter(p=>p.period===range.period)
    .sort((a,b)=>(b.generatedAt||0)-(a.generatedAt||0)).map(salaryPayoutPublic);
  res.json({ok:true,period:range.period,config:cfg,hosts,agencies:agencyRows,payouts,
    totals:{giftCoins:giftCoinsTotal,appShare,
      hostShare:hosts.reduce((s,h)=>s+h.hostShare,0),
      agencyShare:agencyRows.reduce((s,a)=>s+a.agencyShare,0),
      salaryPending:payouts.filter(p=>p.status==='pending').reduce((s,p)=>s+p.salaryCoins,0),
      salaryPaid:payouts.filter(p=>p.status==='approved').reduce((s,p)=>s+p.salaryCoins,0)}});
});
function salaryCleanLevels(raw){
  if(!Array.isArray(raw)) return null;
  if(raw.length>50) return null;
  const out=[]; const seenLevel=new Set(); const seenMin=new Set();
  for(const r of raw){
    const level=Math.floor(Number(r&&r.level));
    const minGiftCoins=Math.floor(Number(r&&r.minGiftCoins));
    const salaryCoins=Math.floor(Number(r&&r.salaryCoins));
    if(!Number.isFinite(level)||level<1||level>999) return null;
    if(!Number.isFinite(minGiftCoins)||minGiftCoins<1||minGiftCoins>1e12) return null;
    if(!Number.isFinite(salaryCoins)||salaryCoins<1||salaryCoins>1e9) return null;
    if(seenLevel.has(level)||seenMin.has(minGiftCoins)) return null;
    seenLevel.add(level); seenMin.add(minGiftCoins);
    out.push({level,minGiftCoins,salaryCoins});
  }
  return out.sort((a,b)=>a.minGiftCoins-b.minGiftCoins);
}
app.post('/admin/salaries/config',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth||auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'});
  const hostLevels=salaryCleanLevels(req.body.hostLevels||[]);
  const agencyLevels=salaryCleanLevels(req.body.agencyLevels||[]);
  if(!hostLevels||!agencyLevels) return res.status(400).json({ok:false,error:'invalid levels: each needs level>=1, minGiftCoins>=1, salaryCoins>=1, all unique'});
  const enabled=!!req.body.enabled;
  if(enabled&&!hostLevels.length&&!agencyLevels.length)
    return res.status(400).json({ok:false,error:'cannot enable with no levels — set amounts first'});
  salaryConfig={enabled,hostLevels,agencyLevels,updatedAt:Date.now(),updatedBy:String(auth.id)};
  audit('salary-config',(enabled?'enabled':'disabled')+' host:'+hostLevels.length+' agency:'+agencyLevels.length);
  scheduleSave(); res.json({ok:true,config:salaryCfg()});
});
app.post('/admin/salaries/generate',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth||auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'});
  const cfg=salaryCfg();
  if(!cfg.enabled) return res.status(400).json({ok:false,error:'salaries disabled — set levels and enable first'});
  const range=salaryRange(req.body.period);
  if(range.period>salaryPeriodNow()) return res.status(400).json({ok:false,error:'future period'});
  let created=0,refreshed=0,skippedDecided=0;
  const upsert=(kind,subjectId,payeeId,earnings,levelRow)=>{
    if(!levelRow) return;
    const id=range.period+':'+kind+':'+subjectId;
    const ex=salaryPayouts[id];
    if(ex&&ex.status!=='pending'){ skippedDecided++; return; }
    const rec={id,period:range.period,kind,subjectId:String(subjectId),payeeId:String(payeeId),
      level:levelRow.level,minGiftCoins:levelRow.minGiftCoins,salaryCoins:levelRow.salaryCoins,
      giftCoins:earnings.giftCoins,shareCoins:earnings.shareCoins,count:earnings.count,
      status:'pending',generatedAt:Date.now(),decidedAt:null,decidedBy:null};
    salaryPayouts[id]=rec; if(ex) refreshed++; else created++;
  };
  if(cfg.hostLevels.length){
    const ids=new Set();
    for(const e of ledger) if(e.type==='gift-host-60'&&e.at>=range.start&&e.at<range.end)
      ids.add(String(resolveAccountId(String(e.userId))));
    for(const id of ids){ const h=hostMonthly(id,range);
      upsert('host',id,id,{giftCoins:h.giftCoins,shareCoins:h.hostShare,count:h.count},
        salaryLevelFor(cfg.hostLevels,h.giftCoins).level); }
  }
  if(cfg.agencyLevels.length){
    for(const a of Object.values(agencies)){ const s=agencyMonthly(a,range);
      upsert('agency',a.id,a.ownerId,{giftCoins:s.giftCoins,shareCoins:s.agencyShare,count:s.count},
        salaryLevelFor(cfg.agencyLevels,s.giftCoins).level); }
  }
  audit('salary-generate',range.period+' created:'+created+' refreshed:'+refreshed);
  scheduleSave();
  res.json({ok:true,period:range.period,created,refreshed,skippedDecided,
    payouts:Object.values(salaryPayouts).filter(p=>p.period===range.period).map(salaryPayoutPublic)});
});
app.post('/admin/salaries/payout',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth||auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'});
  const p=salaryPayouts[String(req.body.id||'')];
  if(!p) return res.status(404).json({ok:false,error:'not found'});
  const action=String(req.body.action||'');
  if(action!=='approve'&&action!=='reject') return res.status(400).json({ok:false,error:'action approve|reject'});
  if(p.status==='approved') return res.json({ok:true,duplicate:true,payout:salaryPayoutPublic(p),balance:ensureAccount(p.payeeId).coins});
  if(p.status==='rejected') return res.status(409).json({ok:false,error:'already rejected for this period',payout:salaryPayoutPublic(p)});
  p.decidedAt=Date.now(); p.decidedBy=String(auth.id);
  if(action==='reject'){ p.status='rejected'; audit('salary-reject',p.id); scheduleSave();
    return res.json({ok:true,payout:salaryPayoutPublic(p),balance:ensureAccount(p.payeeId).coins}); }
  const entryId='salary:'+p.id;
  const acct=ensureAccount(p.payeeId);
  if(!ledger.some(e=>e.id===entryId)){
    acct.coins=(acct.coins||0)+p.salaryCoins; acct.updatedAt=Date.now();
    pushLedger({id:entryId,userId:String(p.payeeId),amount:p.salaryCoins,
      type:p.kind==='agency'?'salary-agency':'salary-host',
      note:'راتب '+p.period+' مستوى '+p.level,at:Date.now(),
      operationId:opIdFromReq(req),period:p.period,level:p.level,subjectId:p.subjectId});
    notifyBalance(p.payeeId,p.salaryCoins,'salary');
  }
  p.status='approved'; audit('salary-approve',p.id+' +'+p.salaryCoins);
  scheduleSave();
  res.json({ok:true,payout:salaryPayoutPublic(p),balance:acct.coins});
});

app.post('/agencies', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const name=String(req.body.name||'').trim().slice(0,60); if(!name) return res.status(400).json({ok:false,error:'name required'}); const id='a'+crypto.randomBytes(6).toString('hex'); agencies[id]={id,name,ownerId:auth.id,members:[{userId:auth.id,role:'owner',points:0}],commissionRate:Math.min(50,Math.max(0,Number(req.body.commissionRate)||10)),createdAt:Date.now()}; res.json({ok:true,agency:agencies[id]}); });
app.get('/agencies', (req,res)=>{ res.json({ok:true,agencies:Object.values(agencies).map(a=>({id:a.id,name:a.name,ownerId:a.ownerId,memberCount:(a.members||[]).length,createdAt:a.createdAt||null}))}); }); /* AUDIT4: no member list/points/commission publicly */
app.post('/agencies/:id/join', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const a=agencies[req.params.id]; if(!a) return res.status(404).json({ok:false,error:'not found'}); if(!a.members.some(m=>String(m.userId)===String(auth.id))){ if(a.members.length>=500) return res.status(429).json({ok:false,error:'الوكالة مليانة'}); a.members.push({userId:String(auth.id),role:'member',points:0}); } scheduleSave(); res.json({ok:true,agency:{id:a.id,name:a.name,ownerId:a.ownerId,memberCount:a.members.length,createdAt:a.createdAt||null,joined:true}}); }); /* AUDIT5 no member/points/commission leak */
app.post('/translate', async (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const text=String(req.body.text||'').slice(0,500); const lang=v=>/^[a-z]{2}(-[A-Z]{2})?$/.test(String(v||''))?String(v):null; const from=lang(req.body.from)||'ar'; const to=lang(req.body.to)||'de'; if(!text) return res.status(400).json({ok:false,error:'text required'}); try{ const r=await fetch('https://api.mymemory.translated.net/get?q='+encodeURIComponent(text)+'&langpair='+encodeURIComponent(from+'|'+to),{signal:AbortSignal.timeout(5000),redirect:'error'}); const j=await r.json(); res.json({ok:true,translated:(j.responseData&&j.responseData.translatedText)||text}); }catch(e){ res.status(502).json({ok:false,error:'translate unavailable'}); } }); /* AUDIT5 timeout */
/* ===== HALA_PUSH_V1: إشعارات دفع حقيقية (Web Push + قائمة APK) =====
   Web: VAPID (RFC8292) + aes128gcm (RFC8291) بـ crypto المدمجة، بلا مكتبات.
   المفاتيح: VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY من البيئة إن وُجدت، وإلا
   تُولّد مرة وتُحفظ بالحالة (Postgres) حتى ما تتغير بعد إعادة التشغيل.
   APK (WebView ما فيه PushManager): الخدمة الأصلية بتسحب /push/pending. */
function b64u(buf){ return Buffer.from(buf).toString('base64url'); }
function b64uDec(s){ return Buffer.from(String(s||''),'base64url'); }
function pushEndpointOk(ep){ const s=String(ep||''); if(!s||s.length>600) return false; try{ const u=new URL(s); if(u.protocol!=='https:'||u.username||u.password||u.port) return false; const h=u.hostname.toLowerCase();
 return h==='fcm.googleapis.com'||h==='updates.push.services.mozilla.com'||h==='web.push.apple.com'||h.endsWith('.notify.windows.com')||h.endsWith('.push.apple.com'); }catch(e){ return false; } } /* AUDIT5 no port/credentials */
function vapidKeys(){
  const envPub=process.env.VAPID_PUBLIC_KEY, envPriv=process.env.VAPID_PRIVATE_KEY;
  if(envPub&&envPriv) return {publicKey:envPub,privateKey:envPriv};
  if(pushVapid&&pushVapid.publicKey&&pushVapid.privateKey) return pushVapid;
  const {publicKey,privateKey}=crypto.generateKeyPairSync('ec',{namedCurve:'P-256'});
  const pubJwk=publicKey.export({format:'jwk'}), privJwk=privateKey.export({format:'jwk'});
  const raw=Buffer.concat([Buffer.from([4]),b64uDec(pubJwk.x),b64uDec(pubJwk.y)]);
  pushVapid={publicKey:b64u(raw),privateKey:privJwk.d,createdAt:Date.now()};
  scheduleSave();
  return pushVapid;
}
function vapidJwt(audience){
  const keys=vapidKeys();
  const raw=b64uDec(keys.publicKey);
  const jwk={kty:'EC',crv:'P-256',x:b64u(raw.subarray(1,33)),y:b64u(raw.subarray(33,65)),d:keys.privateKey};
  const head=b64u(JSON.stringify({typ:'JWT',alg:'ES256'}));
  const body=b64u(JSON.stringify({aud:audience,exp:Math.floor(Date.now()/1000)+12*3600,
    sub:process.env.VAPID_SUBJECT||'https://muhammad-hala.github.io/hala-chat-live/'}));
  const data=head+'.'+body;
  const sig=crypto.sign('sha256',Buffer.from(data),
    {key:crypto.createPrivateKey({key:jwk,format:'jwk'}),dsaEncoding:'ieee-p1363'});
  return data+'.'+b64u(sig);
}
function hkdfExpand(prk,info,len){
  const out=[]; let t=Buffer.alloc(0), n=1, got=0;
  while(got<len){ t=crypto.createHmac('sha256',prk).update(Buffer.concat([t,info,Buffer.from([n++])])).digest(); out.push(t); got+=t.length; }
  return Buffer.concat(out).subarray(0,len);
}
function encryptPushPayload(sub,plaintext){
  const uaPublic=b64uDec(sub.keys.p256dh), authSecret=b64uDec(sub.keys.auth);
  const ecdh=crypto.createECDH('prime256v1'); ecdh.generateKeys();
  const asPublic=ecdh.getPublicKey();
  const secret=ecdh.computeSecret(uaPublic);
  const salt=crypto.randomBytes(16);
  const prkKey=crypto.createHmac('sha256',authSecret).update(secret).digest();
  const keyInfo=Buffer.concat([Buffer.from('WebPush: info\0'),uaPublic,asPublic]);
  const ikm=hkdfExpand(prkKey,keyInfo,32);
  const prk=crypto.createHmac('sha256',salt).update(ikm).digest();
  const cek=hkdfExpand(prk,Buffer.from('Content-Encoding: aes128gcm\0'),16);
  const nonce=hkdfExpand(prk,Buffer.from('Content-Encoding: nonce\0'),12);
  const cipher=crypto.createCipheriv('aes-128-gcm',cek,nonce);
  const ct=Buffer.concat([cipher.update(Buffer.concat([Buffer.from(plaintext),Buffer.from([2])])),cipher.final(),cipher.getAuthTag()]);
  const rs=Buffer.alloc(4); rs.writeUInt32BE(4096);
  return Buffer.concat([salt,rs,Buffer.from([asPublic.length]),asPublic,ct]);
}
async function sendWebPush(entry,payload){
  const sub=entry.sub;
  const aud=new URL(sub.endpoint).origin;
  const body=encryptPushPayload(sub,JSON.stringify(payload));
  if(!pushEndpointOk(sub.endpoint)) return 400; const r=await fetch(sub.endpoint,{method:'POST',redirect:'error',signal:AbortSignal.timeout(8000),headers:{
    'TTL':'86400','Urgency':'normal','Content-Encoding':'aes128gcm',
    'Content-Type':'application/octet-stream',
    'Authorization':'vapid t='+vapidJwt(aud)+', k='+vapidKeys().publicKey},body});
  if(r.status===404||r.status===410){ pushSubs=pushSubs.filter(x=>x!==entry); scheduleSave(); }
  return r.status;
}
/* يبعت إشعار لمستخدم: ويب فوراً + قائمة APK إن عنده تطبيق مسجّل */
function sendPushToUser(userId,notif){
  userId=String(userId||''); if(!userId) return {web:0,queued:0};
  const payload={title:String(notif.title||'حلا شات').slice(0,80),
    body:String(notif.body||'').slice(0,200),url:notif.url||'./',
    tag:notif.tag||'hala',at:Date.now()};
  const mine=pushSubs.filter(x=>String(x.userId)===userId);
  let web=0,queued=0;
  for(const e of mine){ if(e.sub&&e.sub.endpoint&&e.sub.keys){ web++;
    sendWebPush(e,payload).catch(()=>{}); } }
  if(mine.some(x=>x.apk)){
    const q=pushQueue[userId]=pushQueue[userId]||[];
    const cutoff=Date.now()-7*24*3600*1000;
    while(q.length&&q[0].at<cutoff) q.shift();
    q.push({id:crypto.randomBytes(8).toString('hex'),...payload});
    if(q.length>50) pushQueue[userId]=q.slice(-50);
    queued=1;
  }
  if(web||queued) scheduleSave();
  return {web,queued};
}
app.get('/push/key',(req,res)=>{ try{ res.json({ok:true,publicKey:vapidKeys().publicKey}); }
  catch(e){ res.status(500).json({ok:false,error:'push unavailable'}); } });
app.post('/push/subscribe',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const userId=String(auth.id);
  if(req.body&&req.body.apk){
    if(!pushSubs.some(x=>String(x.userId)===userId&&x.apk))
      pushSubs.push({userId,apk:true,device:String(req.body.device||'').slice(0,80),at:Date.now()});
    scheduleSave(); return res.json({ok:true,apk:true});
  }
  const sub=req.body&&req.body.subscription;
  if(!sub||!pushEndpointOk(sub.endpoint)||!sub.keys||!/^[A-Za-z0-9_-]{20,200}$/.test(String(sub.keys.p256dh||''))||!/^[A-Za-z0-9_-]{10,100}$/.test(String(sub.keys.auth||'')))
    return res.status(400).json({ok:false,error:'invalid subscription'});
  if(pushSubs.some(x=>x.sub&&x.sub.endpoint===sub.endpoint&&String(x.userId)!==userId))
    return res.status(409).json({ok:false,error:'subscription belongs to another account'}); /* AUDIT5 no endpoint steal */
  pushSubs=pushSubs.filter(x=>!(x.sub&&x.sub.endpoint===sub.endpoint));
  pushSubs.push({userId,sub:{endpoint:String(sub.endpoint).slice(0,1000),
    keys:{p256dh:String(sub.keys.p256dh).slice(0,200),auth:String(sub.keys.auth).slice(0,100)}},at:Date.now()});
  const mine=pushSubs.filter(x=>String(x.userId)===userId&&x.sub);
  if(mine.length>10){ const drop=new Set(mine.slice(0,mine.length-10)); pushSubs=pushSubs.filter(x=>!drop.has(x)); }
  scheduleSave(); res.json({ok:true,subs:pushSubs.filter(x=>String(x.userId)===userId).length}); });
app.post('/push/unsubscribe',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const userId=String(auth.id), ep=String((req.body&&req.body.endpoint)||'');
  pushSubs=pushSubs.filter(x=>String(x.userId)!==userId||(req.body&&req.body.apk?!x.apk:!(x.sub&&x.sub.endpoint===ep)));
  scheduleSave(); res.json({ok:true}); });
app.post('/push/test',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const r=sendPushToUser(auth.id,{title:'🔔 حلا شات',body:'الإشعارات شغالة ✓ هيك بيوصلك الإشعار والتطبيق مسكر.',tag:'hala-test'});
  res.json({ok:true,...r}); });
/* HALA_PUSH_READD_V1: دعوة غرفة بإشعار */
app.post('/push/room-invite',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const toId=dmResolveId(String((req.body&&req.body.toId)||'').trim());
  if(!toId||!authAccounts[toId]) return res.status(404).json({ok:false,error:'user not found'});
  if(String(toId)===String(auth.id)) return res.status(400).json({ok:false,error:'cannot invite yourself'});
  if(dmBlocked(auth.id,toId)) return res.status(403).json({ok:false,error:'blocked'});
  const roomId=String((req.body&&req.body.roomId)||'').slice(0,40);
  const room=roomId&&roomRegistry[roomId];
  const fromName=(authAccounts[auth.id]&&authAccounts[auth.id].name)||auth.name||'صديقك';
  const roomNamePublic=(room&&!room.passHash&&!cleanRoomVipMin(room.vipMinLevel))?room.name:null; /* AUDIT5 locked/VIP room name stays private */
  try{ io.to('user:'+toId).emit('room-invite',{fromId:String(auth.id),fromName,roomId:roomId||null,roomName:roomNamePublic,at:Date.now()}); }catch(e){}
  const r=sendPushToUser(toId,{title:'🔗 دعوة غرفة',body:fromName+' يدعوك'+(roomNamePublic?' لغرفة «'+roomNamePublic+'»':' لغرفته بحلا شات'),tag:'hala-invite-'+auth.id});
  res.json({ok:true,web:r.web,queued:r.queued}); });
app.get('/push/pending',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  res.json({ok:true,items:(pushQueue[String(auth.id)]||[]).slice(-50)}); });
app.post('/push/ack',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  const ids=new Set((req.body&&req.body.ids)||[]);
  const uid=String(auth.id);
  if(pushQueue[uid]) pushQueue[uid]=pushQueue[uid].filter(x=>!ids.has(x.id));
  scheduleSave(); res.json({ok:true}); });
app.post('/admin/push-broadcast',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return;
  if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'});
  const title=String(req.body.title||'📣 حلا شات').slice(0,80), body=String(req.body.body||'').slice(0,200);
  if(!body) return res.status(400).json({ok:false,error:'body required'});
  const users=[...new Set(pushSubs.map(x=>String(x.userId)))];
  let web=0,queued=0;
  for(const u of users){ const r=sendPushToUser(u,{title,body,tag:'hala-broadcast'}); web+=r.web; queued+=r.queued; }
  audit('push-broadcast',title+' -> '+users.length+' users'); scheduleSave();
  res.json({ok:true,users:users.length,web,queued}); });
app.get('/admin/backup', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); res.json({ok:true,at:Date.now(),accounts:Object.fromEntries(Object.entries(accounts).map(([id,a])=>[id,{coins:a.coins,name:a.name,updatedAt:a.updatedAt}])),authUsers:Object.entries(authAccounts).map(([id,a])=>({id,name:a.name,createdAt:a.createdAt})),rooms:Object.values(roomRegistry).map(publicRoom),ledger,reports,agencies:Object.values(agencies),groups:Object.values(groups)}); });

/* Full-state backup/restore (owner only). The download contains password
   hashes: treat it as a secret, keep it offline, never commit it.
   Restore only works while maintenance is ON and needs confirm:'RESTORE',
   so it cannot be triggered accidentally during normal operation. */
app.get('/admin/backup/full', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); audit('backup-full-download','by '+auth.id); res.json({ok:true,at:Date.now(),maintenance:maintenanceOn(),dbHealthy,state:snapshotState()}); });
app.post('/admin/backup/restore', async(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); if(!maintenanceOn()) return res.status(409).json({ok:false,error:'restore only during maintenance'}); if(!req.body||req.body.confirm!=='RESTORE'||!req.body.state||typeof req.body.state!=='object'||Array.isArray(req.body.state)) return res.status(400).json({ok:false,error:'confirm RESTORE and state required'}); { const st=req.body.state; for(const k of ['ledger','messages','reports','giftCatalog','topupRequests','auditLog','pushSubs','casinoLog']) if(st[k]!==undefined&&!Array.isArray(st[k])) return res.status(400).json({ok:false,error:'invalid state: '+k}); for(const k of ['authAccounts','accounts','roomRegistry','groups','agencies','banned','superAdmins','topupAgents']) if(st[k]!==undefined&&(typeof st[k]!=='object'||st[k]===null||Array.isArray(st[k]))) return res.status(400).json({ok:false,error:'invalid state: '+k}); } /* AUDIT5 schema check */await maybeDailyBackup(true).catch(()=>{});applyState(req.body.state);runPause3GamesMigration();runPauseBotGamesMigration();securityState.ownerTv=(Number(securityState.ownerTv)||1)+1; audit('backup-restore','full state restored by owner'); scheduleSave(); res.json({ok:true,restoredAt:Date.now(),users:Object.keys(authAccounts).length,ledger:ledger.length}); });

function audit(action,detail){ auditLog.push({id:crypto.randomBytes(6).toString('hex'),action,detail:String(detail||'').slice(0,200),at:Date.now()}); auditLog=auditLog.slice(-500); }

app.post('/admin/reset-password',(req,res)=>res.status(410).json({ok:false,error:'disabled'})); /* HALA_SECURITY_HARDEN_V1: legacy reset backdoor removed */
app.post('/admin/grant',(req,res)=>{ const auth=requireAuth(req,res); if(!hasPerm(auth,'grant')) return res.status(403).json({ok:false,error:'forbidden'}); const id=String(req.body.id||''); if(id===String(auth.id)&&auth.role!=='owner') return res.status(403).json({ok:false,error:'ما فيك تمنح حالك'}); /* AUDIT4 */ if(id==='1'&&auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); const item=String(req.body.item||'').slice(0,60); if(!id||!item) return res.status(400).json({ok:false}); if(id!=='1'&&!authAccounts[id]) return res.status(404).json({ok:false,error:'account not found'}); if(!/^[A-Za-z0-9_\-]{1,60}$/.test(item)) return res.status(400).json({ok:false,error:'invalid item'}); const acct=ensureAccount(id); acct.grants=acct.grants||[]; if(req.body.revoke){ acct.grants=acct.grants.filter(x=>x!==item); if(item==='vip5'&&acct.vip===5){acct.vip=0;acct.vipTier=null;} if(acct.owned&&acct.owned[item]&&acct.owned[item].grant) delete acct.owned[item]; } else { if(!acct.grants.includes(item)) acct.grants.push(item); if(item==='vip5'){acct.vip=5;acct.vipTier='royal';} if(STORE_CATALOG[item]){acct.owned=acct.owned||{};acct.owned[item]={at:Date.now(),grant:true,expiresAt:null};} } audit('grant',id+' '+item); scheduleSave(); res.json({ok:true,id,grants:acct.grants,...ownershipOf(id)}); });
app.post('/admin/swap-id',(req,res)=>{ const auth=requireAuth(req,res); if(!auth||auth.role!=='owner') return res.status(403).json({ok:false}); const fromId=String(req.body.fromId||''); const toId=String(req.body.toId||''); if(!/^[0-9]{1,12}$/.test(fromId)||!/^[0-9]{1,12}$/.test(toId)||fromId==='1'||toId==='1'||fromId===toId) return res.status(400).json({ok:false,error:'id reserved'}); /* AUDIT5 never swap with owner */ if(!authAccounts[fromId]) return res.status(404).json({ok:false,error:'not found'}); const tmp='tmp'+Date.now(); if(authAccounts[toId]){authAccounts[tmp]=authAccounts[toId]; if(accounts[toId])accounts[tmp]=accounts[toId];} authAccounts[toId]=authAccounts[fromId]; if(accounts[fromId])accounts[toId]=accounts[fromId]; delete authAccounts[fromId]; delete accounts[fromId]; if(authAccounts[tmp]){authAccounts[fromId]=authAccounts[tmp]; if(accounts[tmp])accounts[fromId]=accounts[tmp]; delete authAccounts[tmp]; delete accounts[tmp];} for(const k of Object.keys(idAliases)){ if(idAliases[k]===fromId) idAliases[k]=toId; else if(idAliases[k]===toId) idAliases[k]=fromId; } delete idAliases[fromId]; delete idAliases[toId]; /* HALA_BAN_FIX5_V1: live IDs get no alias */ { const _sa=superAdmins[fromId],_sb=superAdmins[toId]; if(_sb)superAdmins[fromId]=_sb;else delete superAdmins[fromId]; if(_sa)superAdmins[toId]=_sa;else delete superAdmins[toId]; const _ba=isBanned(fromId),_bb=isBanned(toId); setBanRecord(fromId,_bb?{..._bb}:null); setBanRecord(toId,_ba?{..._ba}:null); } /* HALA_BAN_FIX6_V1 */ for(const _x of [fromId,toId]) if(authAccounts[_x]) authAccounts[_x].tv=(Number(authAccounts[_x].tv)||1)+1; /* AUDIT5 tokens do not swap people */ scheduleSave(); audit('swap-id',fromId+'->'+toId); res.json({ok:true,id:toId}); });
app.get('/admin/overview',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const isOwner=auth.role==='owner'; const myPerms=isOwner?['ban','adjust','grant','gifts','reports','rooms']:(superAdmins[auth.id]?.perms||[]); if(!isOwner&&!superAdmins[auth.id]) return res.status(403).json({ok:false,error:'forbidden'}); const days={}; ledger.forEach(e=>{ const d=new Date(e.at||Date.now()).toISOString().slice(0,10); days[d]=days[d]||{day:d,gifts:0,topups:0,appShare:0}; if(e.type==='gift-send')days[d].gifts+=Math.abs(e.amount); if(e.type==='topup')days[d].topups+=e.amount; if(e.type==='gift-app-20')days[d].appShare+=e.amount; }); const onlineMap=new Map(); for(const [roomId,room] of Object.entries(rooms)) for(const [sid,u] of room.users.entries()){ const uid=u.userId?String(u.userId):null; const key=uid||('guest:'+sid); const isPresence=String(roomId).includes('hala-presence'); const entry={roomId:isPresence?null:roomId,roomName:isPresence?'برا الغرف (الرئيسية)':(roomRegistry[String(roomId).replace(/^hala-room-/,'')]?.name||roomId),userId:uid,id:uid,name:(uid&&authAccounts[uid]?.name)||u.name||'زائر',...(uid?displayIdOf(uid):{displayId:null,displayIdMode:'numeric',specialId:null}),role:u.role,seat:u.seat,meta:u.meta,deviceInfo:{...(uid?deviceInfoOf(uid)||{}:{}),...(u.deviceInfo||{}),...((u.meta&&u.meta.country)?{country:u.meta.country,flag:u.meta.flag}:{})},ip:u.ip,joinedAt:u.joinedAt}; const prev=onlineMap.get(key); if(!prev||(prev.roomId===null&&entry.roomId!==null)) onlineMap.set(key,entry); } const online=[...onlineMap.values()]; const payload={ok:true,me:{id:auth.id,role:auth.role,perms:myPerms},stats:{users:Object.keys(authAccounts).length,online:online.length,rooms:Object.keys(roomRegistry).length,liveRooms:Object.keys(rooms).length,reports:reports.filter(r=>r.status==='open').length,pendingTopups:topupRequests.filter(r=>r.status==='pending').length,ledger:ledger.length,banned:[...new Set([...Object.keys(authAccounts),...Object.keys(accounts),...Object.keys(banned)])].filter(x=>isBanned(x)).length},chart:Object.values(days).sort((a,b)=>a.day.localeCompare(b.day)).slice(-14),online,accounts:[...new Set([...Object.keys(authAccounts),...Object.keys(accounts)])].map(id=>{const a=authAccounts[id]||{};return {id,name:a.name||(accounts[id]&&accounts[id].name)||('ID '+id),createdAt:a.createdAt,lastSeen:a.lastSeen||null,lastLogin:a.lastLogin||null,coins:accounts[id]?accounts[id].coins:null,diamonds:accounts[id]?Math.max(0,Math.floor(Number(accounts[id].diamonds)||0)):0,banned:!!isBanned(id),banUntil:(isBanned(id)||{}).until||null,entryMethod:authAccounts[id]?(a.googleSub?'Google':a.phone?'هاتف':'اسم وكلمة مرور'):'حساب رصيد',photo:(accounts[id]&&accounts[id].photo)||a.photo||null,vip:(accounts[id]&&accounts[id].vip)||0,grants:(accounts[id]&&accounts[id].grants)||[],specialId:(accounts[id]&&accounts[id].specialId)||a.specialId||null,deviceInfo:deviceInfoOf(id),country:(deviceInfoOf(id)&&(deviceInfoOf(id).ipCountry||deviceInfoOf(id).country))||null,flag:(deviceInfoOf(id)&&(deviceInfoOf(id).ipFlag||deviceInfoOf(id).flag))||null,...displayIdOf(id)}}),specialIds:Object.entries(authAccounts).filter(([id,a])=>(accounts[id]&&accounts[id].specialId)||a.specialId).map(([id,a])=>({id,name:a.name,...displayIdOf(id)})),specialIdAudit:auditLog.filter(a=>String(a.action).startsWith('special-id')).slice().reverse().slice(0,100),rooms:Object.values(roomRegistry).map(publicRoom),reports:reports.slice().reverse().slice(0,100),topups:topupRequests.slice().reverse().slice(0,100),agents:Object.entries(topupAgents).map(([id,a])=>({id,name:a.name,balance:a.balance,commission:a.commission,earned:a.earned||0})),agentCharges:agentCharges.slice().reverse().slice(0,100),audit:auditLog.slice().reverse().slice(0,100)}; if(!isOwner){ payload.specialIdAudit=[]; payload.specialIds=[]; if(!myPerms.includes('overview')){ payload.stats={}; payload.chart=[]; } /* AUDIT5 */ if(!myPerms.some(x=>['overview','ban','rooms'].includes(x))) payload.online=[]; if(!myPerms.some(x=>['overview','ban','adjust','grant'].includes(x))) payload.accounts=[]; payload.agents=[]; /* AUDIT4 */ payload.agentCharges=[]; payload.audit=[]; if(!myPerms.includes('adjust')) payload.topups=[]; if(!myPerms.includes('reports')) payload.reports=[]; if(!myPerms.includes('rooms')) payload.rooms=[]; payload.online=payload.online.map(u=>{const {ip,meta,deviceInfo,...rest}=u; return rest;}); payload.accounts=payload.accounts.map(a=>({...a,coins:myPerms.includes('adjust')?a.coins:null,diamonds:myPerms.includes('adjust')?a.diamonds:null,entryMethod:null,lastLogin:null,deviceInfo:null,country:null,flag:null})); } res.json(payload); });


const RESERVED_SPECIAL_IDS=new Set(['admin','administrator','support','system','hala','halachat','hala-chat','official','owner','moderator','mod','staff','help','root','superadmin','super-admin','management','security','verified','vip','king','muhammad','mohammad','mohammed','muhammed','conan']); /* AUDIT5 */
app.post('/admin/special-id',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'بس المالك بيمنح الآيدي المميز'}); const id=String(req.body.id||'').trim(); if(!id||(id!=='1'&&!authAccounts[id])) return res.status(404).json({ok:false,error:'الحساب مو موجود'}); const acct=ensureAccount(id); const oldId=acct.specialId||authAccounts[id]?.specialId||null; const oldMode=displayIdOf(id).displayIdMode; let newId=null; let displayMode=String(req.body.displayMode||'special'); if(!['numeric','special'].includes(displayMode)) return res.status(400).json({ok:false,error:'اختر عرض الآيدي: رقم أو أحرف'});
 if(!req.body.revoke){ newId=String(req.body.specialId||'').trim()||oldId||''; if(displayMode==='numeric'&&!newId){ newId=null; } else { if(!/^[A-Za-z][A-Za-z0-9_.]{0,11}$/.test(newId)) return res.status(400).json({ok:false,error:'الآيدي المميز: 1-12 خانة، يبدأ بحرف إنجليزي، أحرف وأرقام ونقطة أو شرطة سفلية بس'}); if(RESERVED_SPECIAL_IDS.has(newId.toLowerCase())) return res.status(400).json({ok:false,error:'هالآيدي محجوز للإدارة'}); const taken=Object.entries(authAccounts).some(([oid,a])=>oid!==id&&String(a.specialId||accounts[oid]?.specialId||'').toLowerCase()===newId.toLowerCase())||Object.entries(accounts).some(([oid,a])=>oid!==id&&String(a.specialId||'').toLowerCase()===newId.toLowerCase()); if(taken) return res.status(409).json({ok:false,error:'الآيدي المميز مستخدم لحساب ثاني'}); } }
 if(req.body.revoke) displayMode='numeric'; if(displayMode==='special'&&!newId) return res.status(400).json({ok:false,error:'اكتب آيدي الأحرف أولاً'}); acct.specialId=newId; acct.displayIdMode=displayMode; if(authAccounts[id]){authAccounts[id].specialId=newId;authAccounts[id].displayIdMode=displayMode;} acct.updatedAt=Date.now();
 audit(req.body.revoke?'special-id-revoke':(oldId?'special-id-edit':'special-id-grant'),'by '+auth.id+' to '+id+' '+(oldId||'—')+'/'+oldMode+' -> '+(newId||'—')+'/'+displayMode+' display='+displayIdOf(id).displayId); scheduleSave();
 try{io.emit('profile-update',{id,targetId:id,specialId:newId,displayIdMode:displayMode,displayId:displayIdOf(id).displayId});}catch(e){}
 res.json({ok:true,id,specialId:newId,oldSpecialId:oldId,displayIdMode:displayMode,displayId:displayIdOf(id).displayId}); });
app.post('/admin/user-profile',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'بس المالك بيعدل ملف المستخدم'}); const id=String(req.body.id||''); const name=String(req.body.name||'').trim().slice(0,40); let photo=req.body.photo===undefined?undefined:req.body.photo; if(!id||!name) return res.status(400).json({ok:false,error:'الآيدي والاسم مطلوبين'}); if(id!=='1'&&!authAccounts[id]) return res.status(404).json({ok:false,error:'الحساب مو موجود'}); if(id!=='1'&&normBanName(name)===normBanName('محمد')) return res.status(400).json({ok:false,error:'هالاسم محجوز لمحمد'}); { const curName=(authAccounts[id]&&authAccounts[id].name)||(accounts[id]&&accounts[id].name)||''; if(normBanName(name)!==normBanName(curName)&&Object.entries(authAccounts).some(([oid,a])=>oid!==id&&normBanName(a.name)===normBanName(name))) return res.status(409).json({ok:false,error:'الاسم مستخدم لحساب ثاني'}); } /* AUDIT5 */ if(photo!==undefined&&photo!==null){ photo=String(photo); if(photo.length>600000||!(/^data:image\/(jpeg|png|webp|gif);base64,/.test(photo)||/^https:\/\//.test(photo))) return res.status(400).json({ok:false,error:'الصورة غير صالحة أو كبيرة'}); } if(authAccounts[id]) authAccounts[id].name=name; const acct=ensureAccount(id); acct.name=name; if(photo!==undefined){ acct.photo=photo; if(authAccounts[id]) authAccounts[id].photo=photo; } acct.updatedAt=Date.now(); audit('user-profile',id+' '+name); scheduleSave(); try{io.emit('profile-update',{id,targetId:id,name,photo:acct.photo||null});}catch(e){} res.json({ok:true,id,name,photo:acct.photo||null,coins:acct.coins}); });

/* HALA_ADMIN_WITHDRAW_V1: owner/adjust-perm withdraw any amount (or all)
   from any account. Ledger-recorded, idempotent, instant balance push.
   Amount above balance is rejected (never silently clamped) unless all. */
app.post('/admin/withdraw-coins',(req,res)=>{
  const auth=requireAuth(req,res); if(!auth) return;
  if(!hasPerm(auth,'adjust')) return res.status(403).json({ok:false,error:'forbidden'});
  const id=resolveAccountId(String(req.body.id||req.body.userId||'').trim());
  if(!id||(id!=='1'&&!authAccounts[id])) return res.status(404).json({ok:false,error:'الحساب مو موجود'});
  if(id==='1'&&auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'});
  const acct=ensureAccount(id); const before=Math.max(0,Math.floor(Number(acct.coins)||0));
  const all=req.body.all===true||req.body.amount==='all';
  let amount=all?before:Math.floor(Number(req.body.amount));
  if(!Number.isFinite(amount)||amount<=0||amount>1e12) return res.status(400).json({ok:false,error:'اكتب مبلغ سحب صحيح أكبر من صفر',balance:before});
  if(amount>before) return res.status(400).json({ok:false,error:'المبلغ أكبر من رصيد الحساب ('+before+')',balance:before});
  const opId=opIdFromReq(req); const dup=processedResult('admin-withdraw',auth.id,opId);
  if(dup) return res.json({...dup,duplicate:true});
  const entryId=opId?('admin-withdraw:'+auth.id+':'+opId):('admin-withdraw:'+crypto.randomBytes(8).toString('hex'));
  if(ledger.some(e=>e.id===entryId)){ const out={ok:true,id,withdrawn:amount,before,coins:acct.coins,entryId,duplicate:true}; rememberProcessed('admin-withdraw',auth.id,opId,out); return res.json(out); }
  acct.coins=before-amount; acct.updatedAt=Date.now();
  pushLedger({id:entryId,userId:id,amount:-amount,type:'admin-withdraw',note:String(req.body.note||'سحب من لوحة التحكم').slice(0,120),at:Date.now(),operationId:opId,by:String(auth.id),balanceAfter:acct.coins});
  audit('withdraw',id+' -'+amount+' (before '+before+' after '+acct.coins+')');
  notifyBalance(id,-amount,'admin-withdraw'); scheduleSave();
  const out={ok:true,id,name:acct.name||authAccounts[id]?.name||'',withdrawn:amount,before,coins:acct.coins,entryId};
  rememberProcessed('admin-withdraw',auth.id,opId,out); res.json(out);
});
app.post('/admin/diamonds',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(!hasPerm(auth,'adjust')) return res.status(403).json({ok:false,error:'forbidden'}); const id=resolveAccountId(String(req.body.id||req.body.userId||'').trim()); if(id===String(auth.id)&&auth.role!=='owner') return res.status(403).json({ok:false,error:'ما فيك تعدل رصيدك'}); const amount=Math.floor(Number(req.body.amount)); if(!id||(id!=='1'&&!authAccounts[id])) return res.status(404).json({ok:false,error:'user not found'}); if(id==='1'&&auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); if(!Number.isFinite(amount)||amount===0||Math.abs(amount)>1e9) return res.status(400).json({ok:false,error:'invalid amount'}); const opId=opIdFromReq(req); const dup=processedResult('admin-diamonds',auth.id,opId); if(dup) return res.json({...dup,duplicate:true}); const acct=ensureAccount(id); const before=acct.diamonds; const after=Math.max(0,before+amount); const applied=after-before; const entryId=opId?('admin-diamonds:'+auth.id+':'+opId):('admin-diamonds:'+crypto.randomBytes(8).toString('hex')); if(!ledger.some(e=>e.id===entryId)){ acct.diamonds=after; acct.updatedAt=Date.now(); pushLedger({id:entryId,userId:id,amount:applied,currency:'diamonds',type:'admin-diamonds',note:String(req.body.note||'admin').slice(0,120),at:Date.now(),operationId:opId,by:String(auth.id),diamondsAfter:after}); audit('diamonds',id+' '+(applied>0?'+':'')+applied); notifyBalance(id,0,'admin-diamonds'); scheduleSave(); } const out={ok:true,id,diamonds:acct.diamonds,applied,entryId}; rememberProcessed('admin-diamonds',auth.id,opId,out); res.json(out); });
app.post('/admin/user-action',async(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(!hasPerm(auth,req.body.action==='adjust'?'adjust':'ban')) return res.status(403).json({ok:false,error:'forbidden'}); const id=resolveAccountId(String(req.body.id||'').trim())||String(req.body.id||''); const action=String(req.body.action||''); const isOwnerActor=auth.role==='owner'||String(auth.id)==='1'; if(id==='1'&&!isOwnerActor) return res.status(403).json({ok:false,error:'forbidden'}); if(!id||(id==='1'&&action!=='adjust')) return res.status(400).json({ok:false,error:'invalid id'}); if((action==='ban'||action==='unban')&&!isOwnerActor&&(superAdmins[id]||String(auth.id)===id)) return res.status(403).json({ok:false,error:'protected account'}); if((action==='ban'||action==='unban')&&!authAccounts[id]&&!accounts[id]) return res.status(404).json({ok:false,error:'account not found'}); /* HALA_BAN_FIX4_V1 */ if(action==='ban'){ const mins=Math.max(0,Math.floor(Number(req.body.minutes)||0)); const _rec={at:Date.now(),until:mins?Date.now()+mins*60000:null,reason:String(req.body.reason||'').slice(0,120),by:String(auth.id)}; const _linked=linkedAccountIds(id); _linked.forEach(x=>setBanRecord(x,{..._rec})); audit('ban',id+(_linked.length>1?' linked:'+_linked.join(','):'')); try{_linked.forEach(x=>kickBannedSockets(x));}catch(e){} /* HALA_BAN_FIX7_V1 */ const saved=await saveNow(); if(!saved||!isBanned(id)) return res.status(500).json({ok:false,error:'ban not saved on server',id}); } else if(action==='unban'){ linkedAccountIds(id).forEach(x=>setBanRecord(x,null)); audit('unban',id); /* HALA_BAN_FIX7_V1 */ const saved=await saveNow(); if(!saved||isBanned(id)) return res.status(500).json({ok:false,error:'unban not saved on server',id}); } /* HALA_BAN_FIX6_V1 */ else if(action==='adjust'){ if(id===String(auth.id)&&!isOwnerActor) return res.status(403).json({ok:false,error:'ما فيك تعدل رصيدك'}); const amount=Math.floor(Number(req.body.amount)); if(!Number.isFinite(amount)||amount===0||Math.abs(amount)>1e9) return res.status(400).json({ok:false,error:'invalid amount'}); const opId=opIdFromReq(req); const dup=processedResult('admin-adjust',auth.id,opId); if(dup) return res.json({...dup,duplicate:true}); const entryId=opId?('admin-adjust:'+auth.id+':'+opId):crypto.randomBytes(8).toString('hex'); const acct=ensureAccount(id); if(!ledger.some(e=>e.id===entryId)){ acct.coins=Math.max(0,(acct.coins||0)+amount); acct.updatedAt=Date.now(); pushLedger({id:entryId,userId:id,amount,type:'admin-adjust',note:'admin',at:Date.now(),operationId:opId,by:String(auth.id)}); audit('adjust',id+' '+(amount>0?'+':'')+amount); notifyBalance(id,amount,'admin-adjust'); } const out={ok:true,id,banned:!!banned[id],coins:acct.coins}; rememberProcessed('admin-adjust',auth.id,opId,out); return res.json(out); } else return res.status(400).json({ok:false,error:'unknown action'}); res.json({ok:true,id,name:(authAccounts[id]&&authAccounts[id].name)||(accounts[id]&&accounts[id].name)||null,banned:!!isBanned(id),banUntil:banned[id]?.until||null,coins:accounts[id]?accounts[id].coins:null}); }); /* HALA_BAN_FIX6_V1 */

app.post('/admin/agents',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); const action=String(req.body.action||'create'); const id=String(req.body.id||'').trim(); if(action==='create'){ const name=String(req.body.name||'').trim().slice(0,40); const password=String(req.body.password||''); if(!id||!name||password.length<8) return res.status(400).json({ok:false,error:'id name password required'}); if(topupAgents[id]) return res.status(409).json({ok:false,error:'agent exists'}); if(id==='1'||authAccounts[id]||accounts[id]||superAdmins[id]||['__proto__','constructor','prototype'].includes(id)||!/^[A-Za-z0-9_-]{1,40}$/.test(id)) return res.status(409).json({ok:false,error:'agent id collides with a user account'}); /* AUDIT4 */ const salt=crypto.randomBytes(16).toString('hex'); topupAgents[id]={name,salt,passHash:hashPass(password,salt),balance:Math.min(1e12,Math.max(0,Math.floor(Number(req.body.balance)||0))),commission:Math.min(50,Math.max(0,Number(req.body.commission)||5)),earned:0,createdAt:Date.now()}; audit('agent-create',id+' '+name); } else if(action==='add-balance'){ const a=topupAgents[id]; if(!a) return res.status(404).json({ok:false,error:'agent not found'}); const amount=Math.floor(Number(req.body.amount)); if(!Number.isFinite(amount)||amount===0) return res.status(400).json({ok:false,error:'invalid amount'}); a.balance=Math.max(0,(a.balance||0)+amount); audit('agent-balance',id+' '+(amount>0?'+':'')+amount); } else if(action==='reset-password'){ const a=topupAgents[id]; if(!a) return res.status(404).json({ok:false,error:'agent not found'}); const password=String(req.body.password||''); if(password.length<8) return res.status(400).json({ok:false,error:'password too short'}); a.salt=crypto.randomBytes(16).toString('hex'); a.passHash=hashPass(password,a.salt);a.tv=(Number(a.tv)||1)+1;audit('agent-reset',id); } else return res.status(400).json({ok:false,error:'unknown action'}); const a=topupAgents[id]; res.json({ok:true,agent:{id,name:a.name,balance:a.balance,commission:a.commission,earned:a.earned||0}}); });
app.post('/agent/login',(req,res)=>{ const id=String(req.body.id||'').trim(); const password=String(req.body.password||''); const a=topupAgents[id]; if(!a) return res.status(401).json({ok:false,error:'wrong login'}); const given=Buffer.from(hashPass(password,a.salt)),expected=Buffer.from(a.passHash); if(given.length!==expected.length||!crypto.timingSafeEqual(given,expected)) return res.status(401).json({ok:false,error:'wrong password'}); res.json({ok:true,id,name:a.name,balance:a.balance,commission:a.commission,earned:a.earned||0,token:signToken({id,role:'agent',name:a.name})}); });
app.get('/agent/me',(req,res)=>{ const auth=requireAgent(req,res); if(!auth) return; if(auth.role!=='agent') return res.status(403).json({ok:false,error:'forbidden'}); const a=topupAgents[auth.id]; if(!a) return res.status(404).json({ok:false,error:'agent not found'}); res.json({ok:true,id:auth.id,name:a.name,balance:a.balance,commission:a.commission,earned:a.earned||0,charges:agentCharges.filter(c=>c.agentId===auth.id).slice().reverse().slice(0,100)}); });
app.post('/agent/charge',(req,res)=>{ const auth=requireAgent(req,res); if(!auth) return; if(auth.role!=='agent') return res.status(403).json({ok:false,error:'forbidden'}); const a=topupAgents[auth.id]; const userId=resolveAccountId(String(req.body.userId||'').trim()); const coins=Math.floor(Number(req.body.coins)); const opId=opIdFromReq(req); const dup=processedResult('agent-charge',auth.id,opId); if(dup) return res.json({...dup,duplicate:true}); if(!a||!userId||!Number.isFinite(coins)||coins<=0||coins>1e8) return res.status(400).json({ok:false,error:'invalid charge'}); if(userId!=='1'&&!authAccounts[userId]) return res.status(404).json({ok:false,error:'user not found'}); if(isBanned(userId)) return res.status(403).json({ok:false,error:'user banned'}); const chargeId=opId?('AG-'+crypto.createHash('sha256').update(auth.id+':'+opId).digest('hex').slice(0,16).toUpperCase()):('AG-'+crypto.randomBytes(6).toString('hex').toUpperCase()); const existingCharge=agentCharges.find(c=>c.id===chargeId); if(existingCharge){ const out={ok:true,duplicate:true,charge:existingCharge,balance:a.balance,earned:a.earned}; rememberProcessed('agent-charge',auth.id,opId,out); return res.json(out); } if((a.balance||0)<coins) return res.status(400).json({ok:false,error:'insufficient agent balance'}); a.balance-=coins; const commissionCoins=Math.floor(coins*(a.commission||0)/100); a.earned=(a.earned||0)+commissionCoins; const acct=ensureAccount(userId); acct.coins=(acct.coins||0)+coins; acct.updatedAt=Date.now(); const charge={id:chargeId,agentId:String(auth.id),agentName:a.name,userId,userName:acct.name||'',coins,commissionCoins,at:Date.now(),operationId:opId}; agentCharges.push(charge); awardLevel100(userId,'charge',coins,charge.id,'agent-topup'); pushLedger({id:charge.id,userId,amount:coins,type:'agent-topup',note:a.name,at:charge.at,operationId:opId}); notifyBalance(userId,coins,'agent-topup'); const out={ok:true,charge,balance:a.balance,earned:a.earned}; rememberProcessed('agent-charge',auth.id,opId,out); scheduleSave(); res.json(out); });
app.get('/gifts/catalog',(req,res)=>res.json({ok:true,gifts:giftCatalog.map(tgPublic)}));
app.get('/admin/gifts',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(!hasPerm(auth,'gifts'))return res.status(403).json({ok:false});res.json({ok:true,gifts:giftCatalog.map(g=>({...tgPublic(g),enabled:g.enabled===true,sendable:tgSendable(g)}))})});
app.post('/admin/gifts',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(!hasPerm(auth,'gifts'))return res.status(403).json({ok:false,error:'forbidden'});
  const b=req.body||{};
  if(b.action==='delete'){ if(auth.role!=='owner') return res.status(403).json({ok:false,error:'حذف الهدايا لمحمد بس'}); const id=String(b.id||''); /* AUDIT5 */ const i=giftCatalog.findIndex(g=>String(g.id)===id);
    if(i<0) return res.status(404).json({ok:false,error:'الهدية مو موجودة'});
    const [gone]=giftCatalog.splice(i,1); audit('gift-delete',gone.name); scheduleSave();
    return res.json({ok:true,gifts:giftCatalog.map(tgPublic)}); }
  const name=String(b.name||'').replace(/[<>'"]/g,'').trim().slice(0,60); /* AUDIT4 XSS */
  if(!name) return res.status(400).json({ok:false,error:'اسم الهدية مطلوب'});
  let g=(b.id&&tgFind(b.id))||giftCatalog.find(x=>x.name===name)||null;
  const cat=String(b.category||(g&&g.category)||'custom').slice(0,30);
  const mediaRaw=b.mediaUrl===undefined?(g?g.mediaUrl:''):String(b.mediaUrl||'').trim();
  const mediaUrl=mediaRaw?tgValidMediaUrl(mediaRaw):'';
  if(mediaRaw&&!mediaUrl) return res.status(400).json({ok:false,error:'رابط الوسائط لازم يكون https وينتهي بـ webm أو gif أو mp4'});
  const isTg=cat==='transparent'||!!mediaUrl;
  if(g&&auth.role!=='owner'&&(tgIsTransparent(g)||isTg)) return res.status(403).json({ok:false,error:'الهدايا الشفافة الموجودة تعديلها لمحمد بس'}); /* AUDIT5 */
  const priceGiven=b.price!==undefined&&b.price!==null&&String(b.price).trim()!=='';
  const price=priceGiven?Math.floor(Number(b.price)):(g?Math.max(0,Math.floor(Number(g.price)||0)):0);
  if(priceGiven&&(!Number.isFinite(price)||price<0)) return res.status(400).json({ok:false,error:'السعر غير صالح'});
  /* السعر والتفعيل للمالك (محمد) بس — السوبر أدمن بيجهّز مسودة موقّفة بلا سعر */
  if(isTg&&auth.role!=='owner'&&priceGiven&&price!==(g?Math.floor(Number(g.price)||0):0))
    return res.status(403).json({ok:false,error:'سعر الهدية الشفافة بيحدّده محمد بس'});
  const enabled=b.enabled===undefined?(g?g.enabled===true:false):b.enabled===true;
  if(isTg&&enabled&&auth.role!=='owner') return res.status(403).json({ok:false,error:'تفعيل الهدية الشفافة لمحمد بس'});
  if(isTg&&enabled&&!(price>0&&mediaUrl)) return res.status(400).json({ok:false,error:'ما بتتفعّل قبل ما محمد يحدّد السعر ويكون في رابط وسائط صالح'});
  const icon=String(b.icon||(g&&g.icon)||'🎁').replace(/[<>'"]/g,'').slice(0,10);
  if(g){ g.name=name; g.price=price; g.category=isTg?'transparent':cat; g.icon=icon; g.mediaUrl=mediaUrl||null; g.enabled=enabled; }
  else { g={id:isTg?('tg_'+crypto.randomBytes(6).toString('hex')):('g'+Date.now()),name,price,category:isTg?'transparent':cat,icon,mediaUrl:mediaUrl||null,enabled}; giftCatalog.push(g); }
  audit('gift-save',name+' '+price+(isTg?' transparent enabled='+enabled:'')); scheduleSave();
  res.json({ok:true,gift:{...tgPublic(g),enabled:g.enabled===true,sendable:tgSendable(g)},gifts:giftCatalog.map(tgPublic)});});
app.post('/admin/user-password',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false});const id=String(req.body.id||''),pw=String(req.body.password||'');if(!authAccounts[id]||pw.length<8)return res.status(400).json({ok:false});authAccounts[id].salt=require('crypto').randomBytes(16).toString('hex');authAccounts[id].passHash=hashPass(pw,authAccounts[id].salt);authAccounts[id].tv=(Number(authAccounts[id].tv)||1)+1;audit('user-password',id);scheduleSave();res.json({ok:true})});
app.post('/admin/create-room',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(!hasPerm(auth,'rooms'))return res.status(403).json({ok:false});const ownerId=String(req.body.ownerId||'').trim(),name=String(req.body.name||'').trim().slice(0,60);if(!ownerId||!name)return res.status(400).json({ok:false,error:'آيدي صاحب الغرفة واسمها لازمين'});if(isBlockedRoomName(name))return res.status(410).json({ok:false,error:'هالغرفة التجريبية انحذفت نهائياً'});if(!authAccounts[ownerId])return res.status(404).json({ok:false,error:'حساب صاحب الغرفة مو موجود'});if(auth.role!=='owner'&&((ownerId==='1'||ownerId==='2')||roomRegistry[ownerId]||roomTombstones[ownerId]))return res.status(403).json({ok:false,error:'ما فيك تنشئ أو تبدل غرفة موجودة، وغرفة 1 و2 بس للمالك'});if(auth.role==='owner')delete roomTombstones[ownerId]; /* AUDIT5 */roomRegistry[ownerId]={roomId:ownerId,name,ownerId,ownerName:authAccounts[ownerId]?.name||'Walaa',category:'chat',updatedAt:Date.now()};audit('create-room',ownerId+' '+name);res.json({ok:true,room:publicRoom(roomRegistry[ownerId])})});

/* ===== HALA_YOUTUBE_FOLLOW_V1: متابعة تيك توك/يوتيوب + يوتيوب الغرف =====
   المتابعة: الرابط والمكافأة والتفعيل من لوحة التحكم. المستخدم بيطلب
   بعد المتابعة، والمالك بيراجع؛ القبول بيضيف المكافأة مرة وحدة بس لكل
   حساب ولكل مهمة (سجل ledger بمعرّف ثابت، فإعادة القبول ما بتكرر).
   يوتيوب الغرف: الحالة والمزامنة تحت عند roomYoutube. */

/* ===== HALA_INVITE_FRIEND_V1: دعوة صديق وربح كوينز =====
   الافتراضي (غير مؤكد من محمد، بيغيّره من اللوحة): الداعي 1000،
   المدعو 500. المكافأة بتنزل مرة وحدة بس لكل حساب مدعو، وبعد ما
   يدخل أول غرفة حقيقية، مو عند التسجيل. */
function inviteCfg(){
  if(!inviteConfig||typeof inviteConfig!=='object')inviteConfig={};
  inviteConfig.enabled=inviteConfig.enabled!==false;
  inviteConfig.inviterCoins=Math.min(1000000,Math.max(0,Math.floor(Number(inviteConfig.inviterCoins==null?1000:inviteConfig.inviterCoins))||0));
  inviteConfig.inviteeCoins=Math.min(1000000,Math.max(0,Math.floor(Number(inviteConfig.inviteeCoins==null?500:inviteConfig.inviteeCoins))||0));
  inviteConfig.maxCreditedPerIpPerDay=Math.min(100,Math.max(0,Math.floor(Number(inviteConfig.maxCreditedPerIpPerDay==null?3:inviteConfig.maxCreditedPerIpPerDay))||0));
  inviteConfig.blockSameDevice=inviteConfig.blockSameDevice!==false;
  if(!invites||typeof invites!=='object')invites={};
  return inviteConfig;
}
function inviteHash(v){ const s=String(v||'').trim().slice(0,300);
  return s?crypto.createHash('sha256').update(s).digest('hex'):null; }
function resolveInviter(ref){
  const q=String(ref||'').trim().replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)).slice(0,40);
  if(!q)return null;
  if(q==='1')return '1';
  if(authAccounts[q])return q;
  const bySpecial=Object.entries(authAccounts).find(([id,a])=>
    String(a.specialId||accounts[id]?.specialId||'').toLowerCase()===q.toLowerCase()&&(a.specialId||accounts[id]?.specialId));
  if(bySpecial)return bySpecial[0];
  const r=resolveAccountId(q);
  return (r&&r!==q&&(r==='1'||authAccounts[r]))?r:null;
}
function inviterPublic(id){
  id=String(id);
  return {id,...displayIdOf(id),
    name:(authAccounts[id]&&authAccounts[id].name)||(accounts[id]&&accounts[id].name)||(id==='1'?'محمد':'مستخدم حلا'),
    photo:(accounts[id]&&accounts[id].photo)||null};
}
function inviteRecordPublic(r){
  return {inviterId:r.inviterId,inviterName:inviterPublic(r.inviterId).name,
    inviterDisplayId:displayIdOf(r.inviterId).displayId,
    inviteeId:r.inviteeId,inviteeName:inviterPublic(r.inviteeId).name,
    inviteeDisplayId:displayIdOf(r.inviteeId).displayId,
    status:r.status,reason:r.reason||null,createdAt:r.createdAt,
    firstRoomAt:r.firstRoomAt||null,creditedAt:r.creditedAt||null,
    inviterCoins:r.inviterCoins||0,inviteeCoins:r.inviteeCoins||0};
}
/* بينربط بس عند إنشاء حساب جديد. حساب موجود / دخول عادي: ولا شي. */
function bindInvite(inviteeId,req){
  try{
    inviteCfg();
    inviteeId=String(inviteeId);
    const body=(req&&req.body)||{};
    const fpHash=inviteHash(body.deviceFingerprint||body.inviteDeviceId);
    if(fpHash&&authAccounts[inviteeId])authAccounts[inviteeId].inviteDeviceHash=fpHash;
    if(invites[inviteeId])return invites[inviteeId]; /* ما بيتبدل الداعي أبداً */
    const inviterId=resolveInviter(body.ref||body.inviteRef||body.inviterId);
    if(!inviterId||inviterId===inviteeId)return null; /* دعوة النفس مرفوضة */
    if(isBanned(inviterId))return null;
    const inviterHash=(authAccounts[inviterId]&&authAccounts[inviterId].inviteDeviceHash)||null;
    const rec={inviterId,inviteeId,status:'pending',reason:null,
      createdAt:Date.now(),firstRoomAt:null,creditedAt:null,
      inviterCoins:0,inviteeCoins:0,
      inviteeIp:clientIpFromHeaders((req&&req.headers)||{})||null,
      inviteeDeviceHash:fpHash,inviterDeviceHash:inviterHash};
    if(inviteCfg().blockSameDevice&&!fpHash){
      rec.status='blocked'; rec.reason='missing-device-fingerprint'; /* AUDIT5 */
    }else if(inviteCfg().blockSameDevice&&fpHash&&inviterHash&&fpHash===inviterHash){
      rec.status='blocked'; rec.reason='same-device-as-inviter';
    }else if(inviteCfg().blockSameDevice&&fpHash&&Object.values(invites).some(x=>
        x.inviteeId!==inviteeId&&x.inviteeDeviceHash===fpHash&&x.status!=='blocked')){
      rec.status='blocked'; rec.reason='duplicate-device';
    }
    invites[inviteeId]=rec;
    audit('invite-bind',inviterId+' -> '+inviteeId+' '+rec.status+(rec.reason?' '+rec.reason:''));
    scheduleSave();
    return rec;
  }catch(e){ return null; }
}
function maybeCreditInvite(inviteeId,roomId,ip){ if(roomId&&!roomRegistry[String(roomId).replace(/^hala-room-/,'')]) return; /* AUDIT5 real room only */
  try{
    inviteCfg();
    inviteeId=String(inviteeId||'');
    const rec=invites[inviteeId];
    if(!rec||rec.status==='credited'||rec.status==='blocked')return rec||null;
    const rid=String(roomId||'');
    if(!rid||rid.includes('hala-presence'))return rec; /* اللوبي مو غرفة */
    if(!rec.firstRoomAt){ rec.firstRoomAt=Date.now(); rec.firstRoomId=rid.slice(0,80);
      if(ip&&!rec.inviteeIp)rec.inviteeIp=String(ip).slice(0,60); }
    const cfg=inviteCfg();
    if(!cfg.enabled){ rec.reason='disabled'; scheduleSave(); return rec; }
    if(cfg.blockSameDevice&&!rec.inviteeDeviceHash){ rec.status='blocked'; rec.reason='missing-device-fingerprint'; scheduleSave(); return rec; } /* AUDIT5 */
    if(cfg.blockSameDevice&&rec.inviteeDeviceHash){
      const inviterHash=rec.inviterDeviceHash||(authAccounts[rec.inviterId]&&authAccounts[rec.inviterId].inviteDeviceHash)||null;
      if(inviterHash&&rec.inviteeDeviceHash===inviterHash){
        rec.status='blocked'; rec.reason='same-device-as-inviter';
        audit('invite-blocked',rec.inviterId+' -> '+inviteeId+' same-device'); scheduleSave(); return rec;
      }
    }
    if(cfg.maxCreditedPerIpPerDay>0&&rec.inviteeIp){
      const since=Date.now()-24*60*60*1000;
      const sameIp=Object.values(invites).filter(x=>x.inviteeId!==inviteeId&&
        x.status==='credited'&&x.inviteeIp===rec.inviteeIp&&(x.creditedAt||0)>=since).length;
      if(sameIp>=cfg.maxCreditedPerIpPerDay){
        rec.status='blocked'; rec.reason='ip-daily-limit';
        audit('invite-blocked',rec.inviterId+' -> '+inviteeId+' ip-limit'); scheduleSave(); return rec;
      }
    }
    const inviterAmt=cfg.inviterCoins, inviteeAmt=cfg.inviteeCoins;
    const inviterAcct=ensureAccount(rec.inviterId), inviteeAcct=ensureAccount(inviteeId);
    const eidA='invite:'+inviteeId+':inviter', eidB='invite:'+inviteeId+':invitee';
    if(!ledger.some(e=>e.id===eidA)){
      inviterAcct.coins=(inviterAcct.coins||0)+inviterAmt; inviterAcct.updatedAt=Date.now();
      pushLedger({id:eidA,userId:rec.inviterId,amount:inviterAmt,type:'invite-reward',
        note:'مكافأة دعوة صديق ID '+inviteeId,at:Date.now(),inviteeId});
    }
    if(!ledger.some(e=>e.id===eidB)){
      inviteeAcct.coins=(inviteeAcct.coins||0)+inviteeAmt; inviteeAcct.updatedAt=Date.now();
      pushLedger({id:eidB,userId:inviteeId,amount:inviteeAmt,type:'invite-welcome',
        note:'هدية دعوة من ID '+rec.inviterId,at:Date.now(),inviterId:rec.inviterId});
    }
    rec.status='credited'; rec.reason=null; rec.creditedAt=Date.now();
    rec.inviterCoins=inviterAmt; rec.inviteeCoins=inviteeAmt;
    audit('invite-credited',rec.inviterId+' +'+inviterAmt+' / '+inviteeId+' +'+inviteeAmt);
    scheduleSave();
    try{notifyBalance(rec.inviterId,inviterAmt,'invite-reward');}catch(e){}
    try{notifyBalance(inviteeId,inviteeAmt,'invite-welcome');}catch(e){}
    try{io.to('user:'+rec.inviterId).emit('invite-credited',{inviteeId,amount:inviterAmt});
        io.to('user:'+inviteeId).emit('invite-credited',{inviterId:rec.inviterId,amount:inviteeAmt});}catch(e){}
    return rec;
  }catch(e){ return null; }
}
app.get('/invite/info',(req,res)=>{
  const cfg=inviteCfg();
  const inviterId=resolveInviter(req.query.ref);
  if(!inviterId)return res.status(404).json({ok:false,error:'رابط الدعوة مو صحيح'});
  res.json({ok:true,enabled:cfg.enabled,inviter:inviterPublic(inviterId),
    inviterCoins:cfg.inviterCoins,inviteeCoins:cfg.inviteeCoins});
});
app.get('/invite/me',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  const cfg=inviteCfg(); const id=String(auth.id);
  const mine=Object.values(invites).filter(r=>r.inviterId===id);
  const credited=mine.filter(r=>r.status==='credited');
  const ref=displayIdOf(id).displayId;
  res.json({ok:true,ref,link:'https://muhammad-hala.github.io/hala-chat-live/?ref='+encodeURIComponent(ref),
    enabled:cfg.enabled,inviterCoins:cfg.inviterCoins,inviteeCoins:cfg.inviteeCoins,
    invited:mine.length,credited:credited.length,
    pending:mine.filter(r=>r.status==='pending').length,
    earned:credited.reduce((s,r)=>s+(r.inviterCoins||0),0),
    invitedBy:invites[id]?{inviter:inviterPublic(invites[id].inviterId),status:invites[id].status}:null,
    list:mine.slice().sort((a,b)=>b.createdAt-a.createdAt).slice(0,100).map(inviteRecordPublic)});
});
app.post('/invite/device',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  const h=inviteHash(req.body&&req.body.deviceFingerprint);
  if(h&&authAccounts[auth.id]){ authAccounts[auth.id].inviteDeviceHash=h; scheduleSave(); }
  res.json({ok:true}); });
app.post('/invite/first-room',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  const rec=maybeCreditInvite(auth.id,String(req.body&&req.body.roomId||''),
    clientIpFromHeaders(req.headers||{}));
  res.json({ok:true,invite:rec?inviteRecordPublic(rec):null,
    balance:ensureAccount(auth.id).coins}); });
app.get('/admin/invites',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
  const cfg=inviteCfg();
  const list=Object.values(invites).sort((a,b)=>b.createdAt-a.createdAt);
  res.json({ok:true,config:cfg,
    totals:{total:list.length,
      pending:list.filter(r=>r.status==='pending').length,
      credited:list.filter(r=>r.status==='credited').length,
      blocked:list.filter(r=>r.status==='blocked').length,
      paidInviter:list.reduce((s,r)=>s+(r.status==='credited'?(r.inviterCoins||0):0),0),
      paidInvitee:list.reduce((s,r)=>s+(r.status==='credited'?(r.inviteeCoins||0):0),0)},
    invites:list.slice(0,500).map(r=>({...inviteRecordPublic(r),
      inviteeIp:r.inviteeIp||null,
      device:r.inviteeDeviceHash?r.inviteeDeviceHash.slice(0,10):null}))});
});
app.post('/admin/invites/config',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
  const cfg=inviteCfg(); const b=req.body||{};
  if(b.enabled!==undefined)cfg.enabled=b.enabled!==false;
  if(b.inviterCoins!==undefined)cfg.inviterCoins=Math.min(1000000,Math.max(0,Math.floor(Number(b.inviterCoins))||0));
  if(b.inviteeCoins!==undefined)cfg.inviteeCoins=Math.min(1000000,Math.max(0,Math.floor(Number(b.inviteeCoins))||0));
  if(b.maxCreditedPerIpPerDay!==undefined)cfg.maxCreditedPerIpPerDay=Math.min(100,Math.max(0,Math.floor(Number(b.maxCreditedPerIpPerDay))||0));
  if(b.blockSameDevice!==undefined)cfg.blockSameDevice=b.blockSameDevice!==false;
  audit('invite-config',JSON.stringify(cfg)); scheduleSave();
  try{io.emit('content-update',{section:'invites',at:Date.now()});}catch(e){}
  res.json({ok:true,config:cfg}); });

const SOCIAL_TASK_IDS=['tiktok','youtube'];
function socialCfg(){
  if(!socialTasks||typeof socialTasks!=='object')socialTasks={};
  for(const t of SOCIAL_TASK_IDS){
    if(!socialTasks[t]||typeof socialTasks[t]!=='object')socialTasks[t]={};
    const c=socialTasks[t];
    c.url=String(c.url||'').slice(0,500);
    c.enabled=c.enabled!==false;
    c.reward=Math.min(100000,Math.max(0,Math.floor(Number(c.reward==null?100:c.reward))||0));
  }
  return socialTasks;
}
function validSocialUrl(task,url){
  url=String(url||'').trim(); if(!url)return '';
  let u; try{u=new URL(url);}catch(e){return null;}
  if(u.protocol!=='https:')return null;
  const h=u.hostname.toLowerCase();
  const ok=task==='tiktok'?(h==='tiktok.com'||h.endsWith('.tiktok.com'))
    :(h==='youtube.com'||h.endsWith('.youtube.com')||h==='youtu.be');
  return ok?url.slice(0,500):null;
}
function socialClaimOf(userId,task){
  const c=(socialClaims[String(userId)]||{})[task];
  return c?{status:c.status,requestedAt:c.requestedAt||null,reviewedAt:c.reviewedAt||null,reward:c.reward||0}:null;
}
function socialPublic(auth){
  const cfg=socialCfg(); const out={};
  for(const t of SOCIAL_TASK_IDS)out[t]={url:cfg[t].url,enabled:cfg[t].enabled,reward:cfg[t].reward,
    claim:auth?socialClaimOf(auth.id,t):null};
  return out;
}
app.get('/social-tasks',(req,res)=>{ const auth=verifyToken(bearer(req));
  res.json({ok:true,tasks:socialPublic(auth&&auth.id?auth:null)}); });
app.post('/social-tasks/request',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  const task=String(req.body.task||'');
  if(!SOCIAL_TASK_IDS.includes(task))return res.status(400).json({ok:false,error:'مهمة غير صالحة'});
  const cfg=socialCfg()[task];
  if(!cfg.enabled||!cfg.url)return res.status(400).json({ok:false,error:'المهمة مو مفعّلة بعد'});
  socialClaims[String(auth.id)]=socialClaims[String(auth.id)]||{};
  const prev=socialClaims[String(auth.id)][task];
  if(prev&&prev.status==='approved')return res.json({ok:true,duplicate:true,claim:socialClaimOf(auth.id,task)});
  if(prev&&prev.status==='pending')return res.json({ok:true,duplicate:true,claim:socialClaimOf(auth.id,task)});
  socialClaims[String(auth.id)][task]={status:'pending',requestedAt:Date.now(),reviewedAt:null,by:null,reward:cfg.reward};
  audit('social-follow-request',task+' user '+auth.id); scheduleSave();
  res.json({ok:true,claim:socialClaimOf(auth.id,task)}); });
app.get('/admin/social-tasks',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
  const claims=[];
  for(const [uid,byTask] of Object.entries(socialClaims||{}))
    for(const t of SOCIAL_TASK_IDS){ const c=byTask&&byTask[t]; if(!c)continue;
      claims.push({userId:uid,name:(authAccounts[uid]&&authAccounts[uid].name)||(accounts[uid]&&accounts[uid].name)||'',
        task:t,status:c.status,requestedAt:c.requestedAt||null,reviewedAt:c.reviewedAt||null,reward:c.reward||0}); }
  claims.sort((a,b)=>(b.requestedAt||0)-(a.requestedAt||0));
  res.json({ok:true,config:socialCfg(),claims:claims.slice(0,500)}); });
app.post('/admin/social-tasks/config',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
  const cfg=socialCfg();
  for(const t of SOCIAL_TASK_IDS){
    const incoming=req.body[t]; if(!incoming||typeof incoming!=='object')continue;
    if(incoming.url!==undefined){ const v=validSocialUrl(t,incoming.url);
      if(v===null)return res.status(400).json({ok:false,error:'رابط '+(t==='tiktok'?'تيك توك':'يوتيوب')+' لازم يكون https من الموقع الرسمي'});
      cfg[t].url=v; }
    if(incoming.enabled!==undefined)cfg[t].enabled=incoming.enabled!==false;
    if(incoming.reward!==undefined)cfg[t].reward=Math.min(100000,Math.max(0,Math.floor(Number(incoming.reward))||0));
  }
  audit('social-follow-config',JSON.stringify(cfg)); scheduleSave();
  try{io.emit('content-update',{section:'social-tasks',at:Date.now()});}catch(e){}
  res.json({ok:true,config:cfg}); });
app.post('/admin/social-tasks/review',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
  const task=String(req.body.task||''), userId=String(resolveAccountId(String(req.body.userId||'').trim()));
  const decision=String(req.body.decision||'');
  if(!SOCIAL_TASK_IDS.includes(task)||!['approve','reject'].includes(decision))
    return res.status(400).json({ok:false,error:'طلب مراجعة غير صالح'});
  const claim=socialClaims[userId]&&socialClaims[userId][task];
  if(!claim)return res.status(404).json({ok:false,error:'ما في طلب لهالحساب'});
  if(claim.status==='approved')return res.json({ok:true,duplicate:true,claim:socialClaimOf(userId,task),balance:ensureAccount(userId).coins});
  if(decision==='reject'){
    claim.status='rejected'; claim.reviewedAt=Date.now(); claim.by=String(auth.id);
    audit('social-follow-reject',task+' user '+userId); scheduleSave();
    return res.json({ok:true,claim:socialClaimOf(userId,task)}); }
  const reward=Math.max(0,Math.floor(Number(claim.reward==null?socialCfg()[task].reward:claim.reward))||0);
  const acct=ensureAccount(userId);
  const eid='social-follow:'+task+':'+userId;
  let credited=0;
  if(!ledger.some(e=>e.id===eid)){
    acct.coins=(acct.coins||0)+reward; acct.updatedAt=Date.now(); credited=reward;
    pushLedger({id:eid,userId,amount:reward,type:'social-follow',
      note:'مكافأة متابعة '+(task==='tiktok'?'تيك توك':'يوتيوب'),at:Date.now()});
  }
  claim.status='approved'; claim.reviewedAt=Date.now(); claim.by=String(auth.id); claim.reward=reward;
  audit('social-follow-approve',task+' user '+userId+' +'+credited); scheduleSave();
  try{notifyBalance(userId,credited,'social-follow');}catch(e){}
  res.json({ok:true,credited,balance:acct.coins,claim:socialClaimOf(userId,task)}); });

/* يوتيوب الغرف — الإعداد والإذن. التشغيل نفسه عند roomYoutube تحت. */
function youtubeCfg(){
  if(!youtubeConfig||typeof youtubeConfig!=='object')youtubeConfig={};
  youtubeConfig.enabled=youtubeConfig.enabled!==false;
  delete youtubeConfig.requiredLevel; /* HALA_YOUTUBE_NO_LEVEL_GATE_V2 HALA_YOUTUBE_TOAST_FIX_V3: لا رسالة لفل 30 أبداً */
  return youtubeConfig;
}
function ytRoomOwnerId(roomId){ const r=roomRegistry[String(roomId)]; return r?String(r.ownerId||''):''; }
function ytOwnerSupportLevel(roomId){ const oid=ytRoomOwnerId(roomId);
  if(!oid)return 0; try{return levels100Of(oid).support.level;}catch(e){return 0;} }
function ytRoomEligible(roomId){ return youtubeCfg().enabled; } /* HALA_YOUTUBE_OWNER_FIX_V1: بلا حاجز لفل — صاحب الغرفة بيشغّل دائماً */
function ytCanControl(roomId,userId,role){
  /* AUDIT5: any signed-in member can play (owner order), guests cannot control */
  return youtubeCfg().enabled&&!!userId&&role!=='agent';
}
function ytPermissionInfo(roomId,auth){
  const cfg=youtubeCfg(); const oid=ytRoomOwnerId(roomId);
  const isOwner=!!auth&&(auth.role==='owner'||String(auth.id)==='1'||String(auth.id)===oid);
  return {enabled:cfg.enabled,ownerId:oid||null,
    ownerSupportLevel:ytOwnerSupportLevel(roomId),eligible:ytRoomEligible(roomId),
    isOwner,canControl:ytCanControl(roomId,auth?auth.id:null,auth?auth.role:null),
    perms:isOwner?Object.keys(youtubePerms[String(roomId)]||{}):[]};
}
app.get('/youtube/config',(req,res)=>{ const cfg=youtubeCfg();
  res.json({ok:true,enabled:cfg.enabled}); });
app.get('/youtube/permission',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  const roomId=String(req.query.roomId||'').replace(/^hala-room-/,'');
  if(!/^[0-9]{1,10}$/.test(roomId))return res.status(400).json({ok:false,error:'غرفة غير صالحة'});
  res.json({ok:true,...ytPermissionInfo(roomId,auth)}); });
app.post('/youtube/permission',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  const roomId=String(req.body.roomId||'').replace(/^hala-room-/,'');
  const userId=String(resolveAccountId(String(req.body.userId||'').trim()));
  if(!/^[0-9]{1,10}$/.test(roomId)||!userId)return res.status(400).json({ok:false,error:'غرفة أو آيدي غير صالح'});
  const isRoomOwner=String(auth.id)===ytRoomOwnerId(roomId);
  if(auth.role!=='owner'&&String(auth.id)!=='1'&&!isRoomOwner)
    return res.status(403).json({ok:false,error:'بس صاحب الغرفة بيمنح إذن يوتيوب'});
  if(!authAccounts[userId]&&userId!=='1')return res.status(404).json({ok:false,error:'الآيدي مو موجود'});
  youtubePerms[roomId]=youtubePerms[roomId]||{};
  if(req.body.grant===false)delete youtubePerms[roomId][userId];
  else youtubePerms[roomId][userId]={by:String(auth.id),at:Date.now()};
  audit('youtube-permission',roomId+' user '+userId+' '+(req.body.grant===false?'revoke':'grant'));
  scheduleSave();
  try{io.to('hala-room-'+roomId).emit('yt-permission-refresh',{roomId});}catch(e){}
  res.json({ok:true,...ytPermissionInfo(roomId,auth)}); });
app.get('/admin/youtube',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
  res.json({ok:true,config:youtubeCfg(),log:(youtubeLog||[]).slice(-200).reverse()}); });
app.post('/admin/youtube/config',(req,res)=>{ const auth=requireAuth(req,res); if(!auth)return;
  if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
  const cfg=youtubeCfg();
  if(req.body.enabled!==undefined)cfg.enabled=req.body.enabled!==false;
  audit('youtube-config',JSON.stringify(cfg)); scheduleSave();
  try{io.emit('yt-permission-refresh',{});}catch(e){}
  res.json({ok:true,config:cfg}); });
const ADMIN_SECTIONS=['hosts','agencies','plans','games','banner','themes','songs','posts','video','store','levels','ads','languages','plan-history','game-history','reactions','suggested','broadcast','hashtags','bd-regions','bd','redeem','settings','contests'];
app.get('/content/:section',(req,res)=>{const sec=req.params.section;if(!ADMIN_SECTIONS.includes(sec))return res.status(404).json({ok:false});if(['settings','redeem','bd','bd-regions','plan-history','broadcast','game-history'].includes(sec)){const auth=verifyToken(bearer(req));if(!auth||auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});} /* AUDIT5 */ res.json({ok:true,section:sec,items:(adminCollections[sec]||[]).filter(x=>x.enabled!==false)})});
app.get('/admin/collections',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});res.json({ok:true,collections:adminCollections})});
app.post('/admin/collections/:section',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});const sec=req.params.section;if(!ADMIN_SECTIONS.includes(sec))return res.status(404).json({ok:false,error:'unknown section'});const title=String(req.body.title||'').trim().slice(0,120);if(!title)return res.status(400).json({ok:false,error:'title required'});adminCollections[sec]=adminCollections[sec]||[];const id=/^[A-Za-z0-9_-]{1,60}$/.test(String(req.body.id||'').trim())?String(req.body.id).trim():('c'+crypto.randomBytes(6).toString('hex')); /* AUDIT5 */let item=adminCollections[sec].find(x=>x.id===id);const data={id,title,value:String(req.body.value||'').slice(0,1200),url:/^(https:\/\/[^\s"'<>]+|gifts\/[A-Za-z0-9_\-\.\/]+|\.\/[A-Za-z0-9_\-\.\/]+)$/.test(String(req.body.url||'').trim())?String(req.body.url).trim().slice(0,500):'',price:Math.min(1e9,Math.max(0,Math.floor(Number(req.body.price)||0))),enabled:req.body.enabled!==false,updatedAt:Date.now()};if(item)Object.assign(item,data);else{item={...data,createdAt:Date.now()};adminCollections[sec].push(item)}audit('collection-'+sec,title);scheduleSave();try{io.emit('content-update',{section:sec,at:Date.now()});}catch(e){}res.json({ok:true,item,items:adminCollections[sec]})});
app.delete('/admin/collections/:section/:id',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});const sec=req.params.section;if(!ADMIN_SECTIONS.includes(sec))return res.status(404).json({ok:false});adminCollections[sec]=(adminCollections[sec]||[]).filter(x=>x.id!==req.params.id);audit('collection-delete-'+sec,req.params.id);scheduleSave();try{io.emit('content-update',{section:sec,at:Date.now()});}catch(e){}res.json({ok:true,items:adminCollections[sec]})});
function hasPerm(auth,perm){return auth&&auth.role!=='agent'&&((auth.role==='owner'&&String(auth.id)==='1')||(auth.role==='super'&&superAdmins[auth.id]&&Array.isArray(superAdmins[auth.id].perms)&&superAdmins[auth.id].perms.includes(perm)))} /* AUDIT5: member token never carries super perms */ /* AUDIT4 */ /* HALA_BAN_FIX4_V1 */
app.post('/admin/super-admins',(req,res)=>{const auth=requireAuth(req,res);if(!auth||auth.role!=='owner')return res.status(403).json({ok:false});const id=String(req.body.id||'');if(!/^[0-9]{1,12}$/.test(id))return res.status(400).json({ok:false,error:'invalid id'}); /* AUDIT5 */if(!req.body.revoke&&!authAccounts[id])return res.status(404).json({ok:false,error:'account not found'});if(req.body.revoke){delete superAdmins[id]}else{const perms=Array.isArray(req.body.perms)?req.body.perms.filter(x=>['ban','adjust','grant','gifts','reports','rooms','room-id','room-delete','agents','overview'].includes(x)):[];superAdmins[id]={perms,at:Date.now()}}audit('super-admin',id);res.json({ok:true,superAdmins})});
app.get('/admin/super-admins',(req,res)=>{const auth=requireAuth(req,res);if(!auth||auth.role!=='owner')return res.status(403).json({ok:false});res.json({ok:true,superAdmins})});

/* ===== Stage 3 coin games: slots / roulette / blackjack / baccarat =====
   Server-authoritative: RNG (crypto), outcomes and payouts decided here.
   Balance mutation is synchronous check+debit+credit with no await in
   between, so a bet can never overdraw or double-spend on this instance.
   clientRequestId makes retries idempotent (same result, no second debit). */
const CASINO_GAMES=['slots','roulette','royal-roulette','slots777','slots777-fruit','royal-jackpot','blackjack','baccarat','dice-luck','crash','mines','plinko','casino','fairy-wheel','teenpatti','gift-rain','jewels','royal-tower','eagle-race','treasure-auction','gem-memory','king-timing'];
const FOUR_GAMES=['gift-rain','jewels','royal-tower','eagle-race'];
const THREE_GAMES=['treasure-auction','gem-memory','king-timing'];
const SEVEN_GAMES=[...FOUR_GAMES,...THREE_GAMES];
function casinoDefaults(){const g=()=>({enabled:true,minBet:100,maxBet:100000,edge:5});const games={};for(const x of CASINO_GAMES)games[x]=g();
games['gift-rain']={enabled:true,minBet:1000,maxBet:100000,edge:0,winRateMin:35,winRateMax:55,maxWin:3,duration:20,pieces:30};
games['jewels']={enabled:true,minBet:100,maxBet:100000,edge:0,winRateMin:10,winRateMax:25,maxWin:100};
games['royal-tower']={enabled:true,minBet:100,maxBet:100000,edge:0,winRateMin:20,winRateMax:35,maxWin:50,floors:20,doors:3};
games['eagle-race']={enabled:true,minBet:100,maxBet:100000,edge:0,winRateMin:15,winRateMax:30,maxWin:10};
games['treasure-auction']={enabled:true,minBet:100,maxBet:100000,edge:0,winRateMin:20,winRateMax:35,maxWin:5,duration:20};
games['gem-memory']={enabled:true,minBet:100,maxBet:100000,edge:0,winRateMin:20,winRateMax:35,maxWin:50};
games['king-timing']={enabled:true,minBet:100,maxBet:100000,edge:0,winRateMin:15,winRateMax:30,maxWin:10,maxRounds:15};
return{games,fourSpecVersion:2,threeSpecVersion:1};}
function casinoCfg(){if(!casinoConfig||!casinoConfig.games)casinoConfig=casinoDefaults();
 if(casinoConfig.fourSpecVersion!==2){const d=casinoDefaults();for(const g of FOUR_GAMES)casinoConfig.games[g]={...d.games[g],enabled:casinoConfig.games[g]?casinoConfig.games[g].enabled!==false:true};casinoConfig.fourSpecVersion=2;} if(casinoConfig.threeSpecVersion!==1){const d=casinoDefaults();casinoConfig.games=casinoConfig.games||{};for(const g of THREE_GAMES)casinoConfig.games[g]={...d.games[g],enabled:casinoConfig.games[g]?casinoConfig.games[g].enabled!==false:true};casinoConfig.threeSpecVersion=1;}
 for(const g of CASINO_GAMES)casinoConfig.games[g]={...casinoDefaults().games[g],...(casinoConfig.games[g]||{})};return casinoConfig;}
/* HALA_PAUSE_3_GAMES_V1: محمد وافق 2027-01-01 يوقف فوراً سلوتس 777
   وعجلة فيري والجاك بوت الملكي لأن عائدها للاعب فوق 1 بالإعداد الحالي.
   إيقاف مرة وحدة بالإعدادات المحفوظة بس: بلا تغيير أسعار/عوائد، وبلا
   حظر دائم بالكود — محمد بيقدر يرجع يفعّل أي وحدة من اللوحة بعد ما
   يضبط العوائد، وإعادة التشغيل ما بتلغي تفعيله لأن علم الترحيل محفوظ. */
const PAUSE_3_GAMES=['slots777','fairy-wheel','royal-jackpot'];
const PAUSE_3_GAMES_KEY='pause-3-games-20270101';
function runPause3GamesMigration(){
  if(migrations[PAUSE_3_GAMES_KEY]) return;
  const c=casinoCfg(); /* materialise defaults first so missing settings still end up disabled + visible in admin */
  for(const g of PAUSE_3_GAMES) c.games[g].enabled=false;
  migrations[PAUSE_3_GAMES_KEY]={at:Date.now(),games:[...PAUSE_3_GAMES]};
  audit('pause-games',PAUSE_3_GAMES.join(','));
  scheduleSave();
  console.log('Paused 3 games (one-time migration): '+PAUSE_3_GAMES.join(', '));
}
/* AUDIT5: bot-guaranteed minting games paused one-time (sequence/timing/pieces
   are revealed to the client by design of play): gem-memory x50, king-timing
   x10, gift-rain always-profit. Prices/returns untouched; محمد can re-enable
   from admin after a payout redesign. */
const PAUSE_BOT_GAMES=['gem-memory','king-timing','gift-rain'];
const PAUSE_BOT_GAMES_KEY='pause-bot-games-audit5-20270101';
function runPauseBotGamesMigration(){
  if(migrations[PAUSE_BOT_GAMES_KEY]) return;
  const c=casinoCfg();
  for(const g of PAUSE_BOT_GAMES) c.games[g].enabled=false;
  migrations[PAUSE_BOT_GAMES_KEY]={at:Date.now(),games:[...PAUSE_BOT_GAMES]};
  audit('pause-bot-games',PAUSE_BOT_GAMES.join(','));
  scheduleSave();
  console.log('Paused bot-mint games (one-time migration): '+PAUSE_BOT_GAMES.join(', '));
}
function drawWin(cfg){const lo=Math.min(100,Math.max(0,Number(cfg.winRateMin)||0)),hi=Math.min(100,Math.max(lo,Number(cfg.winRateMax)||lo));const rate=lo+(hi-lo)*(crypto.randomInt(10001)/10000);return{rate:Math.round(rate*10)/10,win:crypto.randomInt(10000)<rate*100};}
function casinoPublicCfg(){const c=casinoCfg();const out={};for(const g of CASINO_GAMES)out[g]={...c.games[g],enabled:!!c.games[g].enabled};return out;}
function casinoStats(){ const store=gameStats(); const st={}; for(const g of [...CASINO_GAMES,'chess','ludo','carrom']) st[g]={...emptyGameStat(),...(store.games[g]||{})}; return st; }
function publicGameStats(){ const out={}; for(const [g,x] of Object.entries(casinoStats())) out[g]={plays:x.plays||0,wins:x.wins||0,losses:x.losses||0,draws:x.draws||0,players:x.players||0,lastAt:x.lastAt||null}; return out; } /* AUDIT5 no house money */
function casinoRecord(e){
  gameStats(); // backfill aggregate from the capped log once, before recording
  if(casinoLog.some(x=>x.id===e.id)) return false;
  if(e.clientRequestId&&casinoLog.some(x=>String(x.userId)===String(e.userId)&&x.clientRequestId===e.clientRequestId)) return false;
  casinoLog.push(e); if(casinoLog.length>5000) casinoLog=casinoLog.slice(-5000);
  recordGameStat(e);
  pushLedger({id:e.id+'-bet',userId:e.userId,amount:-e.bet,type:'casino-'+e.game+'-bet',note:e.result,at:e.at,operationId:e.clientRequestId||null});
  if(e.payout>0) pushLedger({id:e.id+'-win',userId:e.userId,amount:e.payout,type:'casino-'+e.game+'-win',note:e.result,at:e.at,operationId:e.clientRequestId||null});
  audit('casino-'+e.game,e.userId+' bet '+e.bet+' payout '+e.payout); return true; }
function casinoDup(userId,reqId){if(!reqId)return null;return casinoLog.find(e=>e.userId===userId&&e.clientRequestId===reqId)||null;}
function casinoValidateBet(auth,game,betRaw){
  if(!CASINO_GAMES.includes(game))return{error:'unknown game'};
  const cfg=casinoCfg().games[game];
  if(!cfg.enabled)return{error:'هاللعبة موقوفة حالياً'};
  if(banned[auth.id]&&(!banned[auth.id].until||banned[auth.id].until>Date.now()))return{error:'حسابك محظور حالياً'};
  const bet=Math.floor(Number(betRaw));
  if(!Number.isFinite(bet)||bet<=0)return{error:'الرهان غير صحيح'};
  if(bet<cfg.minBet)return{error:'الرهان تحت الحد الأدنى '+cfg.minBet.toLocaleString('en-US')};
  if(bet>cfg.maxBet)return{error:'الرهان فوق الحد الأقصى '+cfg.maxBet.toLocaleString('en-US')};
  accounts[auth.id]=accounts[auth.id]||{coins:0,name:authAccounts[auth.id]?authAccounts[auth.id].name:null};
  if((accounts[auth.id].coins||0)<bet)return{error:'رصيدك ما بيكفي لهالرهان'};
  return{bet,cfg};
}
function casinoSettle(auth,game,bet,payout,result,detail,reqId){
  const acct=ensureAccount(auth.id);
  const dup=casinoDup(auth.id,reqId);
  if(dup) return {ok:true,duplicate:true,game:dup.game,bet:dup.bet,payout:dup.payout,net:dup.net,result:dup.result,detail:dup.detail,balance:acct.coins,entryId:dup.id};
  acct.coins=(acct.coins||0)-bet+payout; acct.updatedAt=Date.now(); // single synchronous atomic step
  const entryId=reqId?('CS-'+crypto.createHash('sha256').update(auth.id+':'+game+':'+reqId).digest('hex').slice(0,24)):('CS-'+crypto.randomBytes(8).toString('hex'));
  const entry={id:entryId,userId:String(auth.id),game,bet,payout,net:payout-bet,result,detail,clientRequestId:reqId||null,at:Date.now()};
  casinoRecord(entry);
  notifyBalance(auth.id,entry.net,'casino-'+game); scheduleSave();
  return {ok:true,game,bet,payout,net:entry.net,result,detail,balance:acct.coins,entryId:entry.id};
}
const rnd=n=>crypto.randomInt(n);
/* slots: 3 reels, weighted symbols */
const SLOT_SYMBOLS=[['🍒',30,3],['🍋',25,4],['🍇',18,6],['🔔',12,10],['⭐',8,20],['💎',5,50],['7️⃣',2,100]];
function slotSpin(){const total=SLOT_SYMBOLS.reduce((a,x)=>a+x[1],0);const pick=()=>{let r=rnd(total);for(const x of SLOT_SYMBOLS){if(r<x[1])return x;r-=x[1];}return SLOT_SYMBOLS[0];};return[pick(),pick(),pick()];}
function slotVariant(kind){const tables={slots777:[['7️⃣',18,777],['💎',16,100],['⭐',20,30],['🔔',22,15],['🍒',24,8]],'slots777-fruit':[['🍒',30,5],['🍋',26,8],['🍇',20,15],['🍉',14,30],['7️⃣',10,100]],'royal-jackpot':[['👑',6,500],['💎',14,80],['⭐',22,25],['🪙',28,10],['🍒',30,5]]};const t=tables[kind];const total=t.reduce((a,x)=>a+x[1],0);const pick=()=>{let r=rnd(total);for(const x of t){if(r<x[1])return x;r-=x[1];}return t[0];};return[pick(),pick(),pick()];}
function teenRank(hand){const vals=hand.map(c=>c.rank==='A'?14:['K','Q','J'].includes(c.rank)?['J','Q','K'].indexOf(c.rank)+11:Number(c.rank)).sort((a,b)=>b-a);const flush=hand.every(c=>c.suit===hand[0].suit);const straight=vals[0]-vals[2]===2&&new Set(vals).size===3||JSON.stringify(vals)==='[14,3,2]';let cat=0;if(vals[0]===vals[2])cat=5;else if(straight&&flush)cat=4;else if(straight)cat=3;else if(flush)cat=2;else if(vals[0]===vals[1]||vals[1]===vals[2])cat=1;return{cat,vals,score:cat*1000000+vals[0]*10000+vals[1]*100+vals[2],label:['ورقة عالية','زوج','فلاش','ستريت','ستريت فلاش','ثلاثية'][cat]};}
/* roulette: european 0-36 */
const ROULETTE_RED=new Set([1,3,5,7,9,11,13,15,17,19,21,23,25,27,29,31,33,35]); /* sequential wheel: odd red, even black, 0 green */
/* cards */
function newDeck(){const suits=['♠','♥','♦','♣'],ranks=['A','2','3','4','5','6','7','8','9','10','J','Q','K'];const d=[];for(const s of suits)for(const r of ranks)d.push({rank:r,suit:s});for(let i=d.length-1;i>0;i--){const j=rnd(i+1);[d[i],d[j]]=[d[j],d[i]];}return d;}
function bjValue(hand){let v=0,aces=0;for(const c of hand){if(c.rank==='A'){v+=11;aces++;}else if(['K','Q','J'].includes(c.rank))v+=10;else v+=Number(c.rank);}while(v>21&&aces){v-=10;aces--;}return v;}
function bacValue(hand){return hand.reduce((a,c)=>a+(c.rank==='A'?1:['K','Q','J','10'].includes(c.rank)?0:Number(c.rank)),0)%10;}
function bjPublic(sess){if(!sess)return null;const done=sess.status==='done';return{status:sess.status,bet:sess.bet,player:sess.player,dealer:done?sess.dealer:[sess.dealer[0],{rank:'?',suit:'?'}],playerValue:bjValue(sess.player),dealerValue:done?bjValue(sess.dealer):bjValue([sess.dealer[0]]),canDouble:sess.status==='playing'&&sess.player.length===2};}

app.get('/casino/config',(req,res)=>{res.json({ok:true,games:casinoPublicCfg()});});
app.get('/casino/history',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;res.json({ok:true,entries:casinoLog.filter(e=>e.userId===auth.id).slice(-100).reverse(),balance:(accounts[auth.id]||{}).coins||0});});
app.post('/casino/play',(req,res)=>{
  const auth=requireAuth(req,res);if(!auth)return;
  const game=String(req.body.game||'');const choice=String(req.body.choice||'');const reqId=String(req.body.clientRequestId||'').slice(0,80)||null;
  const dup=casinoDup(auth.id,reqId);
  if(dup)return res.json({ok:true,duplicate:true,game:dup.game,bet:dup.bet,payout:dup.payout,net:dup.net,result:dup.result,detail:dup.detail,balance:(accounts[auth.id]||{}).coins||0,entryId:dup.id});
  if(game==='mines'||game==='gift-rain'||game==='royal-tower'||THREE_GAMES.includes(game))return res.status(400).json({ok:false,error:'session required'});
  const v=casinoValidateBet(auth,game,req.body.bet);
  if(v.error)return res.status(400).json({ok:false,error:v.error,balance:ensureAccount(auth.id).coins});
  const{bet,cfg}=v;const edgeMul=1-Math.min(50,Math.max(0,Number(cfg.edge)||0))/100;
  let payout=0,result='',detail={};
  if(game==='slots'){
    const reels=slotSpin();detail={reels:reels.map(r=>r[0])};
    if(reels[0][0]===reels[1][0]&&reels[1][0]===reels[2][0]){payout=Math.floor(bet*reels[0][2]*edgeMul);result='ثلاثة '+reels[0][0]+' ×'+reels[0][2];}
    else if(reels[0][0]===reels[1][0]||reels[1][0]===reels[2][0]||reels[0][0]===reels[2][0]){payout=Math.floor(bet*1.5*edgeMul);result='زوج متطابق';}
    else result='لا تطابق';
  }else if(game==='roulette'){
    const choice=String(req.body.choice||'red');
    const num=rnd(37);const color=num===0?'green':ROULETTE_RED.has(num)?'red':'black';
    detail={number:num,color,choice};
    let mult=0;
    if(choice==='red'||choice==='black')mult=color===choice?2:0;
    else if(choice==='green')mult=num===0?14:0;
    else if(choice==='even')mult=num!==0&&num%2===0?2:0;
    else if(choice==='odd')mult=num%2===1?2:0;
    else if(choice.startsWith('dozen')){const d=Number(choice.slice(5));mult=num>=1&&Math.ceil(num/12)===d?3:0;}
    else if(choice.startsWith('num:')){const n=Number(choice.slice(4));if(!Number.isInteger(n)||n<0||n>36)return res.status(400).json({ok:false,error:'invalid number'});mult=num===n?36:0;}
    else return res.status(400).json({ok:false,error:'invalid choice'});
    payout=mult?Math.floor(bet*mult*edgeMul):0;
    result='وقفت على '+num+' ('+(color==='red'?'أحمر':color==='black'?'أسود':'أخضر')+')';
  }else if(game==='baccarat'){
    const choice=String(req.body.choice||'player');
    if(!['player','banker','tie'].includes(choice))return res.status(400).json({ok:false,error:'invalid choice'});
    const deck=newDeck();const player=[deck.pop(),deck.pop()],banker=[deck.pop(),deck.pop()];
    let pv=bacValue(player),bv=bacValue(banker);
    if(pv<8&&bv<8){
      let pThird=null;
      if(pv<=5){pThird=deck.pop();player.push(pThird);pv=bacValue(player);}
      const p3=pThird?(pThird.rank==='A'?1:['K','Q','J','10'].includes(pThird.rank)?0:Number(pThird.rank)):null;
      let bankerDraw=false;
      if(pThird===null)bankerDraw=bv<=5;
      else if(bv<=2)bankerDraw=true;
      else if(bv===3)bankerDraw=p3!==8;
      else if(bv===4)bankerDraw=p3>=2&&p3<=7;
      else if(bv===5)bankerDraw=p3>=4&&p3<=7;
      else if(bv===6)bankerDraw=p3===6||p3===7;
      if(bankerDraw){banker.push(deck.pop());bv=bacValue(banker);}
    }
    const winner=pv>bv?'player':bv>pv?'banker':'tie';
    detail={player,banker,playerValue:pv,bankerValue:bv,winner,choice};
    if(choice===winner)payout=Math.floor(bet*(winner==='tie'?9:winner==='banker'?1.95:2)*edgeMul);
    else if(winner==='tie')payout=bet; // push on player/banker bets
    result=(winner==='tie'?'تعادل':winner==='player'?'فاز اللاعب':'فاز البنكر')+' '+pv+'-'+bv;
  }else if(['royal-roulette','slots777','slots777-fruit','royal-jackpot','dice-luck','crash','mines','plinko','casino','fairy-wheel','teenpatti'].includes(game)){
    if(game==='royal-roulette'){
      const ch=choice||'red';const num=rnd(37);const color=num===0?'green':ROULETTE_RED.has(num)?'red':'black';detail={number:num,color,choice:ch,visual:(color==='red'?'🔴':color==='black'?'⚫':'🟢')+' '+num};
      let mult=0;if(ch==='red'||ch==='black')mult=color===ch?2:0;else if(ch==='green')mult=num===0?14:0;else if(ch==='even')mult=num!==0&&num%2===0?2:0;else if(ch==='odd')mult=num%2===1?2:0;else if(ch.startsWith('dozen'))mult=num>=1&&Math.ceil(num/12)===Number(ch.slice(5))?3:0;else if(ch.startsWith('num:')){const n=Number(ch.slice(4));if(!Number.isInteger(n)||n<0||n>36)return res.status(400).json({ok:false,error:'invalid number'});mult=num===n?36:0;}else return res.status(400).json({ok:false,error:'invalid choice'});
      payout=mult?Math.floor(bet*mult*edgeMul):0;result='وقفت على '+num+' ('+(color==='red'?'أحمر':color==='black'?'أسود':'أخضر')+')';
    }else if(game==='slots777'||game==='slots777-fruit'||game==='royal-jackpot'){
      const reels=slotVariant(game);detail={reels:reels.map(r=>r[0]),visual:reels.map(r=>r[0]).join(' ')};
      if(reels[0][0]===reels[1][0]&&reels[1][0]===reels[2][0]){payout=Math.floor(bet*reels[0][2]*edgeMul);result='ثلاثة '+reels[0][0]+' ×'+reels[0][2]+(game==='royal-jackpot'?' 👑 جاك بوت!':'');}
      else if(reels[0][0]===reels[1][0]||reels[1][0]===reels[2][0]||reels[0][0]===reels[2][0]){payout=Math.floor(bet*1.5*edgeMul);result='زوج متطابق ×1.5';}
      else result='لا تطابق';
    }else if(game==='dice-luck'){
      const d1=1+rnd(6),d2=1+rnd(6),sum=d1+d2;detail={dice:[d1,d2],sum,visual:'🎲 '+d1+' + '+d2+' = '+sum};
      const mult=sum===12?6:sum>=9?2:sum>=7?1:0;payout=mult?Math.floor(bet*mult*edgeMul):0;result='مجموع النرد '+sum+(mult?' ×'+mult:'');
    }else if(game==='crash'){
      const target=[1.5,2,3,5,10].includes(Number(choice))?Number(choice):2;
      const crashAt=Math.max(1,Math.floor((0.95/(1-(rnd(10000)/10000)))*100)/100);const shown=Math.min(crashAt,50);
      detail={crashAt:shown,target,visual:'🚀 انفجر عند ×'+shown.toFixed(2)};
      if(crashAt>=target){payout=Math.floor(bet*target*edgeMul);result='سحبت عند ×'+target+' قبل الانفجار ×'+shown.toFixed(2);}else result='انفجر الصاروخ عند ×'+shown.toFixed(2)+' قبل ×'+target;
    }else if(game==='mines'){
      const pickTile=/^\d+$/.test(choice)?Math.min(24,Number(choice)):12;const mines=new Set();while(mines.size<5)mines.add(rnd(25));
      const hit=mines.has(pickTile);detail={pick:pickTile,mines:[...mines],hit,visual:hit?'💣 بووم! لغّم':'💎 كنز آمن'};
      if(!hit){payout=Math.floor(bet*1.2*edgeMul);result='خانة آمنة، لقيت كنز ×1.2';}else result='ضربت لغم 💣';
    }else if(game==='plinko'){
      const mults=[10,3,1.5,0.5,0.2,0.5,1.5,3,10];let slot=0;for(let i=0;i<8;i++)if(rnd(2))slot++;
      detail={slot,mult:mults[slot],visual:'🔵 نزلت بخانة ×'+mults[slot]};
      payout=Math.floor(bet*mults[slot]*edgeMul);result='بلينكو ×'+mults[slot];
    }else if(game==='casino'){
      const deck=newDeck();const mine=deck.pop(),dealer=deck.pop();const val=c=>c.rank==='A'?14:['K','Q','J'].includes(c.rank)?['J','Q','K'].indexOf(c.rank)+11:Number(c.rank);
      detail={player:[mine],dealer:[dealer],visual:mine.rank+mine.suit+' ضد '+dealer.rank+dealer.suit};
      if(val(mine)>val(dealer)){payout=Math.floor(bet*(val(mine)===14?3:2)*edgeMul);result='ورقتك أعلى 🎉';}else if(val(mine)===val(dealer)){payout=bet;result='تعادل، رجع رهانك';}else result='ورقة الديار أعلى';
    }else if(game==='fairy-wheel'){
      const segs=[0,0,0,0,0,1,1,2,3,5,10,0];const idx=rnd(segs.length);const mult=segs[idx];
      detail={segment:idx,mult,visual:'🧚🎡 وقفت على ×'+mult};payout=mult?Math.floor(bet*mult*edgeMul):0;result='عجلة فيري ×'+mult;
    }else if(game==='teenpatti'){
      const deck=newDeck();const player=[deck.pop(),deck.pop(),deck.pop()],dealer=[deck.pop(),deck.pop(),deck.pop()];
      const pr=teenRank(player),dr=teenRank(dealer);detail={player,dealer,playerLabel:pr.label,dealerLabel:dr.label,visual:player.map(c=>c.rank+c.suit).join(' ')+' ضد '+dealer.map(c=>c.rank+c.suit).join(' ')};
      if(pr.score>dr.score){const mult=[2,3,4,6,8,10][pr.cat];payout=Math.floor(bet*mult*edgeMul);result='فزت بـ'+pr.label+' ×'+mult+' 🎉';}else if(pr.score===dr.score){payout=bet;result='تعادل، رجع رهانك';}else result='الديار فاز بـ'+dr.label;
    }
  }else if(game==='jewels'||game==='eagle-race'){
    const drawn=drawWin(cfg),forceWin=drawn.win;
    const capPay=Math.floor(bet*(Number(cfg.maxWin)||100));
    if(game==='jewels'){
      const PAY={diamond:50,red:15,green:10,purple:8,blue:5,A:4,K:3,Q:2,J:1};
      const W=[['J',24],['Q',21],['K',18],['A',15],['blue',9],['purple',6],['green',4],['red',2],['diamond',1],['wild',2]];
      const tot=W.reduce((a,x)=>a+x[1],0);
      const pickSym=()=>{let r=rnd(tot);for(const x of W){if(r<x[1])return x[0];r-=x[1];}return 'J';};
      const LINES=[[0,1,2],[3,4,5],[6,7,8],[0,3,6],[1,4,7],[2,5,8],[0,4,8],[2,4,6]];
      const evalGrid=grid=>{const lines=[];for(const cells of LINES){const syms=cells.map(i=>grid[i]);const non=syms.filter(x=>x!=='wild');const sym=non.length?non[0]:'diamond';if(syms.every(x=>x===sym||x==='wild'))lines.push({cells,symbol:sym,pay:PAY[sym]});}return lines;};
      let grid=null,lines=[];
      for(let t=0;t<1200;t++){grid=Array.from({length:9},pickSym);lines=evalGrid(grid);if(forceWin?lines.length>0:lines.length===0)break;}
      if(forceWin&&!lines.length){const sym=['J','Q','K','A','blue'][rnd(5)];grid[0]=sym;grid[1]='wild';grid[2]=sym;lines=evalGrid(grid);}
      if(!forceWin&&lines.length){grid=['J','Q','K','A','blue','green','purple','red','J'];lines=evalGrid(grid);}
      const multRoll=rnd(100);const multiplier=multRoll<75?1:multRoll<95?2:10;
      const lineTotal=lines.reduce((a,l)=>a+l.pay,0);
      payout=Math.min(capPay,Math.floor(bet*lineTotal*multiplier));
      detail={grid,lines,multiplier,multipliers:[1,2,10],paytable:PAY,winRate:drawn.rate,visual:grid.join(' ')};
      result=lines.length?('فزت بـ'+lines.length+' خط ×'+multiplier+' 💎'):'بلا خط فوز';
    }else{
      const EAGLES=[{name:'النسر الذهبي',trait:'نسرك ★',color:'#f6c453',emoji:'🦅'},{name:'نسر البنفسج',trait:'سيد الغيوم',color:'#a855f7',emoji:'🦅'},{name:'النسر الوردي',trait:'رشيق الريح',color:'#f43f5e',emoji:'🦅'},{name:'نسر الليل',trait:'صامت وخاطف',color:'#818cf8',emoji:'🦅'},{name:'النسر الفيروزي',trait:'نور السماء',color:'#2dd4bf',emoji:'🦅'}];
      const TYPES={winner:{label:'الفائز',mult:4},top2:{label:'ضمن أول اثنين',mult:2},top3:{label:'ضمن أول ثلاثة',mult:1.5},exact:{label:'الترتيب الدقيق',mult:10}};
      let pick=0,betType='winner',second=1;
      try{const c=JSON.parse(choice);pick=Number(c.pick);betType=String(c.type||'winner');second=Number(c.second);}catch(e){pick=Number(choice);}
      if(!Number.isInteger(pick)||pick<0||pick>4)pick=0;
      if(!TYPES[betType])betType='winner';
      if(!Number.isInteger(second)||second<0||second>4||second===pick)second=(pick+1)%5;
      const shuffle=a=>{a=a.slice();for(let i=a.length-1;i>0;i--){const j=rnd(i+1);[a[i],a[j]]=[a[j],a[i]];}return a;};
      const others=shuffle([0,1,2,3,4].filter(i=>i!==pick));
      let order;
      if(forceWin){
        if(betType==='winner')order=[pick,...others];
        else if(betType==='exact')order=[pick,second,...shuffle([0,1,2,3,4].filter(i=>i!==pick&&i!==second))];
        else if(betType==='top2'){const pos=rnd(100)<45?0:1;order=others.slice();order.splice(pos,0,pick);}
        else{const r=rnd(100),pos=r<25?0:r<60?1:2;order=others.slice();order.splice(pos,0,pick);}
      }else{
        if(betType==='winner')order=[others[0],pick,...others.slice(1)];
        else if(betType==='exact'){order=shuffle([0,1,2,3,4]);if(order[0]===pick&&order[1]===second)[order[1],order[2]]=[order[2],order[1]];}
        else if(betType==='top2')order=[...others.slice(0,2),pick,...others.slice(2)];
        else order=[...others.slice(0,3),pick,others[3]];
      }
      const winner=order[0],pickPosition=order.indexOf(pick)+1;
      const won=betType==='winner'?pickPosition===1:betType==='top2'?pickPosition<=2:betType==='top3'?pickPosition<=3:(order[0]===pick&&order[1]===second);
      const mult=TYPES[betType].mult;
      if(won)payout=Math.min(capPay,Math.floor(bet*mult));
      detail={pick,second,betType,betTypeLabel:TYPES[betType].label,multiplier:mult,winner,order,pickPosition,eagles:EAGLES,winRate:drawn.rate,visual:'🦅 فاز '+EAGLES[winner].name};
      result=won?('تحقق «'+TYPES[betType].label+'» ×'+mult+' 🏆'):('فاز '+EAGLES[winner].name+'، و'+EAGLES[pick].name+' بالمركز '+pickPosition);
    }
  }else if(game==='blackjack'){
    const existing=casinoSessions[auth.id];
    if(existing&&existing.status==='playing'&&reqId&&existing.reqId===reqId)return res.json({ok:true,duplicate:true,game,bet:existing.bet,balance:accounts[auth.id].coins,hand:bjPublic(existing)});
    if(existing&&existing.status==='playing')return res.status(409).json({ok:false,error:'blackjack hand in progress',hand:bjPublic(existing)});
    const deck=newDeck();
    const sess={bet,deck,player:[deck.pop(),deck.pop()],dealer:[deck.pop(),deck.pop()],status:'playing',reqId,at:Date.now()};
    casinoSessions[auth.id]=sess;
    accounts[auth.id].coins-=bet; // escrow the stake atomically
    notifyBalance(auth.id,-bet,'casino-blackjack-bet');
    const pv=bjValue(sess.player),dv=bjValue(sess.dealer);
    if(pv===21||dv===21){
      sess.status='done';
      let pay=0,res2='';
      if(pv===21&&dv===21){pay=bet;res2='تعادل بلاك جاك';}
      else if(pv===21){pay=bet+Math.floor(bet*1.5*edgeMul);res2='بلاك جاك! 🎉';}
      else res2='بلاك جاك للديار';
      accounts[auth.id].coins+=bet; // un-escrow, settle below records bet+payout
      const out=casinoSettle(auth,game,bet,pay,res2,{hand:bjPublic(sess)},reqId);
      return res.json(out);
    }
    return res.json({ok:true,game,bet,balance:accounts[auth.id].coins,hand:bjPublic(sess)});
  }
  return res.json(casinoSettle(auth,game,bet,payout,result,detail,reqId));
});

/* mines: server-authoritative session (5 mines, sequential reveals, cashout) */
function minesMult(gems,edge){ if(gems<=0)return 1; let prob=1; for(let i=0;i<gems;i++)prob*=(20-i)/(25-i); const e=1-Math.min(50,Math.max(0,Number(edge)||0))/100; return Math.floor((e/prob)*100)/100; }
function minesPublic(sess){ if(!sess)return null; const done=sess.status==='done'; const gems=sess.revealed.length;
  return {status:sess.status,bet:sess.bet,minesCount:5,revealed:sess.revealed.slice(),gems,
    multiplier:minesMult(gems,sess.edge),nextMultiplier:gems<20?minesMult(gems+1,sess.edge):null,
    cashout:gems>0?Math.floor(sess.bet*minesMult(gems,sess.edge)):0,
    mines:done?sess.mines.slice():null,hitTile:sess.hitTile==null?null:sess.hitTile,
    outcome:sess.outcome||null,payout:sess.payout==null?null:sess.payout}; }
function minesSettle(auth,sess,payout,result){
  sess.status='done'; sess.payout=payout; sess.outcome=payout>0?'cashout':'mine';
  accounts[auth.id].coins+=sess.bet; // un-escrow; settle records bet+payout atomically
  const detail={mines:sess.mines.slice(),revealed:sess.revealed.slice(),gems:sess.revealed.length,hitTile:sess.hitTile==null?null:sess.hitTile,multiplier:minesMult(sess.revealed.length,sess.edge),visual:payout>0?'💎 سحبت':'💣 بووم! لغّم'};
  const out=casinoSettle(auth,'mines',sess.bet,payout,result,detail,sess.reqId);
  out.session=minesPublic(sess); return out; }
app.get('/casino/mines/state',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;res.json({ok:true,session:minesPublic(minesSessions[auth.id]),balance:(accounts[auth.id]||{}).coins||0});});
app.post('/casino/mines/start',(req,res)=>{
  const auth=requireAuth(req,res);if(!auth)return;
  const reqId=String(req.body.clientRequestId||'').slice(0,80)||null;
  const existing=minesSessions[auth.id];
  if(existing&&existing.status==='playing'){
    if(reqId&&existing.reqId===reqId)return res.json({ok:true,duplicate:true,balance:accounts[auth.id].coins,session:minesPublic(existing)});
    return res.status(409).json({ok:false,error:'mines round in progress',session:minesPublic(existing)}); }
  const dup=casinoDup(auth.id,reqId);
  if(dup&&dup.game==='mines')return res.json({ok:true,duplicate:true,balance:(accounts[auth.id]||{}).coins||0,session:minesPublic(existing)});
  const v=casinoValidateBet(auth,'mines',req.body.bet);
  if(v.error)return res.status(400).json({ok:false,error:v.error,balance:ensureAccount(auth.id).coins});
  const mines=new Set(); while(mines.size<5)mines.add(rnd(25));
  const sess={bet:v.bet,mines:[...mines],revealed:[],status:'playing',edge:v.cfg.edge,reqId,hitTile:null,outcome:null,payout:null,at:Date.now()};
  minesSessions[auth.id]=sess;
  accounts[auth.id].coins-=v.bet; // escrow stake atomically (sync, no await)
  notifyBalance(auth.id,-v.bet,'casino-mines-bet');
  scheduleSave();
  res.json({ok:true,balance:accounts[auth.id].coins,session:minesPublic(sess)});});
app.post('/casino/mines/reveal',(req,res)=>{
  const auth=requireAuth(req,res);if(!auth)return;
  const sess=minesSessions[auth.id];
  if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'no active mines round',session:minesPublic(sess)});
  const tile=Number(req.body.tile);
  if(!Number.isInteger(tile)||tile<0||tile>24)return res.status(400).json({ok:false,error:'invalid tile'});
  if(sess.revealed.includes(tile))return res.json({ok:true,duplicate:true,balance:accounts[auth.id].coins,session:minesPublic(sess)});
  if(sess.mines.includes(tile)){ sess.hitTile=tile;
    return res.json(minesSettle(auth,sess,0,'ضربت لغم 💣 بعد '+sess.revealed.length+' جوهرة')); }
  sess.revealed.push(tile); scheduleSave();
  if(sess.revealed.length>=20){ const pay=Math.floor(sess.bet*minesMult(20,sess.edge));
    return res.json(minesSettle(auth,sess,pay,'كشفت كل الجواهر 💎 ×'+minesMult(20,sess.edge))); }
  res.json({ok:true,balance:accounts[auth.id].coins,session:minesPublic(sess)});});
app.post('/casino/mines/cashout',(req,res)=>{
  const auth=requireAuth(req,res);if(!auth)return;
  const sess=minesSessions[auth.id];
  if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'no active mines round',session:minesPublic(sess)});
  if(sess.revealed.length<1)return res.status(400).json({ok:false,error:'reveal a gem first',session:minesPublic(sess)});
  const mult=minesMult(sess.revealed.length,sess.edge);
  const pay=Math.floor(sess.bet*mult);
  res.json(minesSettle(auth,sess,pay,'سحبت بعد '+sess.revealed.length+' جوهرة 💎 ×'+mult));});
app.get('/casino/blackjack/state',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;res.json({ok:true,hand:bjPublic(casinoSessions[auth.id]),balance:(accounts[auth.id]||{}).coins||0});});
app.post('/casino/blackjack/action',(req,res)=>{
  const auth=requireAuth(req,res);if(!auth)return;
  const sess=casinoSessions[auth.id];
  if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'no active hand'});
  const action=String(req.body.action||'');
  const cfg=casinoCfg().games.blackjack;const edgeMul=1-Math.min(50,Math.max(0,Number(cfg.edge)||0))/100;
  if(action==='hit'||action==='double'){
    if(action==='double'){
      if(sess.player.length!==2)return res.status(400).json({ok:false,error:'double only on first two cards'});
      if((accounts[auth.id].coins||0)<sess.bet)return res.status(400).json({ok:false,error:'insufficient balance to double'});
      accounts[auth.id].coins-=sess.bet;sess.bet*=2;sess.doubled=true;
      sess.player.push(sess.deck.pop());
    }else sess.player.push(sess.deck.pop());
    const pv=bjValue(sess.player);
    if(pv>21){
      sess.status='done';accounts[auth.id].coins+=sess.bet;
      return res.json(casinoSettle(auth,'blackjack',sess.bet,0,'تجاوزت 21 ('+pv+')',{hand:bjPublic(sess)},sess.reqId));
    }
    if(action==='hit')return res.json({ok:true,balance:accounts[auth.id].coins,hand:bjPublic(sess)});
    // double falls through to stand
  }else if(action!=='stand')return res.status(400).json({ok:false,error:'invalid action'});
  while(bjValue(sess.dealer)<17)sess.dealer.push(sess.deck.pop());
  sess.status='done';
  const pv=bjValue(sess.player),dv=bjValue(sess.dealer);
  let pay=0,res2='';
  if(dv>21){pay=sess.bet+Math.floor(sess.bet*edgeMul);res2='الديار تجاوز 21، فزت 🎉';}
  else if(pv>dv){pay=sess.bet+Math.floor(sess.bet*edgeMul);res2='فزت '+pv+' مقابل '+dv+' 🎉';}
  else if(pv===dv){pay=sess.bet;res2='تعادل '+pv;}
  else res2='خسرت '+pv+' مقابل '+dv;
  accounts[auth.id].coins+=sess.bet;
  return res.json(casinoSettle(auth,'blackjack',sess.bet,pay,res2,{hand:bjPublic(sess)},sess.reqId));
});

/* ===== Four games sessions: gift rain + royal tower ===== */
function rainCap(sess){return Math.floor(sess.bet*(Number(sess.maxWin)||((Number(sess.maxRecovery)||65)/100)));}
function rainPublic(sess){if(!sess)return null;const cap=rainCap(sess);
 return{status:sess.status,bet:sess.bet,duration:sess.duration,maxWin:Number(sess.maxWin)||null,cap,
 collected:Math.min(cap,sess.collected),count:sess.tapped.filter(id=>{const pc=sess.pieces.find(x=>x.id===id);return pc&&pc.type!=='bomb';}).length,
 bombs:sess.bombs||0,startedAt:sess.startedAt,endsAt:sess.startedAt+sess.duration*1000,
 pieces:sess.pieces.map(x=>({id:x.id,type:x.type,name:x.name||null,emoji:x.emoji,value:x.value,pct:x.pct||null,delay:x.delay,x:x.x,fall:x.fall,tapped:sess.tapped.includes(x.id)})),
 tapped:sess.tapped.slice(),payout:sess.payout==null?null:sess.payout};}
function rainSettle(auth,sess){if(sess.status==='done')return{ok:true,balance:(accounts[auth.id]||{}).coins||0,session:rainPublic(sess)};
 sess.status='done';const cap=rainCap(sess);const pay=Math.min(cap,sess.collected);sess.payout=pay;
 accounts[auth.id].coins+=sess.bet;
 const out=casinoSettle(auth,'gift-rain',sess.bet,pay,'جمعت '+pay+' من مطر الهدايا 🎁',{collected:pay,pieces:rainPublic(sess).count,visual:'🎁 '+pay},sess.reqId);
 out.session=rainPublic(sess);return out;}
app.get('/casino/gift-rain/state',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;let sess=giftRainSessions[auth.id];
 if(sess&&sess.status==='playing'&&Date.now()>sess.startedAt+sess.duration*1000+2000)return res.json(rainSettle(auth,sess));
 res.json({ok:true,session:rainPublic(sess),balance:(accounts[auth.id]||{}).coins||0});});
app.post('/casino/gift-rain/start',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 const reqId=String(req.body.clientRequestId||'').slice(0,80)||null;let ex=giftRainSessions[auth.id];
 if(ex&&ex.status==='playing'&&Date.now()>ex.startedAt+ex.duration*1000+2000){rainSettle(auth,ex);ex=giftRainSessions[auth.id];}
 if(ex&&ex.status==='playing'){if(reqId&&ex.reqId===reqId)return res.json({ok:true,duplicate:true,balance:accounts[auth.id].coins,session:rainPublic(ex)});
  return res.status(409).json({ok:false,error:'عندك جولة مطر هدايا شغالة، كمّلها أول',session:rainPublic(ex)});}
 const v=casinoValidateBet(auth,'gift-rain',req.body.bet);if(v.error)return res.status(400).json({ok:false,error:v.error,balance:ensureAccount(auth.id).coins});
 const cfg=v.cfg,duration=20,drawn=drawWin(cfg),scale=drawn.win?1.5:0.5;
 const TYPES=[['small-coin','عملة ذهبية صغيرة','✦',14,3],['big-coin','عملة ذهبية كبيرة','★',9,6],['gift','هدية','🎁',5,10],['diamond','ماسة','◆',1,20],['crown','تاج','♛',1,35]];
 const bag=[];for(const t of TYPES)for(let i=0;i<t[3];i++)bag.push(t);
 for(let i=bag.length-1;i>0;i--){const j=rnd(i+1);[bag[i],bag[j]]=[bag[j],bag[i]];}
 const pieces=bag.map((t,i)=>{const pct=Math.round(t[4]*scale*10)/10;
  return{id:i,type:t[0],name:t[1],emoji:t[2],pct,value:Math.max(1,Math.floor(v.bet*pct/100)),
   delay:Math.floor(i*(duration*1000/30)+rnd(350)),x:4+rnd(88),
   fall:drawn.win?3600+rnd(1600):2200+rnd(1000)};});
 const sess={version:2,bet:v.bet,pieces,tapped:[],collected:0,bombs:0,status:'playing',duration,maxWin:Number(cfg.maxWin)||3,winRate:drawn.rate,lucky:drawn.win,reqId,startedAt:Date.now(),payout:null};
 giftRainSessions[auth.id]=sess;accounts[auth.id].coins-=v.bet;notifyBalance(auth.id,-v.bet,'casino-gift-rain-bet');scheduleSave();
 res.json({ok:true,balance:accounts[auth.id].coins,session:rainPublic(sess)});});
app.post('/casino/gift-rain/tap',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;const sess=giftRainSessions[auth.id];
 if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'ما في جولة مطر هدايا شغالة',session:rainPublic(sess)});
 const now=Date.now();if(now>sess.startedAt+sess.duration*1000+500)return res.json(rainSettle(auth,sess));
 const piece=sess.pieces.find(x=>x.id===Number(req.body.pieceId));
 if(!piece)return res.status(400).json({ok:false,error:'قطعة غير صحيحة'});
 if(sess.tapped.includes(piece.id))return res.json({ok:true,duplicate:true,balance:accounts[auth.id].coins,session:rainPublic(sess)});
 const spawn=sess.startedAt+piece.delay;
 if(now<spawn-400||now>spawn+piece.fall+700)return res.status(400).json({ok:false,error:'القطعة مو بمتناول الضغط هلأ',session:rainPublic(sess)});
 sess.tapped.push(piece.id);let gained=0;
 if(piece.type==='bomb'){sess.bombs=(sess.bombs||0)+1;const cut=Math.floor(sess.collected*20/100);sess.collected=Math.max(0,sess.collected-cut);gained=-cut;}
 else{const cap=rainCap(sess);gained=Math.min(piece.value,Math.max(0,cap-sess.collected));sess.collected+=gained;}
 scheduleSave();res.json({ok:true,gained,bomb:piece.type==='bomb',balance:accounts[auth.id].coins,session:rainPublic(sess)});});
app.post('/casino/gift-rain/finish',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;const sess=giftRainSessions[auth.id];
 if(!sess)return res.status(400).json({ok:false,error:'ما في جولة مطر هدايا'});
 if(sess.status==='playing'&&Date.now()<sess.startedAt+sess.duration*1000-500)return res.status(400).json({ok:false,error:'الجولة لسا ما خلصت',session:rainPublic(sess)});
 res.json(rainSettle(auth,sess));});

const TOWER_FLOORS=[{name:'مدخل القصر',emoji:'🚪',mult:1.2},{name:'بهو الورد',emoji:'🌹',mult:1.5},{name:'درج المرايا',emoji:'🪞',mult:1.9},{name:'شرفة الياسمين',emoji:'🌼',mult:2.4},{name:'قاعة الشموع',emoji:'🕯️',mult:3},{name:'ممر النجوم',emoji:'⭐',mult:3.8},{name:'حديقة معلقة',emoji:'🌿',mult:4.8},{name:'برج الحمام',emoji:'🕊️',mult:6},{name:'قاعة العرش',emoji:'👑',mult:7.5},{name:'شرفة القمر',emoji:'🌙',mult:9.5},{name:'خزنة الجواهر',emoji:'💎',mult:12},{name:'مرصد السماء',emoji:'🔭',mult:15},{name:'جناح الملكة',emoji:'👸',mult:19},{name:'قاعة التيجان',emoji:'👑',mult:24},{name:'سلم الغيوم',emoji:'☁️',mult:30},{name:'برج الريح',emoji:'🌬️',mult:38},{name:'قبة النور',emoji:'✨',mult:48},{name:'عرش النجوم',emoji:'🌟',mult:60},{name:'تاج السماء',emoji:'👑',mult:75},{name:'قمة حلا',emoji:'🏆',mult:95}];
const TOWER_DOORS=[{name:'باب الورد',emoji:'🌹'},{name:'باب البنفسج',emoji:'🪻'},{name:'باب الذهب',emoji:'⭐'}];
function towerMult(floor,cap){if(floor<=0)return 1;return Math.min(Number(cap)||50,TOWER_FLOORS[Math.min(20,floor)-1].mult);}
function towerPublic(sess){if(!sess)return null;const done=sess.status==='done';
 return{status:sess.status,bet:sess.bet,floor:sess.floor,floors:20,doors:TOWER_DOORS,floorList:TOWER_FLOORS,
 floorName:sess.floor>0?TOWER_FLOORS[sess.floor-1].name:'المدخل',
 nextFloorName:sess.floor<20?TOWER_FLOORS[sess.floor].name:null,
 multiplier:towerMult(sess.floor,sess.maxWin),
 nextMultiplier:sess.floor<20?towerMult(sess.floor+1,sess.maxWin):null,
 cashout:Math.floor(sess.bet*towerMult(sess.floor,sess.maxWin)),
 picks:sess.picks.slice(),traps:done?sess.traps.slice():null,hitDoor:sess.hitDoor==null?null:sess.hitDoor,
 payout:sess.payout==null?null:sess.payout};}
function towerSettle(auth,sess,pay,result){sess.status='done';sess.payout=pay;accounts[auth.id].coins+=sess.bet;
 const out=casinoSettle(auth,'royal-tower',sess.bet,pay,result,{floor:sess.floor,floorName:sess.floor>0?TOWER_FLOORS[sess.floor-1].name:'المدخل',multiplier:towerMult(sess.floor,sess.maxWin),visual:'🏰 '+(sess.floor>0?TOWER_FLOORS[sess.floor-1].name:'المدخل')},sess.reqId);
 out.session=towerPublic(sess);return out;}
function towerOldRefund(auth){const sess=towerSessions[auth.id];
 if(sess&&sess.status==='playing'&&sess.version!==3)return towerSettle(auth,sess,sess.bet,'رجع رهانك كاملاً بعد تحديث برج حلا الملكي');return null;}
app.get('/casino/royal-tower/state',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;const old=towerOldRefund(auth);if(old)return res.json(old);
 res.json({ok:true,session:towerPublic(towerSessions[auth.id]),balance:(accounts[auth.id]||{}).coins||0});});
app.post('/casino/royal-tower/start',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;towerOldRefund(auth);
 const reqId=String(req.body.clientRequestId||'').slice(0,80)||null;const ex=towerSessions[auth.id];
 if(ex&&ex.status==='playing'){if(reqId&&ex.reqId===reqId)return res.json({ok:true,duplicate:true,balance:accounts[auth.id].coins,session:towerPublic(ex)});
  return res.status(409).json({ok:false,error:'عندك صعود برج شغال، كمّله أول',session:towerPublic(ex)});}
 const v=casinoValidateBet(auth,'royal-tower',req.body.bet);if(v.error)return res.status(400).json({ok:false,error:v.error,balance:ensureAccount(auth.id).coins});
 const drawn=drawWin(v.cfg);
 const sess={version:3,bet:v.bet,floor:0,picks:[],traps:Array.from({length:20},()=>rnd(3)),status:'playing',maxWin:Number(v.cfg.maxWin)||50,winRate:drawn.rate,lucky:drawn.win,reqId,hitDoor:null,payout:null,at:Date.now()};
 towerSessions[auth.id]=sess;accounts[auth.id].coins-=v.bet;notifyBalance(auth.id,-v.bet,'casino-royal-tower-bet');scheduleSave();
 res.json({ok:true,balance:accounts[auth.id].coins,session:towerPublic(sess)});});
app.post('/casino/royal-tower/pick',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;const old=towerOldRefund(auth);if(old)return res.json(old);
 const sess=towerSessions[auth.id];
 if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'ما في صعود برج شغال',session:towerPublic(sess)});
 const door=Number(req.body.door);if(!Number.isInteger(door)||door<0||door>2)return res.status(400).json({ok:false,error:'باب غير صحيح'});
 if(sess.lucky&&sess.floor<2&&sess.traps[sess.floor]===door)sess.traps[sess.floor]=(door+1+rnd(2))%3;
 sess.picks.push(door);
 if(sess.traps[sess.floor]===door){sess.hitDoor=door;return res.json(towerSettle(auth,sess,0,'فتحت باب الصمت 🔇 بالطابق '+(sess.floor+1)+' «'+TOWER_FLOORS[sess.floor].name+'»'));}
 sess.floor++;scheduleSave();
 if(sess.floor>=20){const pay=Math.floor(sess.bet*towerMult(20,sess.maxWin));return res.json(towerSettle(auth,sess,pay,'وصلت لقمة حلا 🏆 ×'+towerMult(20,sess.maxWin)));}
 res.json({ok:true,balance:accounts[auth.id].coins,session:towerPublic(sess)});});
app.post('/casino/royal-tower/cashout',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;const old=towerOldRefund(auth);if(old)return res.json(old);
 const sess=towerSessions[auth.id];
 if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'ما في صعود برج شغال',session:towerPublic(sess)});
 const pay=Math.floor(sess.bet*towerMult(sess.floor,sess.maxWin));
 const where=sess.floor>0?('الطابق '+sess.floor+' «'+TOWER_FLOORS[sess.floor-1].name+'»'):'المدخل';
 res.json(towerSettle(auth,sess,pay,'خرجت بالكنز من '+where+' 🏰 ×'+towerMult(sess.floor,sess.maxWin)));});

/* ===== Three games: treasure auction / gem memory / king timing ===== */
const AUCTION_BOTS=['أبو الدهب','سارة المزايدة','الذئب','ليلى','السلطان'];
const MEMORY_MULT={3:1.2,4:1.8,5:2.6,6:3.8,7:5.5,8:8,9:12,10:18,11:28,12:50};
const TIMING_ZONES=[{name:'ملكية',mult:10,width:8,color:'#e879f9'},{name:'ذهبية',mult:4,width:20,color:'#f6c453'},{name:'فضية',mult:2.5,width:38,color:'#cbd5e1'},{name:'برونزية',mult:1.5,width:64,color:'#d97706'}];
function threeKey(game,id){return game+':'+id;}
function threeSettle(auth,game,sess,totalBet,payout,result,detail){
 sess.status='done';sess.payout=payout;accounts[auth.id].coins+=totalBet;
 const out=casinoSettle(auth,game,totalBet,payout,result,detail,sess.reqId);
 out.session=threePublic(game,sess);return out;}
function auctionApplyBots(sess){
 const now=Date.now();
 for(const b of sess.botBids){if(!b.done&&now>=sess.startedAt+b.at&&sess.leader!=='bot:'+b.name){
   // bot only counters if player leads and price below its ceiling
   if(sess.leader==='player'&&sess.price<b.ceiling){sess.price+=b.inc;sess.leader='bot:'+b.name;sess.history.push({who:b.name,price:sess.price,at:Date.now()});}
   b.done=true;}}
}
function threePublic(game,sess){if(!sess)return null;
 if(game==='treasure-auction'){if(sess.status==='playing')auctionApplyBots(sess);
  return{status:sess.status,bet:sess.bet,price:sess.price,leader:sess.leader,escrow:sess.escrow,duration:20,
   startedAt:sess.startedAt,endsAt:sess.startedAt+20000,bots:AUCTION_BOTS,history:sess.history.slice(-12),
   chestValue:sess.status==='done'?sess.chestValue:null,payout:sess.payout==null?null:sess.payout};}
 if(game==='gem-memory')return{status:sess.status,bet:sess.bet,level:sess.level,sequence:sess.sequence.slice(),
  step:sess.step,multiplier:MEMORY_MULT[sess.level]||1,nextMultiplier:MEMORY_MULT[sess.level+1]||null,
  cashout:sess.level>3?Math.floor(sess.bet*Math.min(sess.maxWin,MEMORY_MULT[sess.level-1]||1)):0,
  payout:sess.payout==null?null:sess.payout};
 return{status:sess.status,bet:sess.bet,round:sess.round,maxRounds:15,period:sess.period,startedAt:sess.roundStartedAt,
  serverNow:Date.now(),angleOffset:sess.angleOffset||0,zoneScale:sess.zoneScale,zones:TIMING_ZONES,accumulated:sess.accumulated,
  cashout:sess.round>1?Math.floor(sess.bet*Math.min(sess.maxWin,sess.accumulated)):0,lastZone:sess.lastZone||null,
  payout:sess.payout==null?null:sess.payout};}
function threeStart(game){return (req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 const reqId=String(req.body.clientRequestId||'').slice(0,80)||null,key=threeKey(game,auth.id),ex=threeSessions[key];
 if(ex&&ex.status==='playing'){if(reqId&&ex.reqId===reqId)return res.json({ok:true,duplicate:true,balance:accounts[auth.id].coins,session:threePublic(game,ex)});
  return res.status(409).json({ok:false,error:'عندك جولة شغالة بهاللعبة، كمّلها أول',session:threePublic(game,ex)});}
 const v=casinoValidateBet(auth,game,req.body.bet);if(v.error)return res.status(400).json({ok:false,error:v.error,balance:ensureAccount(auth.id).coins});
 const drawn=drawWin(v.cfg);let sess;
 if(game==='treasure-auction'){
  const ceiling=v.bet+(drawn.win?1000+rnd(3000):6000+rnd(14000));
  const botBids=[];let t=2500+rnd(2500);
  while(t<18500){botBids.push({at:t,name:AUCTION_BOTS[rnd(AUCTION_BOTS.length)],inc:[500,1000,2500][rnd(3)],ceiling:ceiling+rnd(2000),done:false});t+=2200+rnd(3200);}
  sess={bet:v.bet,price:v.bet,escrow:v.bet,leader:'player',playerBid:false,botBids,history:[{who:'أنت',price:v.bet,at:Date.now()}],
   chestMult:drawn.win?Math.round((1.2+rnd(181)/100)*100)/100:Math.round((40+rnd(56))/100*100)/100,
   status:'playing',maxWin:Number(v.cfg.maxWin)||5,winRate:drawn.rate,lucky:drawn.win,reqId,startedAt:Date.now(),payout:null,chestValue:null};
 }else if(game==='gem-memory'){
  sess={bet:v.bet,level:3,sequence:memSeq(3,drawn.win),step:0,status:'playing',maxWin:Number(v.cfg.maxWin)||50,
   winRate:drawn.rate,lucky:drawn.win,reqId,payout:null,at:Date.now()};
 }else{
  sess={bet:v.bet,round:1,period:2400,roundStartedAt:Date.now(),angleOffset:rnd(360),accumulated:1,zoneScale:drawn.win?1.3:0.8,
   status:'playing',maxWin:Number(v.cfg.maxWin)||10,winRate:drawn.rate,lucky:drawn.win,reqId,payout:null,lastZone:null,at:Date.now()};
 }
 threeSessions[key]=sess;accounts[auth.id].coins-=v.bet;notifyBalance(auth.id,-v.bet,'casino-'+game+'-bet');scheduleSave();
 res.json({ok:true,balance:accounts[auth.id].coins,session:threePublic(game,sess)});};}
function memSeq(len,lucky){const seq=[];for(let i=0;i<len;i++){let x=rnd(9);
 if(lucky){let guard=0;while(seq.includes(x)&&guard++<20)x=rnd(9);}seq.push(x);}return seq;}
for(const g of THREE_GAMES){
 app.post('/casino/'+g+'/start',threeStart(g));
 app.get('/casino/'+g+'/state',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
  res.json({ok:true,session:threePublic(g,threeSessions[threeKey(g,auth.id)]),balance:(accounts[auth.id]||{}).coins||0});});
}
app.post('/casino/treasure-auction/bid',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 const sess=threeSessions[threeKey('treasure-auction',auth.id)];
 if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'ما في مزاد شغال'});
 auctionApplyBots(sess);
 if(Date.now()>sess.startedAt+20000)return res.status(400).json({ok:false,error:'خلص وقت المزاد',session:threePublic('treasure-auction',sess)});
 const inc=Number(req.body.increment);if(![500,1000,2500].includes(inc))return res.status(400).json({ok:false,error:'زيادة المزايدة لازم 500 أو 1,000 أو 2,500'});
 if(sess.leader==='player')return res.status(400).json({ok:false,error:'أنت الأعلى حالياً، استنى مزايد تاني'});
 const need=(sess.price+inc)-sess.escrow;
 if((accounts[auth.id].coins||0)<need)return res.status(400).json({ok:false,error:'رصيدك ما بيكفي لهالمزايدة'});
 accounts[auth.id].coins-=need;sess.escrow+=need;sess.price+=inc;sess.leader='player';sess.playerBid=true;
 sess.history.push({who:'أنت',price:sess.price,at:Date.now()});scheduleSave();
 res.json({ok:true,balance:accounts[auth.id].coins,session:threePublic('treasure-auction',sess)});});
app.post('/casino/treasure-auction/finish',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 const sess=threeSessions[threeKey('treasure-auction',auth.id)];
 if(!sess)return res.status(400).json({ok:false,error:'ما في مزاد'});
 if(sess.status==='done')return res.json({ok:true,balance:accounts[auth.id].coins,session:threePublic('treasure-auction',sess)});
 auctionApplyBots(sess);
 if(Date.now()<sess.startedAt+19500)return res.status(400).json({ok:false,error:'المزاد لسا ما خلص',session:threePublic('treasure-auction',sess)});
 sess.chestValue=Math.floor(sess.price*sess.chestMult);
 if(!sess.playerBid){
  return res.json(threeSettle(auth,'treasure-auction',sess,sess.escrow,sess.escrow,
   'ما زايدت بالمزاد، رجعلك رهانك كامل بلا أي خسارة 🔨',
   {price:sess.price,chestValue:sess.chestValue,visual:'🔨 '+sess.escrow}));}
 if(sess.leader==='player'){
  const pay=Math.min(Math.floor(sess.bet*sess.maxWin),sess.chestValue);
  return res.json(threeSettle(auth,'treasure-auction',sess,sess.escrow,pay,
   'رسي المزاد عليك بـ'+sess.price.toLocaleString('en-US')+' وفتحت الصندوق: قيمته '+sess.chestValue.toLocaleString('en-US')+' 🔨',
   {price:sess.price,chestValue:sess.chestValue,visual:'🔨 '+sess.chestValue}));}
 return res.json(threeSettle(auth,'treasure-auction',sess,sess.escrow,sess.escrow,
  'رسي المزاد على '+sess.leader.replace('bot:','')+' بـ'+sess.price.toLocaleString('en-US')+'، رجعلك كل مزايداتك كاملة بلا أي خسارة',
  {price:sess.price,chestValue:sess.chestValue,visual:'🔨 '+sess.price}));});
app.post('/casino/gem-memory/tap',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 const sess=threeSessions[threeKey('gem-memory',auth.id)];
 if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'ما في جولة ذاكرة شغالة'});
 const gem=Number(req.body.gem);if(!Number.isInteger(gem)||gem<0||gem>8)return res.status(400).json({ok:false,error:'جوهرة غير صحيحة'});
 if(gem!==sess.sequence[sess.step])
  return res.json(threeSettle(auth,'gem-memory',sess,sess.bet,0,'غلطت بالتسلسل عند الخطوة '+(sess.step+1)+' من '+sess.level+' 💎',{level:sess.level,visual:'💎 '+sess.level}));
 sess.step++;
 if(sess.step>=sess.level){
  if(sess.level>=12){const pay=Math.floor(sess.bet*Math.min(sess.maxWin,MEMORY_MULT[12]));
   return res.json(threeSettle(auth,'gem-memory',sess,sess.bet,pay,'كمّلت تسلسل 12 جوهرة! ×'+Math.min(sess.maxWin,MEMORY_MULT[12])+' 🏆',{level:12,visual:'🏆 ×50'}));}
  sess.level++;sess.sequence=memSeq(sess.level,sess.lucky);sess.step=0;scheduleSave();
  return res.json({ok:true,levelUp:true,balance:accounts[auth.id].coins,session:threePublic('gem-memory',sess)});}
 scheduleSave();res.json({ok:true,balance:accounts[auth.id].coins,session:threePublic('gem-memory',sess)});});
app.post('/casino/gem-memory/cashout',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 const sess=threeSessions[threeKey('gem-memory',auth.id)];
 if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'ما في جولة ذاكرة شغالة'});
 if(sess.level<=3)return res.status(400).json({ok:false,error:'كمّل أول تسلسل قبل الخروج بالربح'});
 const mult=Math.min(sess.maxWin,MEMORY_MULT[sess.level-1]);
 res.json(threeSettle(auth,'gem-memory',sess,sess.bet,Math.floor(sess.bet*mult),
  'خرجت بالربح بعد تسلسل '+(sess.level-1)+' جواهر ×'+mult+' 💎',{level:sess.level-1,multiplier:mult,visual:'💎 ×'+mult}));});
app.post('/casino/king-timing/stop',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 const sess=threeSessions[threeKey('king-timing',auth.id)];
 if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'ما في جولة توقيت شغالة'});
 const elapsed=Date.now()-sess.roundStartedAt;
 const angle=(((elapsed%sess.period)/sess.period)*360+(sess.angleOffset||0))%360;
 // zones centred at top (0deg), nested: royal inside gold inside silver inside bronze
 let zone=null;for(const z of TIMING_ZONES){const half=z.width*sess.zoneScale/2;
  const d=Math.min(angle,360-angle);if(d<=half){zone=z;break;}}
 sess.lastZone=zone?{name:zone.name,mult:zone.mult,angle:Math.round(angle)}:{name:'برا المناطق',mult:0,angle:Math.round(angle)};
 if(!zone)return res.json(threeSettle(auth,'king-timing',sess,sess.bet,0,
  'وقفت برا المناطق بالجولة '+sess.round+' 👑',{round:sess.round,angle:Math.round(angle),visual:'👑 '+sess.round}));
 sess.accumulated=Math.round(sess.accumulated*zone.mult*100)/100;
 if(sess.round>=15||sess.accumulated>=sess.maxWin){
  const mult=Math.min(sess.maxWin,sess.accumulated);
  return res.json(threeSettle(auth,'king-timing',sess,sess.bet,Math.floor(sess.bet*mult),
   'منطقة '+zone.name+' ×'+zone.mult+' — مجموعك ×'+mult+' 👑🏆',{round:sess.round,multiplier:mult,visual:'👑 ×'+mult}));}
 sess.round++;sess.period=Math.max(700,Math.round(sess.period*0.88));sess.roundStartedAt=Date.now();sess.angleOffset=rnd(360);scheduleSave();
 res.json({ok:true,hit:zone.name,balance:accounts[auth.id].coins,session:threePublic('king-timing',sess)});});
app.post('/casino/king-timing/cashout',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 const sess=threeSessions[threeKey('king-timing',auth.id)];
 if(!sess||sess.status!=='playing')return res.status(400).json({ok:false,error:'ما في جولة توقيت شغالة'});
 if(sess.round<=1)return res.status(400).json({ok:false,error:'اصب أول منطقة قبل الخروج بالربح'});
 const mult=Math.min(sess.maxWin,sess.accumulated);
 res.json(threeSettle(auth,'king-timing',sess,sess.bet,Math.floor(sess.bet*mult),
  'خرجت بالربح ×'+mult+' بعد '+(sess.round-1)+' جولة 👑',{round:sess.round-1,multiplier:mult,visual:'👑 ×'+mult}));});

app.get('/casino/:game/leaderboard',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 if(!CASINO_GAMES.includes(req.params.game))return res.status(404).json({ok:false,error:'unknown game'});
 const agg=since=>{const m={};for(const e of casinoLog){if(e.game!==req.params.game||e.at<since)continue;
  const x=m[e.userId]=m[e.userId]||{userId:String(e.userId),name:(authAccounts[e.userId]&&authAccounts[e.userId].name)||(accounts[e.userId]&&accounts[e.userId].name)||('آيدي '+e.userId),totalWin:0,totalBet:0,net:0,plays:0,biggest:0};
  x.plays++;x.totalWin+=e.payout;x.totalBet+=e.bet;x.net+=e.payout-e.bet;x.biggest=Math.max(x.biggest,e.payout);}
  return Object.values(m).sort((a,b)=>b.totalWin-a.totalWin).slice(0,20).map((x,i)=>({rank:i+1,userId:x.userId,name:x.name,plays:x.plays,totalWinLabel:scoreBucket(x.totalWin).label,netLabel:x.net>=0?scoreBucket(x.net).label:'نطاق سالب',biggestLabel:scoreBucket(x.biggest).label}));}; /* AUDIT5 no exact money */
 const day=new Date();day.setHours(0,0,0,0);
 const month=new Date(day.getFullYear(),day.getMonth(),1);
 res.json({ok:true,game:req.params.game,daily:agg(day.getTime()),weekly:agg(Date.now()-7*864e5),monthly:agg(month.getTime())});});
/* Real games stats: persistent aggregate over every settled round/table,
   plus the caller's own totals. No other user's balance is exposed. */
app.get('/games/stats',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 const store=gameStats(); const mine=store.users[String(auth.id)]||{plays:0,wagered:0,paidOut:0,net:0,wins:0,losses:0,draws:0,bestMult:0,byGame:{}};
 res.json({ok:true,games:publicGameStats(),me:mine,history:casinoLog.filter(e=>String(e.userId)===String(auth.id)).slice(-100).reverse(),totalPlays:Object.values(casinoStats()).reduce((t,g)=>t+(g.plays||0),0)});});
app.get('/casino/stats',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 const store=gameStats(); res.json({ok:true,games:publicGameStats(),me:store.users[String(auth.id)]||null});});

/* admin: limits / edge / enable / log / stats (owner only) */
app.get('/admin/casino',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});res.json({ok:true,games:casinoPublicCfg(),stats:casinoStats(),log:casinoLog.slice(-200).reverse()});});
app.post('/admin/casino',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
  const c=casinoCfg();const incoming=(req.body&&req.body.games)||{};
  for(const g of CASINO_GAMES){const x=incoming[g];if(!x)continue;
    const minBet=Math.floor(Number(x.minBet)),maxBet=Math.floor(Number(x.maxBet)),edge=Number(x.edge);
    if(!Number.isFinite(minBet)||minBet<1||!Number.isFinite(maxBet)||maxBet<minBet||maxBet>1e9)return res.status(400).json({ok:false,error:'invalid limits for '+g});
    if(!Number.isFinite(edge)||edge<0||edge>50)return res.status(400).json({ok:false,error:'invalid edge for '+g});
    const extra={};const num=(v,d,lo,hi)=>Math.min(hi,Math.max(lo,Number(v??d)||d));
    if(SEVEN_GAMES.includes(g)){const cur=c.games[g]||{};extra.winRateMin=num(x.winRateMin,cur.winRateMin??10,0,100);extra.winRateMax=Math.max(extra.winRateMin,num(x.winRateMax,cur.winRateMax??25,0,100));extra.maxWin=num(x.maxWin,cur.maxWin??100,1,10000);
      if(g==='gift-rain'){extra.duration=20;extra.pieces=30;}
      if(g==='royal-tower'){extra.floors=20;extra.doors=3;}}
    c.games[g]={enabled:(x.enabled===undefined?!!c.games[g].enabled:x.enabled!==false),minBet,maxBet,edge,...extra};} /* AUDIT5 partial save never re-enables */
  audit('casino-config',JSON.stringify(c.games));res.json({ok:true,games:casinoPublicCfg()});});
app.get('/admin/casino/log',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});const limit=Math.min(1000,Math.max(1,Number(req.query.limit)||200));res.json({ok:true,stats:casinoStats(),log:casinoLog.slice(-limit).reverse()});});

// ---- Games on/off control (owner panel) ----
const GAME_CATALOG=['mini-dice','mini-lucky','classic-wheel','classic-slot','classic-fishing','classic-roulette','classic-football','classic-pinata','classic-dj','classic-gems','classic-cards','classic-fruit','classic-dice','classic-treasure','classic-lamp','online-chess','online-ludo','online-carrom'];
function gamesCfg(){if(!gamesConfig||typeof gamesConfig!=='object')gamesConfig={};for(const g of GAME_CATALOG)if(typeof gamesConfig[g]!=='boolean')gamesConfig[g]=true;return gamesConfig;}
function gamesPublicCfg(){const out={...gamesCfg()};const c=casinoPublicCfg();for(const g of CASINO_GAMES)out['coin-'+g]=!!c[g].enabled;return out;}
function gameEnabled(id){return gamesCfg()[id]!==false;}

/* ===== Support level + Wealth level (fixed/pinned, admin-controlled) =====
   Support points = coins a user spent supporting (gifts/store), tracked
   server-side in accounts[id].supportPoints and never decreased.
   Wealth points = current balance + support points.
   Admin sets thresholds for both ladders and can grant/pin a wealth
   level (or support level) to a specific account; a pinned level is
   a floor that never drops. Config + pins persist in the snapshot. */
const LEVEL_DEFAULTS={
 supportThresholds:[0,1000,5000,15000,40000,100000,250000,600000,1500000,4000000],
 wealthThresholds:[0,5000,20000,60000,150000,400000,1000000,3000000,10000000,50000000],
 supportNames:['داعم جديد','داعم نشيط','داعم ذهبي','داعم ماسي','نجم الدعم','أسطورة الدعم','ملك الدعم','إمبراطور الدعم','أسطورة حلا','عرش الدعم'],
 attractionThresholds:[0,1000,5000,15000,40000,100000,250000,600000,1500000,4000000],
 attractionNames:['جاذبية جديدة','جاذبية صاعدة','نجم الجاذبية','جاذبية ذهبية','جاذبية ماسية','أسطورة الجاذبية','ملك الجاذبية','إمبراطور الجاذبية','أسطورة حلا','عرش الجاذبية'],
 wealthNames:['بداية الثروة','ثروة صاعدة','ثري ذهبي','ثري ماسي','نجم الثروة','أسطورة الثروة','ملك الثروة','إمبراطور الثروة','أسطورة حلا','عرش الثروة']};
function levelCfg(){
 if(!wealthLevelConfig||typeof wealthLevelConfig!=='object')wealthLevelConfig={};
 const c=wealthLevelConfig;
 for(const k of ['supportThresholds','wealthThresholds','attractionThresholds']){
  if(!Array.isArray(c[k])||c[k].length!==10||c[k].some(x=>!Number.isFinite(Number(x))||Number(x)<0))c[k]=LEVEL_DEFAULTS[k].slice();
  c[k]=c[k].map(x=>Math.floor(Number(x)));c[k][0]=0;
  for(let i=1;i<10;i++)if(c[k][i]<=c[k][i-1])c[k][i]=c[k][i-1]+1;}
 for(const k of ['supportNames','wealthNames','attractionNames']){
  if(!Array.isArray(c[k])||c[k].length!==10)c[k]=LEVEL_DEFAULTS[k].slice();
  c[k]=c[k].map((x,i)=>String(x||LEVEL_DEFAULTS[k][i]).slice(0,40));}
 if(!c.pins||typeof c.pins!=='object')c.pins={};
 return c;}
function levelFromPoints(points,thresholds){
 let lvl=1;for(let i=0;i<thresholds.length;i++)if(points>=thresholds[i])lvl=i+1;
 const cur=thresholds[lvl-1],next=lvl<thresholds.length?thresholds[lvl]:null;
 return {level:lvl,points:Math.floor(points),currentAt:cur,nextAt:next,
  progress:next?Math.min(100,Math.floor((points-cur)/(next-cur)*100)):100,
  remaining:next?Math.max(0,next-Math.floor(points)):0};}
function userLevels(id){
 const c=levelCfg();id=String(id);
 const a=accounts[id]||{};
 if(a.supportPoints===undefined&&accounts[id]){accounts[id].supportPoints=ledger.filter(e=>String(e.userId)===id&&e.type==='gift-send').reduce((t,e)=>t+Math.abs(Number(e.amount)||0),0);}
 const supportPoints=Math.max(0,Math.floor(Number((accounts[id]||{}).supportPoints)||0));
 if(a.attractionPoints===undefined&&accounts[id]){const sent={};for(const e of ledger)if(e.type==='gift-send')sent[String(e.id).replace(/-send$/,'')]=Math.abs(Number(e.amount)||0);accounts[id].attractionPoints=ledger.filter(e=>String(e.userId)===id&&e.type==='gift-host-60').reduce((t,e)=>t+(sent[String(e.id).replace(/-host$/,'')]||Math.round(Math.abs(Number(e.amount)||0)/0.6)),0);}
 const attractionPoints=Math.max(0,Math.floor(Number((accounts[id]||{}).attractionPoints)||0));
 const balance=Math.max(0,Math.floor(Number(a.coins)||0));
 const wealthPoints=balance+supportPoints;
 const pin=c.pins[id]||{};
 const sup=levelFromPoints(supportPoints,c.supportThresholds);
 const wea=levelFromPoints(wealthPoints,c.wealthThresholds);
 const att=levelFromPoints(attractionPoints,c.attractionThresholds);
 if(pin.support)sup.level=Math.max(sup.level,Math.min(10,Math.floor(pin.support)||1));
 if(pin.wealth)wea.level=Math.max(wea.level,Math.min(10,Math.floor(pin.wealth)||1));
 if(pin.attraction)att.level=Math.max(att.level,Math.min(10,Math.floor(pin.attraction)||1));
 sup.name=c.supportNames[sup.level-1];sup.pinned=!!pin.support;
 wea.name=c.wealthNames[wea.level-1];wea.pinned=!!pin.wealth;wea.balance=balance;
 att.name=c.attractionNames[att.level-1];att.pinned=!!pin.attraction;
 const mainXp=Math.max(0,Math.floor(Number(a.mainXp)||0));
 const main={level:Math.floor(mainXp/1000)+1,xp:mainXp,xpInLevel:mainXp%1000,nextAt:(Math.floor(mainXp/1000)+1)*1000};
 return {main,support:sup,wealth:wea,attraction:att,lvl100:levels100Of(id)};}
function addSupportPoints(id,amount){
 amount=Math.floor(Number(amount)||0);if(amount<=0||!id)return;
 accounts[String(id)]=accounts[String(id)]||{coins:0};
 accounts[String(id)].supportPoints=Math.max(0,Math.floor(Number(accounts[String(id)].supportPoints)||0))+amount;}
function addAttractionPoints(id,amount){
 amount=Math.floor(Number(amount)||0);if(amount<=0||!id)return;
 accounts[String(id)]=accounts[String(id)]||{coins:0};
 accounts[String(id)].attractionPoints=Math.max(0,Math.floor(Number(accounts[String(id)].attractionPoints)||0))+amount;}

/* ===== Levels 100: support / charm / charge (server-only) =====
   Points: gift coins/100 sent = support, gift coins/100 received = charm,
   confirmed top-up coins/100 = charge ($1=10,000 coins -> 100 pts).
   Level L needs 25*L*L points, cap 100. Coins accumulate so fractions
   are never lost. Every award is one log entry keyed by operation ref;
   repeats/refunds/manual edits are explicit log entries, never silent. */
const L100_KINDS=['support','charm','charge'];
const L100_TITLES={support:'ملك الدعم',charm:'أسطورة الجاذبية',charge:'ملك الشحن'};
function l100Tier(level){ return level>=100?6:level>=75?5:level>=50?4:level>=25?3:level>=10?2:1; }
function l100FromPoints(kind,points,coins){
 points=Math.max(0,Math.floor(Number(points)||0));
 const level=Math.min(100,Math.max(1,Math.floor(Math.sqrt(points/25))));
 const currentAt=level<=1?0:25*level*level;
 const nextAt=level>=100?null:25*(level+1)*(level+1);
 return {kind,level,points,coins:Math.max(0,Math.floor(Number(coins)||0)),
  currentAt,nextAt,remaining:nextAt?Math.max(0,nextAt-points):0,
  progress:nextAt?Math.min(100,Math.floor((points-currentAt)/Math.max(1,nextAt-currentAt)*100)):100,
  tier:l100Tier(level),max:level>=100,title:level>=100?L100_TITLES[kind]:null};
}
function ensureLvl100(id){
 id=String(resolveAccountId(String(id))); const acct=ensureAccount(id);
 if(acct.lvl100&&acct.lvl100.v===1) return acct.lvl100;
 const st={v:1,supportCoins:0,charmCoins:0,chargeCoins:0,manual:{support:0,charm:0,charge:0}};
 const sentVal={};
 for(const e of ledger) if(e.type==='gift-send') sentVal[String(e.id).replace(/-send$/,'')]=Math.max(Math.abs(Number(e.amount)||0),Math.floor(Number(e.giftValue)||0));
 for(const e of ledger){
  if(String(resolveAccountId(String(e.userId||'')))!==id) continue;
  if(e.type==='gift-send'){ const v=Math.max(Math.abs(Number(e.amount)||0),Math.floor(Number(e.giftValue)||0));
   if(v>0){ st.supportCoins+=v; logLevel100(id,'support',v,String(e.id).replace(/-send$/,''),'backfill-gift-send',e.at,true); } }
  else if(e.type==='gift-host-60'){ const v=Math.max(Math.floor(Number(e.giftValue)||0),sentVal[String(e.id).replace(/-host$/,'')]||Math.round(Math.abs(Number(e.amount)||0)/0.6));
   if(v>0&&String(e.fromId||'')!==id){ st.charmCoins+=v; logLevel100(id,'charm',v,String(e.id).replace(/-host$/,''),'backfill-gift-receive',e.at,true); } }
  else if(['topup','agent-topup'].includes(e.type)&&Number(e.amount)>0){
   st.chargeCoins+=Math.floor(Number(e.amount)); logLevel100(id,'charge',Math.floor(Number(e.amount)),String(e.id),'backfill-topup',e.at,true); }
 }
 acct.lvl100=st; return st;
}
function logLevel100(userId,kind,coinsDelta,ref,source,at,backfill,extra){
 const id='l100:'+kind+':'+String(userId)+':'+String(ref);
 if(level100Log.some(e=>e.id===id)) return null;
 const entry={id,userId:String(userId),kind,coinsDelta:Math.floor(Number(coinsDelta)||0),
  pointsDelta:Math.floor(Math.abs(Number(coinsDelta)||0)/100)*(Number(coinsDelta)<0?-1:1),
  ref:String(ref),source:source||'',at:at||Date.now(),backfill:!!backfill,...(extra||{})};
 level100Log.push(entry);
 if(level100Log.length>50000) level100Log=level100Log.slice(-50000);
 return entry;
}
function awardLevel100(userId,kind,coins,ref,source){
 userId=String(resolveAccountId(String(userId))); coins=Math.floor(Number(coins)||0);
 if(!L100_KINDS.includes(kind)||!coins||!ref) return null;
 const st=ensureLvl100(userId);
 const entry=logLevel100(userId,kind,coins,ref,source,Date.now(),false);
 if(!entry) return null; /* same ref already counted once */
 st[kind+'Coins']=Math.max(0,(st[kind+'Coins']||0)+coins);
 return entry;
}
function levels100Of(id){
 id=String(resolveAccountId(String(id))); const st=ensureLvl100(id); const out={};
 for(const k of L100_KINDS){
  const coins=Math.max(0,Math.floor(Number(st[k+'Coins'])||0));
  let pts=Math.max(0,Math.floor(coins/100)+Math.floor(Number((st.manual||{})[k])||0));
  /* HALA_ID3_LEVEL100_FIXED_V1: owner order 2026-12-30 — ID 3 support level pinned at 100 */
  if(id==='3'&&k==='support') pts=Math.max(pts,250000);
  out[k]=l100FromPoints(k,pts,coins);
  if(id==='3'&&k==='support'){ out[k].level=100; out[k].pinned=true; out[k].max=true; }
 }
 return out;
}
function levels100Public(id){ const l=levels100Of(id); const out={}; for(const k of L100_KINDS) out[k]={kind:k,level:l[k].level,tier:l[k].tier,title:l[k].title,max:l[k].max,pinned:!!l[k].pinned}; return out; } /* AUDIT4: no exact coins/points publicly */
function badgesPublic(id){ const l=levels100Of(id); const out={};
 for(const k of L100_KINDS) out[k]={level:l[k].level,tier:l[k].tier,title:l[k].title};
 return out;
}
app.get('/levels100/me',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 res.json({ok:true,id:String(auth.id),levels100:levels100Of(auth.id),
  log:level100Log.filter(e=>e.userId===String(auth.id)).slice(-50).reverse()});});
app.get('/levels100/user',(req,res)=>{const id=String(resolveAccountId(String(req.query.id||'').trim()));
 if(!authAccounts[id]&&!accounts[id])return res.status(404).json({ok:false,error:'not found'});
 res.json({ok:true,id,levels100:levels100Public(id),badges:badgesPublic(id)});}); /* AUDIT4 */
app.get('/admin/levels100',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
 const id=String(resolveAccountId(String(req.query.id||'').trim()));
 if(id&&(authAccounts[id]||accounts[id])) return res.json({ok:true,id,
  name:(authAccounts[id]&&authAccounts[id].name)||(accounts[id]&&accounts[id].name)||'',
  levels100:levels100Of(id),log:level100Log.filter(e=>e.userId===id).slice(-100).reverse()});
 const users=Object.keys(accounts).map(uid=>({id:uid,
  name:(authAccounts[uid]&&authAccounts[uid].name)||(accounts[uid]&&accounts[uid].name)||'',
  levels100:levels100Of(uid)}))
  .sort((a,b)=>(b.levels100.support.points+b.levels100.charm.points+b.levels100.charge.points)
               -(a.levels100.support.points+a.levels100.charm.points+a.levels100.charge.points)).slice(0,100);
 res.json({ok:true,users,log:level100Log.slice(-100).reverse()});});
app.post('/admin/levels100/adjust',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
 const id=String(resolveAccountId(String(req.body.id||'').trim()));
 const kind=String(req.body.kind||''); const delta=Math.floor(Number(req.body.pointsDelta));
 const reason=String(req.body.reason||'').trim().slice(0,200);
 if(!authAccounts[id]&&!accounts[id])return res.status(404).json({ok:false,error:'الآيدي مو موجود'});
 if(!L100_KINDS.includes(kind)||!Number.isFinite(delta)||delta===0||Math.abs(delta)>1000000)
  return res.status(400).json({ok:false,error:'نوع أو نقاط غير صالحة'});
 if(!reason)return res.status(400).json({ok:false,error:'لازم سبب مكتوب للتعديل اليدوي'});
 const opId=opIdFromReq(req)||crypto.randomBytes(8).toString('hex');
 const st=ensureLvl100(id);
 const entry=logLevel100(id,kind,delta*100,'manual:'+opId,'manual-adjust',Date.now(),false,{reason,by:String(auth.id),manualPoints:delta});
 if(entry){ st.manual[kind]=Math.floor(Number(st.manual[kind])||0)+delta;
  audit('levels100-adjust',id+' '+kind+' '+(delta>0?'+':'')+delta+' — '+reason); scheduleSave(); }
 res.json({ok:true,duplicate:!entry,id,levels100:levels100Of(id),entry});});
app.post('/admin/levels100/refund',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;
 if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
 const ref=String(req.body.ref||'').trim(); const reason=String(req.body.reason||'').trim().slice(0,200);
 if(!ref||!reason)return res.status(400).json({ok:false,error:'لازم مرجع العملية وسبب الاسترداد'});
 const originals=level100Log.filter(e=>e.ref===ref&&!e.refundOf);
 if(!originals.length)return res.status(404).json({ok:false,error:'ما لقينا عملية بهالمرجع'});
 const done=[];
 for(const o of originals){
  const st=ensureLvl100(o.userId);
  const entry=logLevel100(o.userId,o.kind,-o.coinsDelta,ref+':refund','refund',Date.now(),false,{reason,by:String(auth.id),refundOf:o.id});
  if(entry){ if(o.manualPoints) st.manual[o.kind]=Math.floor(Number(st.manual[o.kind])||0)-o.manualPoints;
   else st[o.kind+'Coins']=Math.max(0,(st[o.kind+'Coins']||0)-o.coinsDelta);
   done.push(entry); }
 }
 if(done.length){ audit('levels100-refund',ref+' — '+reason); scheduleSave(); }
 res.json({ok:true,duplicate:!done.length,refunded:done,
  levels100:done.length?levels100Of(done[0].userId):null});});

app.get('/levels/config',(req,res)=>{const c=levelCfg();res.json({ok:true,supportThresholds:c.supportThresholds,wealthThresholds:c.wealthThresholds,attractionThresholds:c.attractionThresholds,supportNames:c.supportNames,wealthNames:c.wealthNames,attractionNames:c.attractionNames});});
app.get('/levels/me',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;res.json({ok:true,id:String(auth.id),levels:userLevels(auth.id)});});
app.get('/levels/user',(req,res)=>{const id=String(resolveAccountId(String(req.query.id||'').trim()));if(!authAccounts[id]&&!accounts[id])return res.status(404).json({ok:false,error:'not found'});const l=userLevels(id);res.json({ok:true,id,level:l.main.level,levels:{main:l.main,support:{level:l.support.level,name:l.support.name},wealth:{level:l.wealth.level,name:l.wealth.name},attraction:{level:l.attraction.level,name:l.attraction.name},lvl100:levels100Public(id)}});}); /* AUDIT4 */
app.post('/levels/xp',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;const id=String(auth.id);const acct=ensureAccount(id);let incoming=Math.min(100000000,Math.max(0,Math.floor(Number(req.body&&req.body.xpTotal)||0)));const before=Math.max(0,Math.floor(Number(acct.mainXp)||0));
 const xpDay=new Date().toISOString().slice(0,10); if(acct.mainXpDay!==xpDay){acct.mainXpDay=xpDay;acct.mainXpToday=0;}
 const xpAllowed=Math.max(0,5000-Math.max(0,Math.floor(Number(acct.mainXpToday)||0))); /* HALA_SECURITY_AUDIT3_V1: client XP cannot mint unlimited level rewards */
 if(incoming>before+xpAllowed) incoming=before+xpAllowed;const rewards=[];
  if(incoming>before){acct.mainXpToday=Math.max(0,Math.floor(Number(acct.mainXpToday)||0))+(incoming-before);acct.mainXp=incoming;
    /* AUDIT5: client-claimed XP moves the level display only.
       It must never mint coins; coin level rewards need server-earned XP. */
    acct.updatedAt=Date.now();
    scheduleSave();}
  res.json({ok:true,id,levels:userLevels(id),rewards,balance:acct.coins});});
app.get('/admin/wealth-level',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
 const c=levelCfg();const pins=Object.entries(c.pins).map(([id,p])=>({id,name:(authAccounts[id]&&authAccounts[id].name)||(accounts[id]&&accounts[id].name)||'',support:p.support||0,wealth:p.wealth||0,attraction:p.attraction||0,levels:userLevels(id)}));
 res.json({ok:true,supportThresholds:c.supportThresholds,wealthThresholds:c.wealthThresholds,attractionThresholds:c.attractionThresholds,supportNames:c.supportNames,wealthNames:c.wealthNames,attractionNames:c.attractionNames,pins});});
app.post('/admin/wealth-level',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
 const c=levelCfg();const b=req.body||{};
 for(const k of ['supportThresholds','wealthThresholds','attractionThresholds']){
  if(b[k]!==undefined){
   if(!Array.isArray(b[k])||b[k].length!==10||b[k].some(x=>!Number.isFinite(Number(x))||Number(x)<0))return res.status(400).json({ok:false,error:'العتبات لازم 10 أرقام موجبة'});
   const arr=b[k].map(x=>Math.floor(Number(x)));arr[0]=0;
   for(let i=1;i<10;i++)if(arr[i]<=arr[i-1])return res.status(400).json({ok:false,error:'كل عتبة لازم أكبر من اللي قبلها'});
   c[k]=arr;}}
 for(const k of ['supportNames','wealthNames','attractionNames']){
  if(Array.isArray(b[k])&&b[k].length===10)c[k]=b[k].map((x,i)=>String(x||LEVEL_DEFAULTS[k][i]).slice(0,40));}
 if(b.pin&&b.pin.id!==undefined){
  const id=String(b.pin.id).trim();
  if(b.pin.revoke){delete c.pins[id];}
  else{
   if(!authAccounts[id]&&!accounts[id])return res.status(404).json({ok:false,error:'الآيدي مو موجود'});
   const prev=c.pins[id]||{};
   const sup=(b.pin.support===undefined||b.pin.support===null||b.pin.support==='')?(prev.support||0):Math.min(10,Math.max(0,Math.floor(Number(b.pin.support)||0)));
   const wea=(b.pin.wealth===undefined||b.pin.wealth===null||b.pin.wealth==='')?(prev.wealth||0):Math.min(10,Math.max(0,Math.floor(Number(b.pin.wealth)||0)));
   const att=(b.pin.attraction===undefined||b.pin.attraction===null||b.pin.attraction==='')?(prev.attraction||0):Math.min(10,Math.max(0,Math.floor(Number(b.pin.attraction)||0)));
   if(!sup&&!wea&&!att)delete c.pins[id];else c.pins[id]={support:sup,wealth:wea,attraction:att};}}
 audit('wealth-level-config',JSON.stringify({supportThresholds:c.supportThresholds,wealthThresholds:c.wealthThresholds,attractionThresholds:c.attractionThresholds,pins:c.pins}));
 scheduleSave();res.json({ok:true,supportThresholds:c.supportThresholds,wealthThresholds:c.wealthThresholds,attractionThresholds:c.attractionThresholds,supportNames:c.supportNames,wealthNames:c.wealthNames,attractionNames:c.attractionNames,pins:c.pins});});

app.get('/games/config',(req,res)=>{res.json({ok:true,games:gamesPublicCfg()});});
app.get('/admin/games',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});res.json({ok:true,games:gamesPublicCfg()});});
app.post('/admin/games',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});
  const incoming=(req.body&&req.body.games)||{};const cfg=gamesCfg();
  for(const g of GAME_CATALOG)if(typeof incoming[g]==='boolean')cfg[g]=incoming[g];
  const c=casinoCfg();for(const g of CASINO_GAMES)if(typeof incoming['coin-'+g]==='boolean')c.games[g].enabled=incoming['coin-'+g];
  audit('games-config',JSON.stringify(gamesPublicCfg()));res.json({ok:true,games:gamesPublicCfg()});});


app.post('/admin/room-id',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(!hasPerm(auth,'room-id'))return res.status(403).json({ok:false,error:'ما عندك صلاحية تغيير آيدي الغرفة'});const fromId=String(req.body.fromId||'').trim(),toId=String(req.body.toId||'').trim().replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d));if(!roomRegistry[fromId])return res.status(404).json({ok:false,error:'الغرفة مو موجودة'});if((fromId==='1'||fromId==='2')&&auth.role!=='owner')return res.status(403).json({ok:false,error:'غرفة 1 و2 بس المالك بيغير آيديها'});if(!/^[0-9]{1,10}$/.test(toId))return res.status(400).json({ok:false,error:'الآيدي الجديد لازم أرقام بس'});if(roomRegistry[toId]||((authAccounts[toId]||accounts[toId]||toId==='1'||toId==='2')&&!(auth.role==='owner'&&(toId==='1'||toId==='2'))))return res.status(409).json({ok:false,error:'الآيدي مستخدم، اختار غيره'});roomRegistry[toId]={...roomRegistry[fromId],roomId:toId,updatedAt:Date.now()};delete roomRegistry[fromId];audit('room-id',fromId+'->'+toId);res.json({ok:true,id:toId})});
app.post('/admin/room-delete',(req,res)=>{const auth=requireAuth(req,res);if(!hasPerm(auth,'room-delete'))return res.status(403).json({ok:false});const id=String(req.body.id||'');if((id==='1'||id==='2')&&auth.role!=='owner')return res.status(403).json({ok:false,error:'غرفة 1 و2 محمية للمالك'});const rr=roomRegistry[id];if(!rr)return res.status(404).json({ok:false,error:'room not found'}); /* AUDIT5 */
 tombstoneRoom(id,rr.ownerId,rr.name);delete roomRegistry[id];
 try{ for(const key of [id,'hala-room-'+id]){ io.to(key).emit('room-closed',{roomId:id,by:String(auth.id),deleted:true,at:Date.now()}); io.in(key).socketsLeave(key); } }catch(e){}
 delete rooms[id]; delete rooms['hala-room-'+id]; emitPresence(id);
 scheduleSave();audit('room-delete',id);res.json({ok:true})});
setTimeout(()=>{if(authAccounts['468972']&&!authAccounts['2000']){authAccounts['2000']=authAccounts['468972'];delete authAccounts['468972'];if(accounts['468972']){accounts['2000']=accounts['468972'];delete accounts['468972']}accounts['2000']=accounts['2000']||{coins:0};accounts['2000'].grants=[...new Set([...(accounts['2000'].grants||[]),'vip5','chess-king'])];accounts['2000'].vip=5;rememberIdAlias('468972','2000');scheduleSave()}},3000);
app.get('/admin/status', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); res.json({ok:true,uptime:process.uptime(),rooms:Object.keys(rooms).length,registryRooms:Object.keys(roomRegistry).length,users:Object.keys(authAccounts).length,reports:reports.filter(r=>r.status==='open').length,ledger:ledger.length}); });

setTimeout(()=>{for(const k of Object.keys(roomRegistry))if(roomRegistry[k].ownerId==='2'||roomRegistry[k].ownerId==='162820'||roomRegistry[k].ownerName==='Walaa')delete roomRegistry[k];scheduleSave();if(false&&authAccounts['2']&&!roomRegistry['2']){roomRegistry['2']={roomId:'2',name:'قعدة روقان',ownerId:'2',ownerName:authAccounts['2'].name||'Walaa',category:'chat',updatedAt:Date.now()};scheduleSave();}},3000);
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: halaOrigin, methods: ['GET', 'POST'] }, maxHttpBufferSize: 1e6 });
io.use((socket,next)=>{ try{ const hs=socket.handshake||{}; const t=(hs.auth&&hs.auth.token)||(hs.query&&hs.query.token)||'';
  const a=t?verifyToken(t):null;
  let bid=(a&&String(a.id)!=='1'&&isBanned(a.id))?String(a.id):null;
  if(!bid) bid=bannedIdentityClaim({userId:(hs.auth&&hs.auth.userId)||(hs.query&&hs.query.userId),name:(hs.auth&&hs.auth.name)||(hs.query&&hs.query.name)});
  if(bid){ const e=new Error('account banned'); e.data={error:'account banned',message:'حسابك محظور حالياً',banUntil:(isBanned(bid)||{}).until||null}; return next(e); }
 }catch(err){} next(); }); /* HALA_BAN_FIX7_V1 */
/* HALA_BAN_FIX_V1: ban kicks live sockets out of rooms/seats immediately */
function kickBannedSockets(id){ const uid=String(id); for(const sock of io.sockets.sockets.values()){
    let mine=String(sock.data&&sock.data.userId||'')===uid;
    if(!mine){ for(const room of Object.values(rooms)){ const u=room.users.get(sock.id);
      if(u&&(String(u.userId||'')===uid||bannedIdentityClaim({userId:u.userId,name:u.name})===uid)){ mine=true; break; } } }
    if(!mine) continue; /* HALA_BAN_FIX7_V1 */ try{sock.emit('account-banned',{ok:false,error:'account banned',message:'حسابك محظور حالياً',banUntil:(banned[uid]&&banned[uid].until)||null});}catch(e){} for(const [roomId,room] of Object.entries(rooms)){ const u=room.users.get(sock.id); if(u){ if(u.seat!==null&&u.seat!==undefined) room.seats[u.seat]=null; room.users.delete(sock.id); io.to(roomId).emit('user-left',{id:sock.id,name:u.name,roomId}); io.to(roomId).emit('seats',room.seats,{roomId}); emitPresence(roomId); if(room.users.size===0) delete rooms[roomId]; } } setTimeout(()=>{try{sock.disconnect(true);}catch(e){}},50); } }

const _presenceTimers={}; function emitPresence(roomKey){ try{ const rid=String(roomKey||'').replace(/^hala-room-/,''); if(_presenceTimers[rid])return; _presenceTimers[rid]=setTimeout(()=>{delete _presenceTimers[rid]; try{io.to('hala-presence').emit('room-presence',{roomId:rid,listeners:liveListeners(rid),at:Date.now()});io.to('hala-presence-guest').emit('room-presence',{roomId:rid,listeners:liveListeners(rid),at:Date.now()});}catch(e){} /* AUDIT5 counts only for guests */},1000); if(_presenceTimers[rid].unref)_presenceTimers[rid].unref(); }catch(e){} } /* AUDIT5 coalesced, lobby only */
function notifyBalance(userId, amount, type) {
  try {
    const a = accounts[String(userId)];
    if (!a) return;
    a.updatedAt = Date.now();
    io.to('user:' + String(userId)).emit('balance-update', { userId: String(userId), coins: a.coins, diamonds: Math.max(0,Math.floor(Number(a.diamonds)||0)), amount: Math.floor(Number(amount) || 0), type: type || 'topup', at: Date.now() });
  } catch (e) { /* push is best-effort; the 15s client poll is the fallback */ }
}
function getRoom(roomId) {
  if (!rooms[roomId]) rooms[roomId] = { users: new Map(), seats: Array(MAX_SEATS).fill(null) };
  return rooms[roomId];
}

/* ===== HALA_ROOM_SONG_V1: أغنية الغرفة — واحد بيشغّل والكل بيسمع =====
   الحالة بالذاكرة بس (متل الغرف الحية). الأغنية رابط https صوتي:
   إما من قسم الأغاني بلوحة التحكم (/content/songs) أو رابط بيلصقه
   المستخدم. ملف MP3 من الجهاز ما بينبعت للباقيين (رابطه محلي بس). */
const roomSongs = {}; // roomKey -> {songId,title,url,by,byId,controllerSid,playing,position,startedAt,updatedAt}
function roomSongPublic(roomKey){
  const st = roomSongs[roomKey];
  if(!st) return null;
  const pos = st.playing ? st.position + Math.max(0,(Date.now()-st.startedAt)/1000) : st.position;
  return { roomId:roomKey, songId:st.songId||null, title:st.title, url:st.url,
           by:st.by, byId:st.byId||null, playing:!!st.playing,
           position:Math.round(pos*10)/10, serverNow:Date.now(), updatedAt:st.updatedAt };
}
function roomSongBroadcast(roomKey){
  io.to(roomKey).emit('room-song', roomSongPublic(roomKey) || { roomId:roomKey, playing:false, stopped:true, serverNow:Date.now() });
}
function roomSongCanControl(st, socket, userId){
  if(!st) return true;
  if(st.controllerSid === socket.id) return true;
  if(userId && st.byId && String(userId) === String(st.byId)) return true;
  /* المشغّل طلع/انقطع: أي حدا بالغرفة بيقدر يوقف أو يبدّل */
  return !(st.controllerSid && io.sockets.sockets.has(st.controllerSid));
}


/* ===== Stage 1 online games: chess + ludo (server-authoritative) =====
   Tables live in memory on this server instance. Every move/dice roll is
   validated here; clients only send intentions (from/to, piece index). */
/* HALA_YOUTUBE_FOLLOW_V1: يوتيوب الغرفة — واحد بيشغّل والكل بيتفرج سوا.
   الحالة بالذاكرة متل الأغاني. المشغّل الرسمي المضمّن عند العميل،
   والخادم بيزامن الفيديو والموضع والإيقاف وقائمة الانتظار والتصويت. */
const roomYoutube = {}; // roomKey -> {videoId,title,by,byId,playing,position,startedAt,updatedAt,queue:[]}
function parseYoutubeId(input){
  let s=String(input||'').trim().slice(0,1000);
  if(/^[A-Za-z0-9_-]{11}$/.test(s))return s;
  const found=s.match(/https?:\/\/[^\s"'<>]+|(?:www\.|m\.|music\.)?(?:youtube\.com|youtube-nocookie\.com|youtu\.be)\/[^\s"'<>]+/i);
  if(found)s=found[0].replace(/[),.;]+$/,'');
  if(!/^https?:\/\//i.test(s))s='https://'+s;
  let u; try{u=new URL(s);}catch(e){return null;}
  if(u.protocol!=='https:'&&u.protocol!=='http:')return null;
  const h=u.hostname.toLowerCase();
  let id=null;
  if(h==='youtu.be'||h.endsWith('.youtu.be'))id=u.pathname.split('/').filter(Boolean)[0];
  else if(h==='youtube.com'||h.endsWith('.youtube.com')||h==='youtube-nocookie.com'||h.endsWith('.youtube-nocookie.com')){
    id=u.searchParams.get('v');
    if(!id){const m=u.pathname.match(/\/(?:shorts|live|embed|v|clip)\/([A-Za-z0-9_-]{11})/);id=m&&m[1];}
  }
  id=id&&decodeURIComponent(id).split(/[?&#/]/)[0];
  return id&&/^[A-Za-z0-9_-]{11}$/.test(id)?id:null;
}
function roomYoutubePublic(roomKey){
  const st=roomYoutube[roomKey];
  if(!st)return null;
  const pos=st.videoId&&st.playing?st.position+Math.max(0,(Date.now()-st.startedAt)/1000):(st.position||0);
  return {roomId:roomKey,videoId:st.videoId||null,title:st.title||'',by:st.by||'',byId:st.byId||null,
    playing:!!(st.videoId&&st.playing),position:Math.round(pos*10)/10,serverNow:Date.now(),updatedAt:st.updatedAt,
    queue:(st.queue||[]).map(q=>({qid:q.qid,videoId:q.videoId,title:q.title||'',by:q.by,byId:q.byId,
      votes:(q.votes||[]).length,voters:q.votes||[],at:q.at}))};
}
function roomYoutubeBroadcast(roomKey){
  io.to(roomKey).emit('room-youtube',roomYoutubePublic(roomKey)||
    {roomId:roomKey,videoId:null,playing:false,stopped:true,queue:[],serverNow:Date.now()});
}
function roomYoutubePlay(roomKey,item,by,byId){
  const prev=roomYoutube[roomKey]||{queue:[]};
  roomYoutube[roomKey]={videoId:item.videoId,title:String(item.title||'').slice(0,120),
    by,byId,playing:true,position:0,startedAt:Date.now(),updatedAt:Date.now(),queue:prev.queue||[]};
  youtubeLog.push({roomId:String(roomKey).replace(/^hala-room-/,''),videoId:item.videoId,
    title:String(item.title||'').slice(0,120),by,byId:byId||null,at:Date.now()});
  if(youtubeLog.length>1000)youtubeLog=youtubeLog.slice(-1000);
  scheduleSave(); roomYoutubeBroadcast(roomKey);
}

const gameTables = new Map(); // id -> table
const GAME_SAFE = new Set([0,8,13,21,26,34,39,47]);
function gameIdentity(socket, payload={}){
  const auth = verifyToken(payload.token);
  if(auth&&String(auth.id)!=='1'&&isBanned(auth.id)) return {id:'banned',name:'',banned:true}; /* HALA_BAN_FIX7_V1 */
  const _gc=bannedIdentityClaim(payload); if(_gc) return {id:'banned',name:'',banned:true};
  let name = String(payload.name || (auth && authAccounts[auth.id] && authAccounts[auth.id].name) || 'لاعب').replace(/[<>]/g,'').trim().slice(0,30)||'لاعب'; if(name==='محمد'&&String((auth&&auth.id)||'')!=='1') name='لاعب';
  if(auth && auth.id) return { id:String(auth.id), name };
  const gid = String(payload.guestId||'').replace(/[^a-zA-Z0-9_-]/g,'').slice(0,40);
  return { id:'guest:'+socket.id, name }; /* AUDIT4: client guestId cannot steal a seat */
}
function gameTableSummary(t){
  return { id:t.id, game:t.game, status:t.status, hostId:t.hostId, maxPlayers:t.maxPlayers,
    players:t.players.map(p=>({id:p.id,name:p.name,seat:p.seat,connected:p.connected})),
    spectators:t.spectators.size, winner:t.winner||null, result:t.result||null, createdAt:t.createdAt };
}
function gamePublicState(t){
  const s = gameTableSummary(t);
  s.turnSeat = t.turnSeat;
  if(t.game==='chess' && t.chess){
    const c=t.chess;
    s.chess={ board:c.board, turn:c.turn, history:c.history.slice(-80), check:c.check,
      clocks:gameChessClocks(t), legalMoves:(t.status==='playing'?gameChessLegal(c,c.turn).map(m=>({from:m.from,to:m.to,promotion:m.promotion||null})):[]),
      drawOfferBy:c.drawOfferBy||null };
  }
  if(t.game==='carrom' && t.carrom){
    const c=t.carrom;
    s.carrom={ pieces:c.pieces, scores:c.scores, pocketed:c.pocketed, queen:c.queen,
      lastShot:c.lastShot, shotCount:c.shotCount, turnDeadline:t.turnDeadline||null };
  }
  if(t.game==='ludo' && t.ludo){
    s.ludo={ pieces:t.ludo.pieces, dice:t.ludo.dice, awaitingMove:t.ludo.awaitingMove,
      legalPieces:t.ludo.legalPieces, lastRollBy:t.ludo.lastRollBy, turnDeadline:t.turnDeadline||null };
  }
  return s;
}
function gameBroadcast(t){
  io.to('game:'+t.id).emit('game:state', gamePublicState(t));
  io.emit('game:tables', [...gameTables.values()].filter(x=>x.status!=='finished').map(gameTableSummary));
}
function gameErr(socket,msg){ socket.emit('game:error',{message:msg}); }
function gameSeatOf(t,identityId){ return t.players.find(p=>p.id===identityId)||null; }
function gameFinish(t,winnerId,result){
  if(t.status==='finished') return; // finish (and its stats) exactly once
  t.status='finished'; t.winner=winnerId||null; t.result=result||'';
  t.finishedAt=Date.now();
  try{ gameStats(); const g=gameStatsStore.games[t.game]=gameStatsStore.games[t.game]||emptyGameStat();
    g.plays++; g.players+=(t.players?t.players.length:0); g.lastAt=t.finishedAt;
    if(winnerId) g.wins++; else g.draws++; scheduleSave(); }catch(e){}
  setTimeout(()=>{ gameTables.delete(t.id); io.emit('game:tables',[...gameTables.values()].filter(x=>x.status!=='finished').map(gameTableSummary)); }, 10*60*1000).unref?.();
  gameBroadcast(t);
}
/* ---- chess engine ---- */
function gameChessInit(){
  const back=['R','N','B','Q','K','B','N','R'];
  const board=Array(64).fill(null);
  for(let c=0;c<8;c++){ board[c]='b'+back[c]; board[8+c]='bP'; board[48+c]='wP'; board[56+c]='w'+back[c]; }
  return { board, turn:'w', castling:{wK:true,wQ:true,bK:true,bQ:true}, ep:null, halfmove:0,
    history:[], check:false, clocks:{w:600000,b:600000}, lastTick:Date.now(), drawOfferBy:null };
}
function gcRC(i){ return [Math.floor(i/8), i%8]; }
function gcIdx(r,c){ return r*8+c; }
function gcIn(r,c){ return r>=0&&r<8&&c>=0&&c<8; }
function gcAttacked(board,sq,by){
  const [r,c]=gcRC(sq);
  const pr = by==='w' ? r+1 : r-1; // a pawn attacking sq sits behind it
  for(const dc of [-1,1]) if(gcIn(pr,c+dc) && board[gcIdx(pr,c+dc)]===by+'P') return true;
  for(const [dr,dc] of [[-2,-1],[-2,1],[-1,-2],[-1,2],[1,-2],[1,2],[2,-1],[2,1]])
    if(gcIn(r+dr,c+dc) && board[gcIdx(r+dr,c+dc)]===by+'N') return true;
  for(let dr=-1;dr<=1;dr++) for(let dc=-1;dc<=1;dc++){ if(!dr&&!dc) continue;
    if(gcIn(r+dr,c+dc) && board[gcIdx(r+dr,c+dc)]===by+'K') return true; }
  const rays=[[-1,0,'RQ'],[1,0,'RQ'],[0,-1,'RQ'],[0,1,'RQ'],[-1,-1,'BQ'],[-1,1,'BQ'],[1,-1,'BQ'],[1,1,'BQ']];
  for(const [dr,dc,kinds] of rays){ let rr=r+dr,cc=c+dc;
    while(gcIn(rr,cc)){ const p=board[gcIdx(rr,cc)];
      if(p){ if(p[0]===by && kinds.includes(p[1])) return true; break; }
      rr+=dr; cc+=dc; } }
  return false;
}
function gcPseudo(c,color){
  const moves=[]; const board=c.board; const opp=color==='w'?'b':'w';
  const add=(from,to,extra)=>moves.push(Object.assign({from,to},extra||{}));
  for(let i=0;i<64;i++){ const p=board[i]; if(!p||p[0]!==color) continue;
    const [r,col]=gcRC(i); const kind=p[1];
    if(kind==='P'){
      const dir=color==='w'?-1:1, startRow=color==='w'?6:1, promoRow=color==='w'?0:7;
      const one=gcIdx(r+dir,col);
      if(gcIn(r+dir,col)&&!board[one]){
        if(r+dir===promoRow) for(const pr of ['Q','R','B','N']) add(i,one,{promotion:pr});
        else add(i,one);
        const two=gcIdx(r+2*dir,col);
        if(r===startRow&&!board[two]) add(i,two,{double:true});
      }
      for(const dc of [-1,1]){ if(!gcIn(r+dir,col+dc)) continue; const to=gcIdx(r+dir,col+dc);
        if(board[to]&&board[to][0]===opp){ if(r+dir===promoRow) for(const pr of ['Q','R','B','N']) add(i,to,{promotion:pr}); else add(i,to); }
        else if(c.ep===to) add(i,to,{ep:true});
      }
    } else if(kind==='N'||kind==='K'){
      const ds=kind==='N'?[[-2,-1],[-2,1],[-1,-2],[-1,2],[1,-2],[1,2],[2,-1],[2,1]]
        :[[-1,-1],[-1,0],[-1,1],[0,-1],[0,1],[1,-1],[1,0],[1,1]];
      for(const [dr,dc] of ds){ if(!gcIn(r+dr,col+dc)) continue; const to=gcIdx(r+dr,col+dc);
        if(!board[to]||board[to][0]===opp) add(i,to); }
      if(kind==='K'){
        const home=color==='w'?60:4;
        if(i===home&&!gcAttacked(board,home,opp)){
          const sides=[['K',home+3,home+1,home+2,[home+1,home+2]],['Q',home-4,home-1,home-2,[home-1,home-2,home-3]]];
          for(const [side,rookSq,passSq,toSq,empty] of sides){
            if(c.castling[color+side]&&board[rookSq]===color+'R'&&empty.every(s=>!board[s])
              &&!gcAttacked(board,passSq,opp)&&!gcAttacked(board,toSq,opp))
              add(i,toSq,{castle:side});
          }
        }
      }
    } else {
      const ds=kind==='B'?[[-1,-1],[-1,1],[1,-1],[1,1]]
        :kind==='R'?[[-1,0],[1,0],[0,-1],[0,1]]
        :[[-1,-1],[-1,0],[-1,1],[0,-1],[0,1],[1,-1],[1,0],[1,1]];
      for(const [dr,dc] of ds){ let rr=r+dr,cc=col+dc;
        while(gcIn(rr,cc)){ const to=gcIdx(rr,cc);
          if(!board[to]) add(i,to);
          else { if(board[to][0]===opp) add(i,to); break; }
          rr+=dr; cc+=dc; } }
    }
  }
  return moves;
}
function gcApply(c,m){
  const n={ board:c.board.slice(), turn:c.turn==='w'?'b':'w', castling:Object.assign({},c.castling),
    ep:null, halfmove:c.halfmove+1, history:c.history, check:false,
    clocks:c.clocks, lastTick:c.lastTick, drawOfferBy:null };
  const p=n.board[m.from], color=p[0];
  const captured=m.ep ? n.board[m.to+(color==='w'?8:-8)] : n.board[m.to];
  if(p[1]==='P'||captured) n.halfmove=0;
  if(m.ep) n.board[m.to+(color==='w'?8:-8)]=null;
  n.board[m.to]=m.promotion?color+m.promotion:p;
  n.board[m.from]=null;
  if(m.castle){ const home=color==='w'?60:4;
    if(m.castle==='K'){ n.board[home+1]=color+'R'; n.board[home+3]=null; }
    else { n.board[home-1]=color+'R'; n.board[home-4]=null; } }
  if(p===color+'K'){ n.castling[color+'K']=false; n.castling[color+'Q']=false; }
  const rookHomes={56:'wQ',63:'wK',0:'bQ',7:'bK'};
  if(rookHomes[m.from]) n.castling[rookHomes[m.from]]=false;
  if(rookHomes[m.to]) n.castling[rookHomes[m.to]]=false;
  if(m.double) n.ep=(m.from+m.to)/2;
  return n;
}
function gameChessLegal(c,color){
  const opp=color==='w'?'b':'w';
  return gcPseudo(c,color).filter(m=>{
    const n=gcApply(c,m); const king=n.board.indexOf(color+'K');
    return king>=0&&!gcAttacked(n.board,king,opp);
  });
}
function gameChessClocks(t){
  const c=t.chess; if(!c) return null;
  const out=Object.assign({},c.clocks);
  if(t.status==='playing') out[c.turn]=Math.max(0,out[c.turn]-(Date.now()-c.lastTick));
  return out;
}
function gcSquareName(i){ return 'abcdefgh'[i%8]+(8-Math.floor(i/8)); }
/* ---- ludo engine ---- */
function gameLudoInit(n){ return { pieces:Array.from({length:n},()=>[ -1,-1,-1,-1 ]), dice:null,
  awaitingMove:false, legalPieces:[], lastRollBy:null, sixStreak:0 }; }
function glLegal(t,seat,roll){
  const out=[];
  t.ludo.pieces[seat].forEach((pos,i)=>{
    if(pos===56) return;
    if(pos===-1){ if(roll===6) out.push(i); }
    else if(pos+roll<=56) out.push(i);
  });
  return out;
}
function glNextSeat(t,from){
  for(let k=1;k<=t.players.length;k++){ const s=(from+k)%t.players.length;
    if(!t.players[s].eliminated) return s; }
  return from;
}
function glAdvance(t,extra){
  t.ludo.dice=null; t.ludo.awaitingMove=false; t.ludo.legalPieces=[];
  if(!extra){ t.turnSeat=glNextSeat(t,t.turnSeat); t.ludo.sixStreak=0; }
  t.turnDeadline=Date.now()+45000;
}

/* ---- carrom engine (server-authoritative physics) ----
   Board coordinates are 0..100 on both axes. The client only sends the
   striker position, angle and power; every collision, pocket and point is
   simulated here and replayed to both players as animation frames. */
const CARROM_POCKETS=[[4,4],[96,4],[4,96],[96,96]];
function gameCarromInit(){
  const pieces=[]; let id=0;
  pieces.push({id:id++,kind:'queen',x:50,y:50,r:3.0,active:true});
  // Inner ring: alternating black/white around the queen.
  for(let i=0;i<6;i++){ const a=i*Math.PI/3;
    pieces.push({id:id++,kind:i%2?'white':'black',x:50+Math.cos(a)*6.3,y:50+Math.sin(a)*6.3,r:3.0,active:true}); }
  // Outer ring completes 9 white + 9 black.
  for(let i=0;i<12;i++){ const a=(i+0.5)*Math.PI/6;
    pieces.push({id:id++,kind:i%2?'black':'white',x:50+Math.cos(a)*12.1,y:50+Math.sin(a)*12.1,r:3.0,active:true}); }
  return { pieces, scores:[0,0], pocketed:[{white:0,black:0},{white:0,black:0}],
    queen:{state:'board',by:null}, lastShot:null, shotCount:0 };
}
function carromPocketedAt(x,y,r){
  return CARROM_POCKETS.some(([px,py])=>Math.hypot(x-px,y-py)<5.2);
}
function carromReturnPiece(c,kind){
  const piece=c.pieces.find(x=>x.kind===kind&&!x.active);
  if(!piece) return false;
  // Return to the centre, or the nearest free spot around it.
  const spots=[[50,50],[50,44],[50,56],[44,50],[56,50],[44,44],[56,56],[44,56],[56,44]];
  for(const [x,y] of spots){
    if(c.pieces.every(o=>!o.active||Math.hypot(o.x-x,o.y-y)>3.8)){
      piece.x=x; piece.y=y; piece.active=true; return true;
    }
  }
  piece.x=50; piece.y=50; piece.active=true; return true;
}
function carromSimulate(c,seat,strikerX,angleDeg,power){
  const bodies=c.pieces.filter(x=>x.active).map(x=>({id:x.id,kind:x.kind,x:x.x,y:x.y,vx:0,vy:0,r:x.r,m:1,active:true}));
  const baseY=seat===0?84.5:15.5;
  const rad=angleDeg*Math.PI/180;
  const dirY=seat===0?-1:1;
  const speed=24+power*0.95; // power 10..100 -> 39.5..143 units/sec
  const striker={id:-1,kind:'striker',x:strikerX,y:baseY,
    vx:Math.sin(rad)*speed,vy:dirY*Math.cos(rad)*speed,r:3.55,m:1.8,active:true};
  bodies.push(striker);
  const frames=[]; const pocketed=[];
  const dt=1/120; let quietSteps=0;
  const snapshot=()=>frames.push(bodies.map(b=>[b.id,b.active?Math.round(b.x*100)/100:-1,b.active?Math.round(b.y*100)/100:-1]));
  snapshot();
  for(let step=0;step<120*5;step++){
    let moving=false;
    for(const b of bodies){
      if(!b.active) continue;
      const sp=Math.hypot(b.vx,b.vy);
      if(sp>2.2) moving=true;
      b.x+=b.vx*dt; b.y+=b.vy*dt;
      const damp=Math.exp(-1.9*dt); b.vx*=damp; b.vy*=damp;
      if(Math.hypot(b.vx,b.vy)<2.2){ b.vx=0; b.vy=0; }
      if(carromPocketedAt(b.x,b.y,b.r)){
        b.active=false; b.vx=0; b.vy=0; pocketed.push(b.kind); continue;
      }
      if(b.x<b.r){ b.x=b.r; b.vx=Math.abs(b.vx)*0.82; }
      if(b.x>100-b.r){ b.x=100-b.r; b.vx=-Math.abs(b.vx)*0.82; }
      if(b.y<b.r){ b.y=b.r; b.vy=Math.abs(b.vy)*0.82; }
      if(b.y>100-b.r){ b.y=100-b.r; b.vy=-Math.abs(b.vy)*0.82; }
    }
    // Elastic circle collisions (with slight energy loss).
    for(let i=0;i<bodies.length;i++) for(let j=i+1;j<bodies.length;j++){
      const a=bodies[i],b=bodies[j];
      if(!a.active||!b.active) continue;
      let dx=b.x-a.x,dy=b.y-a.y; const min=a.r+b.r; let d=Math.hypot(dx,dy);
      if(d===0){ dx=0.01; dy=0; d=0.01; }
      if(d>=min) continue;
      const nx=dx/d,ny=dy/d,overlap=(min-d)/2;
      a.x-=nx*overlap; a.y-=ny*overlap; b.x+=nx*overlap; b.y+=ny*overlap;
      const rvx=b.vx-a.vx,rvy=b.vy-a.vy,vel=rvx*nx+rvy*ny;
      if(vel>=0) continue;
      const impulse=-(1+0.92)*vel/(1/a.m+1/b.m);
      a.vx-=impulse*nx/a.m; a.vy-=impulse*ny/a.m;
      b.vx+=impulse*nx/b.m; b.vy+=impulse*ny/b.m;
      moving=true;
    }
    if(step%6===5) snapshot();
    quietSteps=moving?0:quietSteps+1;
    if(step>30&&quietSteps>20) break;
  }
  snapshot();
  // Commit final coin positions; striker never persists on the board.
  for(const b of bodies){
    if(b.kind==='striker') continue;
    const piece=c.pieces.find(x=>x.id===b.id);
    piece.x=Math.round(b.x*100)/100; piece.y=Math.round(b.y*100)/100; piece.active=b.active;
  }
  return { frames, pocketed };
}
function carromApplyShot(t,seat,strikerX,angle,power){
  const c=t.carrom;
  const ownKind=seat===0?'white':'black';
  const otherKind=seat===0?'black':'white';
  const queenWasPending=c.queen.state==='pending'&&c.queen.by===seat;
  const {frames,pocketed}=carromSimulate(c,seat,strikerX,angle,power);
  c.shotCount++;
  const ownPocketed=pocketed.filter(k=>k===ownKind).length;
  const otherPocketed=pocketed.filter(k=>k===otherKind).length;
  const queenPocketed=pocketed.includes('queen');
  const strikerPocketed=pocketed.includes('striker');
  c.pocketed[seat][ownKind]+=ownPocketed;
  c.pocketed[1-seat][otherKind]+=otherPocketed;
  c.scores[seat]+=ownPocketed*10;
  c.scores[1-seat]+=otherPocketed*10;
  let note='';
  // Queen: pocketing her must be covered by pocketing an own coin on the
  // same or the next shot, otherwise she returns to the centre.
  if(queenPocketed){
    if(ownPocketed>0&&!strikerPocketed){
      c.queen={state:'covered',by:seat}; c.scores[seat]+=50; note='الملكة انغطت 👑 +50';
    } else {
      c.queen={state:'pending',by:seat}; note='نزّلت الملكة 👑 — غطّيها بقطعة من لونك بالضربة الجاية';
    }
  } else if(queenWasPending){
    if(ownPocketed>0&&!strikerPocketed){
      c.queen={state:'covered',by:seat}; c.scores[seat]+=50; note='غطيت الملكة 👑 +50';
    } else {
      carromReturnPiece(c,'queen'); c.queen={state:'board',by:null};
      note='ما تغطت الملكة، رجعت للوسط';
    }
  }
  if(strikerPocketed){
    c.scores[seat]-=10;
    // Foul: one own pocketed coin returns, if there is one.
    if(c.pocketed[seat][ownKind]>0){
      c.pocketed[seat][ownKind]--; c.scores[seat]-=10; carromReturnPiece(c,ownKind);
    }
    if(c.queen.state==='pending'&&c.queen.by===seat){
      carromReturnPiece(c,'queen'); c.queen={state:'board',by:null};
    }
    note=(note?note+' · ':'')+'فاول: المضرب نزل بالجيب ‎-10‎';
  }
  c.lastShot={ seat, strikerX, angle, power, frames, pocketed, note, at:Date.now(), shotId:c.shotCount };
  const coinsLeft=c.pieces.filter(x=>x.active&&x.kind!=='queen').length;
  if(coinsLeft===0){
    // A pending queen at the end is not covered, so she scores nothing.
    if(c.queen.state==='pending') c.queen={state:'board',by:null};
    if(c.scores[0]===c.scores[1]) return gameFinish(t,null,'تعادل بالكيرم '+c.scores[0]+' - '+c.scores[1]+' 🤝');
    const winnerSeat=c.scores[0]>c.scores[1]?0:1;
    return gameFinish(t,t.players[winnerSeat].id,
      'فاز '+t.players[winnerSeat].name+' بالكيرم 🏆 '+c.scores[winnerSeat]+' - '+c.scores[1-winnerSeat]);
  }
  const keepTurn=ownPocketed>0&&!strikerPocketed;
  if(!keepTurn) t.turnSeat=1-seat;
  t.turnDeadline=Date.now()+60000;
  gameBroadcast(t);
}

function gameStartTable(t){
  t.status='playing'; t.turnSeat=0; t.startedAt=Date.now();
  if(t.game==='chess'){ t.chess=gameChessInit(); }
  else if(t.game==='carrom'){ t.carrom=gameCarromInit(); t.turnDeadline=Date.now()+60000; }
  else { t.ludo=gameLudoInit(t.players.length); t.turnDeadline=Date.now()+45000; }
  gameBroadcast(t);
}
/* timers: chess clocks, ludo turn deadline, disconnect grace */
setInterval(()=>{
  const now=Date.now();
  for(const t of [...gameTables.values()]){
    if(t.status!=='playing') continue;
    if(t.game==='chess'&&t.chess){
      const clocks=gameChessClocks(t);
      if(clocks[t.chess.turn]<=0){
        const winnerSeat=t.chess.turn==='w'?1:0;
        gameFinish(t,t.players[winnerSeat]&&t.players[winnerSeat].id,'انتهى الوقت ⏰');
        continue;
      }
    }
    if(t.game==='ludo'&&t.turnDeadline&&now>t.turnDeadline){
      glAdvance(t,false); gameBroadcast(t); continue;
    }
    if(t.game==='carrom'&&t.turnDeadline&&now>t.turnDeadline){
      t.turnSeat=1-t.turnSeat; t.turnDeadline=now+60000; gameBroadcast(t); continue;
    }
    for(const p of t.players){
      if(!p.connected&&p.disconnectedAt&&now-p.disconnectedAt>60000&&!p.eliminated){
        if(t.game==='chess'||t.game==='carrom'){
          const other=t.players.find(x=>x.id!==p.id);
          gameFinish(t,other&&other.id,'انقطع الخصم أكثر من دقيقة');
        } else {
          p.eliminated=true; t.ludo.pieces[p.seat]=[-1,-1,-1,-1];
          const alive=t.players.filter(x=>!x.eliminated);
          if(alive.length<=1) gameFinish(t,alive[0]&&alive[0].id,'انقطع باقي اللاعبين');
          else { if(t.turnSeat===p.seat) glAdvance(t,false); gameBroadcast(t); }
        }
        break;
      }
    }
  }
},1000).unref?.();

function attachGameHandlers(socket){
  let myGameId=null; // table id this socket is in
  socket.on('game:list',()=>socket.emit('game:tables',
    [...gameTables.values()].filter(x=>x.status!=='finished').map(gameTableSummary)));
  socket.on('game:create',(payload={})=>{
    const game=['ludo','carrom'].includes(payload.game)?payload.game:'chess';
    if(!gameEnabled('online-'+game)) return gameErr(socket,'هاللعبة موقوفة حالياً من الإدارة');
    const me=gameIdentity(socket,payload); if(me.banned) return gameErr(socket,'حسابك محظور حالياً'); if(gameTables.size>=200) return gameErr(socket,'طاولات اللعب مليانة حالياً'); /* AUDIT4 */
    for(const t of gameTables.values())
      if(t.status!=='finished'&&gameSeatOf(t,me.id)) return gameErr(socket,'أنت أصلاً على طاولة لعب — اخرج منها أولاً');
    let maxPlayers=game==='ludo'?Math.min(4,Math.max(2,Number(payload.maxPlayers)||4)):2;
    let id; do{ id=String(100000+crypto.randomInt(900000)); }while(gameTables.has(id));
    const t={ id, game, status:'waiting', hostId:me.id, maxPlayers, createdAt:Date.now(),
      players:[{id:me.id,name:me.name,seat:0,socketId:socket.id,connected:true}],
      spectators:new Set(), turnSeat:0, winner:null, result:null };
    gameTables.set(id,t); myGameId=id; socket.join('game:'+id);
    gameBroadcast(t); socket.emit('game:state', gamePublicState(t));
  });
  socket.on('game:join',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||''));
    if(!t) return gameErr(socket,'الطاولة ما انوجدت');
    const me=gameIdentity(socket,payload); if(me.banned) return gameErr(socket,'حسابك محظور حالياً'); if(gameTables.size>=200) return gameErr(socket,'طاولات اللعب مليانة حالياً'); /* AUDIT4 */
    const existing=gameSeatOf(t,me.id);
    myGameId=t.id; socket.join('game:'+t.id);
    if(existing){ existing.socketId=socket.id; existing.connected=true; existing.disconnectedAt=null; existing.name=me.name; }
    else if(!gameEnabled('online-'+t.game)){ myGameId=null; socket.leave('game:'+t.id); return gameErr(socket,'هاللعبة موقوفة حالياً من الإدارة'); }
    else if(t.status==='waiting'&&t.players.length<t.maxPlayers){
      t.players.push({id:me.id,name:me.name,seat:t.players.length,socketId:socket.id,connected:true});
      if(t.game!=='ludo'&&t.players.length===2){ gameStartTable(t); return; }
    } else t.spectators.add(socket.id);
    gameBroadcast(t);
    socket.emit('game:state', gamePublicState(t));
  });
  socket.on('game:start',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||myGameId||'')); if(!t) return;
    const me=gameIdentity(socket,payload); if(me.banned) return gameErr(socket,'حسابك محظور حالياً'); if(gameTables.size>=200) return gameErr(socket,'طاولات اللعب مليانة حالياً'); /* AUDIT4 */
    if(t.hostId!==me.id) return gameErr(socket,'بس صاحب الطاولة بيبدأ');
    if(t.status!=='waiting') return;
    if(t.players.length<2) return gameErr(socket,'بدك لاعب تاني على الأقل');
    gameStartTable(t);
  });
  socket.on('game:leave',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||myGameId||'')); if(!t) return;
    const me=gameIdentity(socket,payload); if(me.banned) return gameErr(socket,'حسابك محظور حالياً'); if(gameTables.size>=200) return gameErr(socket,'طاولات اللعب مليانة حالياً'); /* AUDIT4 */
    const p=gameSeatOf(t,me.id);
    socket.leave('game:'+t.id); t.spectators.delete(socket.id);
    if(myGameId===t.id) myGameId=null;
    if(!p){ gameBroadcast(t); return; }
    if(t.status==='waiting'){
      t.players=t.players.filter(x=>x.id!==me.id);
      t.players.forEach((x,i)=>x.seat=i);
      if(!t.players.length){ gameTables.delete(t.id); io.emit('game:tables',[...gameTables.values()].filter(x=>x.status!=='finished').map(gameTableSummary)); return; }
      if(t.hostId===me.id) t.hostId=t.players[0].id;
      gameBroadcast(t); return;
    }
    if(t.status==='playing'){
      if(t.game==='chess'||t.game==='carrom'){ const other=t.players.find(x=>x.id!==me.id);
        gameFinish(t,other&&other.id,'انسحب '+p.name); return; }
      p.eliminated=true; p.connected=false; t.ludo.pieces[p.seat]=[-1,-1,-1,-1];
      const alive=t.players.filter(x=>!x.eliminated);
      if(alive.length<=1){ gameFinish(t,alive[0]&&alive[0].id,'انسحب باقي اللاعبين'); return; }
      if(t.turnSeat===p.seat) glAdvance(t,false);
      gameBroadcast(t);
    }
  });
  socket.on('chess:move',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||myGameId||''));
    if(!t||t.game!=='chess'||t.status!=='playing') return;
    const me=gameIdentity(socket,payload); if(me.banned) return gameErr(socket,'حسابك محظور حالياً'); if(gameTables.size>=200) return gameErr(socket,'طاولات اللعب مليانة حالياً'); /* AUDIT4 */ const p=gameSeatOf(t,me.id); if(!p) return;
    const color=p.seat===0?'w':'b'; const c=t.chess;
    if(c.turn!==color) return gameErr(socket,'مو دورك');
    const clocks=gameChessClocks(t);
    if(clocks[color]<=0){ const other=t.players.find(x=>x.id!==me.id);
      return gameFinish(t,other&&other.id,'انتهى الوقت ⏰'); }
    const from=Number(payload.from), to=Number(payload.to);
    const promo=String(payload.promotion||'Q').toUpperCase();
    const move=gameChessLegal(c,color).find(m=>m.from===from&&m.to===to&&(!m.promotion||m.promotion===promo));
    if(!move) return gameErr(socket,'حركة غير قانونية');
    c.clocks=clocks; c.lastTick=Date.now();
    const piece=c.board[from];
    const notation=(piece[1]==='P'?'':piece[1])+gcSquareName(from)+(c.board[to]||move.ep?'x':'-')+gcSquareName(to)+(move.promotion?'='+move.promotion:'');
    const next=gcApply(c,move);
    next.clocks=c.clocks; next.lastTick=Date.now();
    next.history=c.history.concat([notation]);
    const opp=color==='w'?'b':'w';
    const oppKing=next.board.indexOf(opp+'K');
    next.check=gcAttacked(next.board,oppKing,color);
    t.chess=next; t.turnSeat=opp==='w'?0:1;
    const oppMoves=gameChessLegal(next,opp);
    if(!oppMoves.length){
      if(next.check) return gameFinish(t,me.id,'كش ملك ♟️ فاز '+p.name);
      return gameFinish(t,null,'تعادل — جمود');
    }
    if(next.halfmove>=100) return gameFinish(t,null,'تعادل — ٥٠ حركة بدون أكل أو بيدق');
    gameBroadcast(t);
  });
  socket.on('chess:draw',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||myGameId||''));
    if(!t||t.game!=='chess'||t.status!=='playing') return;
    const me=gameIdentity(socket,payload); if(me.banned) return gameErr(socket,'حسابك محظور حالياً'); if(gameTables.size>=200) return gameErr(socket,'طاولات اللعب مليانة حالياً'); /* AUDIT4 */ const p=gameSeatOf(t,me.id); if(!p) return;
    if(t.chess.drawOfferBy&&t.chess.drawOfferBy!==me.id) return gameFinish(t,null,'تعادل باتفاق الطرفين 🤝');
    t.chess.drawOfferBy=me.id; gameBroadcast(t);
  });

  socket.on('carrom:shot',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||myGameId||''));
    if(!t||t.game!=='carrom'||t.status!=='playing') return;
    const me=gameIdentity(socket,payload); if(me.banned) return gameErr(socket,'حسابك محظور حالياً'); if(gameTables.size>=200) return gameErr(socket,'طاولات اللعب مليانة حالياً'); /* AUDIT4 */ const p=gameSeatOf(t,me.id); if(!p) return;
    if(t.turnSeat!==p.seat) return gameErr(socket,'مو دورك');
    const strikerX=Number(payload.strikerX), angle=Number(payload.angle), power=Number(payload.power);
    if(!Number.isFinite(strikerX)||strikerX<20||strikerX>80) return gameErr(socket,'مكان المضرب غير صحيح');
    if(!Number.isFinite(angle)||angle<-82||angle>82) return gameErr(socket,'زاوية الضربة غير صحيحة');
    if(!Number.isFinite(power)||power<10||power>100) return gameErr(socket,'قوة الضربة غير صحيحة');
    carromApplyShot(t,p.seat,strikerX,angle,power);
  });
  socket.on('ludo:roll',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||myGameId||''));
    if(!t||t.game!=='ludo'||t.status!=='playing') return;
    const me=gameIdentity(socket,payload); if(me.banned) return gameErr(socket,'حسابك محظور حالياً'); if(gameTables.size>=200) return gameErr(socket,'طاولات اللعب مليانة حالياً'); /* AUDIT4 */ const p=gameSeatOf(t,me.id); if(!p) return;
    if(t.turnSeat!==p.seat) return gameErr(socket,'مو دورك');
    if(t.ludo.awaitingMove) return gameErr(socket,'حرّك قطعة أولاً');
    const roll=1+crypto.randomInt(6);
    t.ludo.dice=roll; t.ludo.lastRollBy=p.seat;
    t.ludo.sixStreak=roll===6?t.ludo.sixStreak+1:0;
    if(t.ludo.sixStreak>=3){ glAdvance(t,false); t.ludo.dice=roll; return gameBroadcast(t); }
    t.ludo.legalPieces=glLegal(t,p.seat,roll);
    if(!t.ludo.legalPieces.length){ glAdvance(t,false); t.ludo.dice=roll; return gameBroadcast(t); }
    t.ludo.awaitingMove=true; t.turnDeadline=Date.now()+45000;
    gameBroadcast(t);
  });
  socket.on('ludo:move',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||myGameId||''));
    if(!t||t.game!=='ludo'||t.status!=='playing') return;
    const me=gameIdentity(socket,payload); if(me.banned) return gameErr(socket,'حسابك محظور حالياً'); if(gameTables.size>=200) return gameErr(socket,'طاولات اللعب مليانة حالياً'); /* AUDIT4 */ const p=gameSeatOf(t,me.id); if(!p) return;
    if(t.turnSeat!==p.seat||!t.ludo.awaitingMove) return gameErr(socket,'مو دورك أو ما رميت النرد');
    const piece=Number(payload.piece);
    if(!t.ludo.legalPieces.includes(piece)) return gameErr(socket,'هالقطعة ما بتتحرك بهالرقم');
    const roll=t.ludo.dice; const pieces=t.ludo.pieces[p.seat];
    const from=pieces[piece];
    pieces[piece]=from===-1?0:from+roll;
    let captured=false;
    const pos=pieces[piece];
    if(pos<51){
      const global=(p.seat*13+pos)%52;
      if(!GAME_SAFE.has(global)){
        t.players.forEach((other,seat)=>{
          if(seat===p.seat||other.eliminated) return;
          t.ludo.pieces[seat].forEach((op,i)=>{
            if(op>=0&&op<51&&(seat*13+op)%52===global){ t.ludo.pieces[seat][i]=-1; captured=true; }
          });
        });
      }
    }
    if(pieces.every(x=>x===56)) return gameFinish(t,me.id,'فاز '+p.name+' 🎲🏆');
    const extra=roll===6||captured||pos===56;
    glAdvance(t,extra); t.ludo.dice=roll;
    gameBroadcast(t);
  });
  socket.on('disconnect',()=>{
    if(!myGameId) return;
    const t=gameTables.get(myGameId); if(!t) return;
    t.spectators.delete(socket.id);
    const p=t.players.find(x=>x.socketId===socket.id);
    if(p&&t.status==='playing'){ p.connected=false; p.disconnectedAt=Date.now(); gameBroadcast(t); }
    else if(p&&t.status==='waiting'){
      // keep the seat briefly so a refresh can reclaim it via game:join
      p.connected=false; p.disconnectedAt=Date.now();
      setTimeout(()=>{ const tt=gameTables.get(t.id);
        if(tt&&tt.status==='waiting'){ const pp=tt.players.find(x=>x.id===p.id);
          if(pp&&!pp.connected){ tt.players=tt.players.filter(x=>x.id!==p.id);
            tt.players.forEach((x,i)=>x.seat=i);
            if(!tt.players.length) gameTables.delete(tt.id);
            else { if(tt.hostId===p.id) tt.hostId=tt.players[0].id; gameBroadcast(tt); } } }
      },60000).unref?.();
      gameBroadcast(t);
    }
  });
}


setInterval(()=>{ try{ for(const bid of Object.keys(banned)){ if(isBanned(bid)) kickBannedSockets(bid); } }catch(e){} },10000).unref?.(); /* HALA_BAN_FIX7_V1 */
function socketRoomOk(k){ return k==='hala-presence'||/^(hala-room-)?[0-9]{1,10}$/.test(String(k||'')); } /* HALA_SECURITY_AUDIT4_V1: never join user:<id> or arbitrary channels */
io.on('connection', (socket) => {
  attachGameHandlers(socket);
  let currentRoom = null;
  let userName = 'ضيف';
  let songRoom = null;      /* HALA_ROOM_SONG_V1: قناة أغنية منفصلة عن حضور الغرفة */
  let songUserId = null;
  let ytRoom = null; let ytUserId = null; let ytRole = null; let ytName = 'ضيف'; let ytLastAt = 0; /* HALA_YOUTUBE_FOLLOW_V1 */
  let songName = 'ضيف';
  let songLastAt = 0;
  socket.use((packet,next)=>{ /* HALA_BAN_FIX7_V1 + HALA_SECURITY_HARDEN_V1 */
    const now=Date.now();socket._rate=socket._rate||{at:now,n:0,chatAt:now,chat:0};if(now-socket._rate.at>=60000)socket._rate={at:now,n:0,chatAt:now,chat:0};socket._rate.n++;
    if(packet&&packet[1]==null) packet[1]={}; /* AUDIT4 null payload crash */ const ev=String(packet&&packet[0]||'');if(/chat|message|dm/i.test(ev)){if(now-socket._rate.chatAt>=60000){socket._rate.chatAt=now;socket._rate.chat=0;}socket._rate.chat++;if(socket._rate.chat>60)return next(new Error('too many messages'));}
    if(socket._rate.n>600)return next(new Error('too many events'));
    try{
      const ev=packet[0], payload=packet[1];
      if(ev==='disconnect'||ev==='leave-room') return next();
      let bid=null;
      if(socket.data.userId&&String(socket.data.userId)!=='1'&&isBanned(socket.data.userId)) bid=String(socket.data.userId);
      if(!bid&&payload&&typeof payload==='object'){
        const a=payload.token?verifyToken(payload.token):null;
        if(a&&String(a.id)!=='1'&&isBanned(a.id)) bid=String(a.id);
        else bid=bannedIdentityClaim(payload);
      }
      if(!bid&&userName&&userName!=='ضيف') bid=bannedIdentityClaim({name:userName});
      if(bid){ banSocketDeny(socket,typeof packet[2]==='function'?packet[2]:null,bid);
        setTimeout(()=>{try{socket.disconnect(true);}catch(e){}},50);
        return next(new Error('account banned')); }
    }catch(e){}
    next();
  });

  /* HALA_PRESENCE_REPLACED_V1: نفس الحساب من جهازين كانوا يطردوا
     بعض للأبد: المطرود بيرجع بـroom-sync وبيطرد التاني، فبيضل واحد
     شايف الغرفة فاضية. المطرود بينعلّم وما بيرجع إلا بـreclaim صريح
     (دخول يدوي/رجوع التطبيق للواجهة)، والمقعد بيتنقل للاتصال الجديد. */
  /* HALA_PRESENCE_MULTIDEVICE_V2: نفس الحساب بيقدر يدخل الغرفة
     من تلفونين سوا، والتنين بيشوفوا كل الموجودين. الطرد القديم
     كان يخلي تلفون يشوف الغرفة فاضية. الاسم بيظهر مرة وحدة
     بالواجهة (تجميع بالآيدي)، والمقعد بيضل لاتصال واحد. */
  function kickSameAccount(room, key, verifiedId, exceptSid){
    return null;
  }
  function replacedBlock(key, payload, ack){
    delete socket.data.replacedRoom;
    return false;
  }

  socket.on('join-room', (payload = {}, ack) => {
    const { roomId, name, meta, token, userId, role, deviceInfo } = payload;
    const _rawAuth=verifyToken(token); const auth=(_rawAuth&&_rawAuth.role!=='agent')?_rawAuth:null; /* AUDIT5 agent token is not a user */
    const verifiedId=auth?auth.id:null; const verifiedRole=auth?auth.role:'guest'; if(verifiedId&&String(verifiedId)!=='1'&&isBanned(verifiedId)){ const denial={ok:false,error:'account banned',message:'حسابك محظور حالياً',banUntil:(isBanned(verifiedId)||{}).until||null}; socket.emit('account-banned',denial); socket.emit('room-denied',denial); if(typeof ack==='function') ack(denial); return; } { const _claim=bannedIdentityClaim(payload); if(_claim&&String(_claim)!==String(verifiedId||'')){ banSocketDeny(socket,ack,_claim); return; } } /* HALA_BAN_FIX3_V1 */
    socket.data.userId=verifiedId?String(verifiedId):null;
    if (!roomId||!socketRoomOk(String(roomId).slice(0,80))) return; /* AUDIT4 */
    { const _reg=roomRegistry[String(roomId).replace(/^hala-room-/,'')]; if(_reg&&String(_reg.ownerId)!=='1'&&(isBanned(_reg.ownerId)||bannedByIdentity({name:_reg.ownerName}))){ const denial={denied:true,roomId:String(roomId),code:'banned-owner',error:'هالغرفة مو متاحة حالياً'}; socket.emit('room-denied',denial); if(typeof ack==='function') ack(denial); return; } } /* HALA_BAN_FIX8_V1 */
    const access=roomAccessCheck(roomId,auth,payload.password||payload.passcode||payload.roomPassword,clientIpFromHeaders(socket.handshake.headers)||socket.handshake.address);
    { const _lr=rooms[String(roomId).slice(0,80)]; if(verifiedId&&_lr&&_lr.modState&&_lr.modState.kicked[String(verifiedId)]>Date.now()&&String(verifiedId)!=='1'){ const denial={denied:true,roomId:String(roomId),code:'kicked',error:'انطردت من هالغرفة مؤقتاً'}; socket.emit('room-denied',denial); if(typeof ack==='function') ack(denial); return; } } /* AUDIT5 */
    if(!access.ok){ const denial=roomDenialPayload(access,roomId); socket.emit('room-denied',denial); if(typeof ack==='function') ack(denial); return; }
    userName = verifiedId?String((authAccounts[verifiedId]&&authAccounts[verifiedId].name)||(verifiedId==='1'?'محمد':name)||'ضيف').replace(/[<>]/g,'').trim().slice(0,30)||'ضيف':String(name || 'ضيف').replace(/[<>]/g,'').trim().slice(0, 30)||'ضيف'; if(normBanName(userName)===normBanName('محمد')&&String(verifiedId||'')!=='1') userName='ضيف'; /* AUDIT4 anti-impersonation */
    const nextRoom = String(roomId).slice(0, 80);
    if (currentRoom && currentRoom !== nextRoom) {
      const old = rooms[currentRoom];
      if (old) {
        const ou = old.users.get(socket.id);
        if (ou && ou.seat !== null && ou.seat !== undefined) old.seats[ou.seat] = null;
        old.users.delete(socket.id);
        socket.to(currentRoom).emit('user-left', { id: socket.id, name: userName, roomId: currentRoom });
        io.to(currentRoom).emit('seats', old.seats, { roomId: currentRoom });
        if (old.users.size === 0) delete rooms[currentRoom];
      }
      socket.leave(currentRoom);
    }
    if (replacedBlock(nextRoom, payload, ack)) return;
    if(nextRoom==='hala-presence'&&!verifiedId){ /* AUDIT5 guest gets counts, never the online list */
      if(socket.data.userChannel) socket.leave(socket.data.userChannel);
      socket.data.userChannel=null; currentRoom='hala-presence-guest'; socket.join(currentRoom);
      const gst={roomId:'hala-presence',users:[],seats:[],song:null};
      socket.emit('room-state',gst); if(typeof ack==='function') ack(gst); return; }
    currentRoom = nextRoom;
    socket.join(currentRoom);
    // نفس الحساب ما بيقعد مرتين: اتصال قديم لنفس الآيدي بينشال
    const transferredSeat = kickSameAccount(getRoom(currentRoom), currentRoom, verifiedId, socket.id);
    if(socket.data.userChannel&&socket.data.userChannel!==('user:'+verifiedId)) socket.leave(socket.data.userChannel); /* AUDIT5 identity switch leaves old channel */
    socket.data.userChannel=verifiedId?('user:'+verifiedId):null;
    if (verifiedId) socket.join('user:' + verifiedId);
    const room = getRoom(currentRoom);
    const cleanMeta = sanitizeMeta(meta)||{}; if(verifiedId&&(verifiedId==='1'||verifiedId==='2'||((accounts[verifiedId]||{}).grants||[]).includes('royal-badge'))) cleanMeta.royalBadge=true; /* AUDIT4 */ const mergedDev={...(deviceInfo||{}),...(cleanMeta||{})}; const cleanDeviceInfo = verifiedId ? saveDeviceInfo(verifiedId,mergedDev,socket.handshake.headers,'presence') : sanitizeDeviceInfo(mergedDev,socket.handshake.headers);
    const prevUser = room.users.get(socket.id);
    room.users.set(socket.id, { name: userName, seat: (prevUser && prevUser.seat !== null && prevUser.seat !== undefined) ? prevUser.seat : transferredSeat, meta: cleanMeta, deviceInfo: cleanDeviceInfo, userId: verifiedId, role: verifiedRole, level: verifiedId?userLevels(verifiedId).main.level:1, badges: verifiedId?badgesPublic(verifiedId):null, ip:(clientIpFromHeaders(socket.handshake.headers)||String(socket.handshake.address||'').replace(/^::ffff:/i,'')), joinedAt:Date.now() });
    socket.to(currentRoom).emit('user-joined', { id: socket.id, name: userName, meta: cleanMeta, userId: verifiedId, level: verifiedId?userLevels(verifiedId).main.level:1, badges: verifiedId?badgesPublic(verifiedId):null, roomId: currentRoom });
    const state = {
      authStale: !!(token && !auth),
      roomId: currentRoom,
      users: [...room.users.entries()].map(([id, u]) => ({ id, name: u.name, seat: u.seat, meta: u.meta, userId: u.userId, ...(u.userId?displayIdOf(u.userId):{}), role: u.role, level: u.userId?userLevels(u.userId).main.level:(u.level||1), badges: u.userId?badgesPublic(u.userId):null })),
      seats: room.seats,
      song: roomSongPublic(currentRoom)
    };
    socket.emit('room-state', state);
    if(verifiedId) maybeCreditInvite(verifiedId,currentRoom,(clientIpFromHeaders(socket.handshake.headers)||String(socket.handshake.address||'').replace(/^::ffff:/i,'')));
    emitPresence(currentRoom);
    if (typeof ack === 'function') ack(state);
  });

  socket.on('leave-room', () => {
    if (!currentRoom) return;
    delete socket.data.replacedRoom;
    const room = rooms[currentRoom];
    if (room && room.users.has(socket.id)) {
      const user = room.users.get(socket.id);
      if (user && user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
      room.users.delete(socket.id);
      socket.to(currentRoom).emit('user-left', { id: socket.id, name: userName, roomId: currentRoom });
      io.to(currentRoom).emit('seats', room.seats, { roomId: currentRoom });
      if (room.users.size === 0) { delete rooms[currentRoom]; delete roomSongs[currentRoom]; }
    }
    const leftKey=currentRoom;
    socket.leave(currentRoom);
    currentRoom = null;
    emitPresence(leftKey);
  });

  socket.on('room-sync', (payload = {}, ack) => { { const _ba=verifyToken(payload.token); if(_ba&&String(_ba.id)!=='1'&&isBanned(_ba.id)){ banSocketDeny(socket,ack,_ba.id); return; } const _claim=bannedIdentityClaim(payload); if(_claim&&String(_claim)!==String((_ba&&_ba.id)||'')){ banSocketDeny(socket,ack,_claim); return; } if(_ba) socket.data.userId=String(_ba.id); } /* HALA_BAN_FIX3_V1 */
    /* العميل بيبعت roomId صراحة: إذا كان اتصاله انشال من الغرفة
       أو وصل leave-room متأخر، منرجّعه لنفس الغرفة فوراً بدل السكوت */
    const wanted = payload.roomId&&socketRoomOk(String(payload.roomId).slice(0,80)) ? String(payload.roomId).slice(0, 80) : null; /* AUDIT4 */ if(payload.roomId&&!wanted) return;
    const _syncAuthRaw=verifyToken(payload.token); const _syncAuth=(_syncAuthRaw&&_syncAuthRaw.role!=='agent')?_syncAuthRaw:null; /* AUDIT5 */
    if((wanted==='hala-presence'||currentRoom==='hala-presence-guest')&&!_syncAuth){
      if(currentRoom&&rooms[currentRoom]&&rooms[currentRoom].users.has(socket.id)){ const _o=rooms[currentRoom]; const _ou=_o.users.get(socket.id); if(_ou&&_ou.seat!=null)_o.seats[_ou.seat]=null; _o.users.delete(socket.id); }
      if(currentRoom) socket.leave(currentRoom);
      currentRoom='hala-presence-guest'; socket.join(currentRoom);
      const gst={roomId:'hala-presence',users:[],seats:[],song:null};
      socket.emit('room-state',gst); if(typeof ack==='function') ack(gst); return; } /* AUDIT5 */
    if (wanted && wanted !== currentRoom) {
      const alreadyInWanted=!!(rooms[wanted]&&rooms[wanted].users&&rooms[wanted].users.has(socket.id));
      if(!alreadyInWanted){ const access=roomAccessCheck(wanted,_syncAuth,payload.password||payload.passcode||payload.roomPassword,clientIpFromHeaders(socket.handshake.headers)||socket.handshake.address);
        if(!access.ok){ const denial=roomDenialPayload(access,wanted); socket.emit('room-denied',denial); if(typeof ack==='function') ack(denial); return; } } /* AUDIT5 denied sync never moves currentRoom */
      if (_syncAuth&&_syncAuth.id){ userName=String((authAccounts[_syncAuth.id]&&authAccounts[_syncAuth.id].name)||(_syncAuth.id==='1'?'محمد':payload.name)||'ضيف').replace(/[<>]/g,'').trim().slice(0,30)||'ضيف'; }
      else if (payload.name){ userName = String(payload.name).replace(/[<>]/g,'').trim().slice(0, 30)||'ضيف'; if(normBanName(userName)===normBanName('محمد')) userName='ضيف'; }
      if(currentRoom&&rooms[currentRoom]&&rooms[currentRoom].users.has(socket.id)){ const _old=rooms[currentRoom]; const _ou=_old.users.get(socket.id); if(_ou&&_ou.seat!=null)_old.seats[_ou.seat]=null; _old.users.delete(socket.id); socket.leave(currentRoom); io.to(currentRoom).emit('seats',_old.seats,{roomId:currentRoom}); }
      currentRoom = wanted;
    }
    if (!currentRoom) return;
    if (replacedBlock(currentRoom, payload, ack)) return;
    const room = getRoom(currentRoom);
    if (!room.users.has(socket.id)) {
      /* انشال هالاتصال من الغرفة (نسخة تانية بنفس الحساب دخلت، أو
         انقطاع) والمستخدم لسا شايف حاله بالغرفة: منرجّعه فوراً بدل
         السكوت، وإلا بيضل شايف عدد ١ وناس مكررة للأبد. */
      const _a2=verifyToken(payload.token); const auth=(_a2&&_a2.role!=='agent')?_a2:null; /* AUDIT5 */
      const syncSeat = auth ? kickSameAccount(room, currentRoom, auth.id, socket.id) : null;
      room.users.set(socket.id, { name: userName, seat: syncSeat, meta: sanitizeMeta(payload.meta), deviceInfo: auth ? saveDeviceInfo(auth.id,{...(payload.deviceInfo||{}),...(sanitizeMeta(payload.meta)||{})},socket.handshake.headers,'presence') : sanitizeDeviceInfo({...(payload.deviceInfo||{}),...(sanitizeMeta(payload.meta)||{})},socket.handshake.headers), userId: auth ? auth.id : null, role: auth ? auth.role : 'guest', level: auth?userLevels(auth.id).main.level:1, badges: auth?badgesPublic(auth.id):null, ip: (clientIpFromHeaders(socket.handshake.headers)||String(socket.handshake.address||'').replace(/^::ffff:/i,'')), joinedAt: Date.now() });
      socket.join(currentRoom);
      socket.to(currentRoom).emit('user-joined', { id: socket.id, name: userName, meta: sanitizeMeta(payload.meta), userId: auth ? auth.id : null, level: auth?userLevels(auth.id).main.level:1, badges: auth?badgesPublic(auth.id):null, roomId: currentRoom });
    }
    const state = {
      roomId: currentRoom,
      users: [...room.users.entries()].map(([id, u]) => ({ id, name: u.name, seat: u.seat, meta: u.meta, userId: u.userId, ...(u.userId?displayIdOf(u.userId):{}), role: u.role, level: u.userId?userLevels(u.userId).main.level:(u.level||1), badges: u.userId?badgesPublic(u.userId):null })),
      seats: room.seats,
      song: roomSongPublic(currentRoom)
    };
    socket.emit('room-state', state);
    { const _ia=verifyToken(payload.token); if(_ia) maybeCreditInvite(_ia.id,currentRoom,(clientIpFromHeaders(socket.handshake.headers)||String(socket.handshake.address||'').replace(/^::ffff:/i,''))); }
    emitPresence(currentRoom);
    if (typeof ack === 'function') ack(state);
  });

  socket.on('user-meta', (meta) => {
    if (!currentRoom) return;
    const room = getRoom(currentRoom);
    const user = room.users.get(socket.id);
    if (!user) return;
    if(meta&&typeof meta==='object'&&meta.deviceInfo){ user.deviceInfo=user.userId?saveDeviceInfo(user.userId,meta.deviceInfo,socket.handshake.headers,'presence'):sanitizeDeviceInfo(meta.deviceInfo,socket.handshake.headers); meta=meta.meta||user.meta; }
    user.meta = sanitizeMeta(meta);
    io.to(currentRoom).emit('user-meta', { id: socket.id, name: userName, meta: user.meta });
  });

  socket.on('take-mic', ({ seat } = {}) => {
    if(socket.data.userId&&isBanned(socket.data.userId)) return;
    if (!currentRoom || !Number.isInteger(seat) || seat < 0 || seat >= MAX_SEATS) return; /* AUDIT4 */
    const room = getRoom(currentRoom);
    if (room.seats[seat]) return socket.emit('error', { message: 'المقعد مشغول' });
    const user = room.users.get(socket.id);
    if (!user) return;
    if(socket.data.userId&&room.modState&&room.modState.muted[String(socket.data.userId)]) return socket.emit('error',{message:'مايكك مكتوم من إدارة الغرفة'}); /* AUDIT5 */
    if (user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
    room.seats[seat] = socket.id;
    user.seat = seat;
    io.to(currentRoom).emit('seats', room.seats, { roomId: currentRoom });
  });

  socket.on('raise-hand', () => { if(!currentRoom||!(rooms[currentRoom]&&rooms[currentRoom].users.has(socket.id))) return; /* AUDIT5 */ io.to(currentRoom).emit('raise-hand',{id:socket.id,name:userName,at:Date.now()}); });
  socket.on('lower-hand', () => { if(!currentRoom||!(rooms[currentRoom]&&rooms[currentRoom].users.has(socket.id))) return; io.to(currentRoom).emit('lower-hand',{id:socket.id,name:userName}); });
  socket.on('leave-mic', () => {
    if (!currentRoom) return;
    const room = getRoom(currentRoom);
    const user = room.users.get(socket.id);
    if (!user) return;
    if (user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
    user.seat = null;
    io.to(currentRoom).emit('seats', room.seats, { roomId: currentRoom });
  });

  socket.on('signal', ({ to, data } = {}) => { if(!currentRoom||!to) return; const room=rooms[currentRoom]; if(!room||!room.users.has(socket.id)||!room.users.has(String(to))) return; /* AUDIT5 sender must be in room */
    const type=data&&typeof data==='object'?String(data.type||''):'';
    if(['room-remove','room-mute','room-lock','room-state','mic-approved','room-mute-state','room-lock-state','mic-declined','room-kick','mic-removed','seat-lock'].includes(type)){ /* AUDIT5 */ /* AUDIT4 room control by verified manager only */
      const reg=registryRoomForKey(currentRoom); const uid=socket.data.userId;
      if(!uid||!(uid==='1'||(reg&&isRoomManager(reg,{id:uid,role:uid==='1'?'owner':'member'})))) return;
    }
    if(JSON.stringify(data||'').length>65536) return; /* AUDIT5 unified signal cap */
    { /* AUDIT5 server-side mute/kick state */
      const targetUser=room.users.get(String(to)); const targetUid=targetUser&&targetUser.userId?String(targetUser.userId):null;
      room.modState=room.modState||{muted:{},kicked:{}};
      if(targetUid&&(type==='room-mute'||type==='room-mute-state')) room.modState.muted[targetUid]=!(data&&(data.muted===false||data.state===false));
      if(targetUid&&(type==='room-remove'||type==='room-kick')){ room.modState.kicked[targetUid]=Date.now()+10*60*1000;
        const ts=[...io.sockets.sockets.values()].find(x=>x.id===String(to));
        if(ts){ if(targetUser.seat!=null)room.seats[targetUser.seat]=null; room.users.delete(String(to)); ts.leave(currentRoom); io.to(currentRoom).emit('seats',room.seats,{roomId:currentRoom}); io.to(currentRoom).emit('user-left',{id:String(to),name:targetUser.name,roomId:currentRoom}); } }
    }
    io.to(String(to)).emit('signal', { from: socket.id, data }); });

  socket.on('chat', (payload = {}) => {
    if(socket.data.userId&&isBanned(socket.data.userId)) return;
    if (!currentRoom||!(rooms[currentRoom]&&rooms[currentRoom].users.has(socket.id))) return; /* AUDIT5 */
    if(socket.data.userId&&rooms[currentRoom].modState&&rooms[currentRoom].modState.muted[String(socket.data.userId)]) return; /* AUDIT5 muted */
    const msg = { id: socket.id, name: userName, text: String(payload.text || '').slice(0, 500), at: Date.now() };
    if (typeof payload.image === 'string' && /^data:image\/(jpeg|png|webp|gif);base64,/.test(payload.image) && payload.image.length < 300000) {
      msg.image = payload.image;
    }
    io.to(currentRoom).emit('chat', msg);
  });

  /* HALA_ROOM_SONG_V1: الانضمام لقناة الأغنية بس — بلا ما يظهر
     كمستخدم تاني بالغرفة وبلا ما يطرد اتصال الغرفة الأساسي */
  socket.on('song-join', (payload = {}) => {
    const key = String(payload.roomId || '').slice(0, 80);
    if (!/^hala-room-[0-9]{1,10}$/.test(key)) return;
    const _aa=verifyToken(payload.token); const auth=(_aa&&_aa.role!=='agent')?_aa:null; /* AUDIT5 */
    { const _bid=(auth&&String(auth.id)!=='1'&&isBanned(auth.id))?String(auth.id):bannedIdentityClaim(payload); if(_bid){ banSocketDeny(socket,null,_bid); return; } } /* HALA_BAN_FIX3_V1 */
    { const access=roomAccessCheck(key,auth,payload.password||payload.passcode||payload.roomPassword,clientIpFromHeaders(socket.handshake.headers)||socket.handshake.address);
      if(!access.ok){ socket.emit('room-denied',roomDenialPayload(access,key)); return; } }
    songUserId = auth ? auth.id : null;
    songName = String((auth && authAccounts[auth.id] && authAccounts[auth.id].name) || payload.name || 'ضيف').slice(0, 30);
    if (songRoom && songRoom !== key) socket.leave(songRoom);
    songRoom = key;
    socket.join(songRoom);
    socket.emit('room-song', roomSongPublic(songRoom) || { roomId:songRoom, playing:false, stopped:true, serverNow:Date.now() });
  });

  socket.on('song-leave', () => {
    if (songRoom) socket.leave(songRoom);
    songRoom = null;
  });

  socket.on('room-song', (payload = {}) => {
    if (!songRoom || maintenanceOn() || !songUserId) return; /* AUDIT4 */
    const now = Date.now();
    if (now - songLastAt < 700) return;   /* ضد السبام */
    songLastAt = now;
    const action = String(payload.action || '');
    const st = roomSongs[songRoom];
    if (action === 'play') {
      if(st&&st.playing&&!roomSongCanControl(st,socket,songUserId)) return socket.emit('error',{message:'في أغنية شغالة — بس اللي شغّلها بيبدّلها'}); /* AUDIT5 */
      let title = String(payload.title || '').trim().slice(0, 80);
      let url = String(payload.url || '').trim().slice(0, 500);
      let songId = payload.songId ? String(payload.songId).slice(0, 60) : null;
      if (songId) {
        const item = ((adminCollections && adminCollections.songs) || [])
          .find(x => String(x.id) === songId && x.enabled !== false);
        if (!item) return socket.emit('error', { message:'الأغنية مو موجودة بقائمة حلا شات' });
        title = String(item.title || 'أغنية').slice(0, 80);
        url = String(item.url || item.value || '').trim().slice(0, 500);
      }
      if (!/^https:\/\/[^\s"'<>]+$/i.test(url))
        return socket.emit('error', { message:'رابط الأغنية لازم يكون https صوتي مباشر' });
      roomSongs[songRoom] = { songId, title: title || 'أغنية', url,
        by: songName, byId: songUserId, controllerSid: socket.id,
        playing: true, position: Math.max(0, Number(payload.position) || 0),
        startedAt: now, updatedAt: now };
      roomSongBroadcast(songRoom);
      return;
    }
    if (!st) return;
    if (!roomSongCanControl(st, socket, songUserId))
      return socket.emit('error', { message:'بس اللي شغّل الأغنية بيقدر يوقفها أو يبدّلها' });
    if (action === 'pause') {
      st.position = st.playing ? st.position + Math.max(0, (now - st.startedAt) / 1000) : st.position;
      st.playing = false; st.startedAt = now; st.updatedAt = now;
    } else if (action === 'resume') {
      st.playing = true; st.startedAt = now; st.updatedAt = now;
      st.controllerSid = socket.id;
    } else if (action === 'seek') {
      st.position = Math.max(0, Math.min(86400, Number(payload.position) || 0));
      st.startedAt = now; st.updatedAt = now;
    } else if (action === 'stop') {
      delete roomSongs[songRoom];
    } else return;
    roomSongBroadcast(songRoom);
  });

/* HALA_YOUTUBE_FOLLOW_V1: قناة يوتيوب منفصلة عن حضور الغرفة */
  socket.on('yt-join', (payload = {}) => {
    const key = String(payload.roomId || '').slice(0, 80);
    if (!/^hala-room-[0-9]{1,10}$/.test(key)) return;
    const _aa=verifyToken(payload.token); const auth=(_aa&&_aa.role!=='agent')?_aa:null; /* AUDIT5 */
    { const _bid=(auth&&String(auth.id)!=='1'&&isBanned(auth.id))?String(auth.id):bannedIdentityClaim(payload); if(_bid){ banSocketDeny(socket,null,_bid); return; } } /* HALA_BAN_FIX3_V1 */
    { const access=roomAccessCheck(key,auth,payload.password||payload.passcode||payload.roomPassword,clientIpFromHeaders(socket.handshake.headers)||socket.handshake.address);
      if(!access.ok){ socket.emit('room-denied',roomDenialPayload(access,key)); return; } }
    ytUserId = auth ? auth.id : null;
    ytRole = auth ? auth.role : null;
    ytName = String((auth && authAccounts[auth.id] && authAccounts[auth.id].name) || payload.name || 'ضيف').slice(0, 30);
    if (ytRoom && ytRoom !== key) socket.leave(ytRoom);
    ytRoom = key;
    socket.join(ytRoom);
    socket.emit('room-youtube', roomYoutubePublic(ytRoom) ||
      { roomId:ytRoom, videoId:null, playing:false, stopped:true, queue:[], serverNow:Date.now() });
    socket.emit('yt-permission', ytPermissionInfo(key.replace(/^hala-room-/,''), auth));
  });

  socket.on('yt-leave', () => {
    if (ytRoom) socket.leave(ytRoom);
    ytRoom = null;
  });

  socket.on('room-youtube', (payload = {}) => {
    if (!ytRoom || maintenanceOn()) return;
    const now = Date.now();
    if (now - ytLastAt < 400) return;
    ytLastAt = now;
    const roomId = ytRoom.replace(/^hala-room-/, '');
    const action = String(payload.action || '');
    const st = roomYoutube[ytRoom];
    const canControl = ytCanControl(roomId, ytUserId, ytRole);
    if (action === 'queue-add' || action === 'vote') {
      if (!ytUserId) return socket.emit('error', { message:'سجّل دخولك أولاً' });
      if (!youtubeCfg().enabled) return socket.emit('error', { message:'يوتيوب الغرف موقوف من الإدارة' });
      const cur = st || (roomYoutube[ytRoom] = { videoId:null, playing:false, position:0, startedAt:now, updatedAt:now, queue:[] });
      if (action === 'queue-add') {
        const videoId = parseYoutubeId(payload.url || payload.videoId);
        if (!videoId) return socket.emit('error', { message:'الصق رابط يوتيوب صحيح' });
        if (cur.videoId === videoId || cur.queue.some(q => q.videoId === videoId))
          return socket.emit('error', { message:'هالفيديو موجود أصلاً' });
        if (cur.queue.length >= 20) return socket.emit('error', { message:'قائمة الانتظار مليانة' });
        cur.queue.push({ qid:'q'+crypto.randomBytes(5).toString('hex'), videoId,
          title:String(payload.title||'').slice(0,120), by:ytName, byId:String(ytUserId), votes:[], at:now });
      } else {
        const item = cur.queue.find(q => q.qid === String(payload.qid || ''));
        if (!item) return;
        const uid = String(ytUserId);
        item.votes = item.votes || [];
        const i = item.votes.indexOf(uid);
        if (i >= 0) item.votes.splice(i, 1); else item.votes.push(uid);
      }
      cur.updatedAt = now; roomYoutubeBroadcast(ytRoom); return;
    }
    if (!canControl)
      return socket.emit('error', { message:'يوتيوب الغرف موقوف من الإدارة' });
    if (action === 'play') {
      const videoId = parseYoutubeId(payload.url || payload.videoId);
      if (!videoId) return socket.emit('error', { message:'الصق رابط يوتيوب صحيح' });
      if (st) st.queue = (st.queue || []).filter(q => q.videoId !== videoId);
      roomYoutubePlay(ytRoom, { videoId, title:payload.title }, ytName, ytUserId);
      return;
    }
    if (!st) return;
    if (action === 'pause') {
      const p = Number(payload.position);
      st.position = Number.isFinite(p) && p >= 0 ? Math.min(86400, p)
        : (st.playing ? st.position + Math.max(0, (now - st.startedAt) / 1000) : st.position);
      st.playing = false; st.startedAt = now; st.updatedAt = now;
    } else if (action === 'resume') {
      if (!st.videoId) return;
      st.playing = true; st.startedAt = now; st.updatedAt = now;
    } else if (action === 'seek') {
      st.position = Math.max(0, Math.min(86400, Number(payload.position) || 0));
      st.startedAt = now; st.updatedAt = now;
    } else if (action === 'next') {
      const q = (st.queue || []).slice().sort((a,b) =>
        ((b.votes||[]).length - (a.votes||[]).length) || (a.at - b.at))[0];
      if (!q) { st.videoId = null; st.playing = false; st.position = 0; st.updatedAt = now; }
      else { st.queue = st.queue.filter(x => x.qid !== q.qid);
        roomYoutubePlay(ytRoom, q, ytName, ytUserId); return; }
    } else if (action === 'queue-remove') {
      st.queue = (st.queue || []).filter(q => q.qid !== String(payload.qid || ''));
      st.updatedAt = now;
    } else if (action === 'stop') {
      st.videoId = null; st.title = ''; st.playing = false; st.position = 0; st.updatedAt = now;
    } else return;
    roomYoutubeBroadcast(ytRoom);
  });

  socket.on('gift', ({ to, gift, price } = {}) => {
    if (!currentRoom || maintenanceOn() || !socket.data.userId) return;
    if(!(rooms[currentRoom]&&rooms[currentRoom].users.has(socket.id))) return; /* AUDIT5 */
    const cg=tgFind(gift);
    if(cg&&tgIsTransparent(cg)) return;
    const known=Object.prototype.hasOwnProperty.call(GIFT_CATALOG,String(gift||''))?GIFT_CATALOG[String(gift)]:null;
    if(!known&&!cg) return;
    /* AUDIT5: animation only for a gift actually paid via HTTP in the last
       60s by this sender, relayed once per ledger entry. */
    const nowMs=Date.now();
    const paid=ledger.slice(-300).reverse().find(e=>e.type==='gift-send'&&String(e.userId)===String(socket.data.userId)&&String(e.giftId||'')===String(gift)&&nowMs-(e.at||0)<60000&&!e._relayed);
    if(!paid) return;
    paid._relayed=true;
    io.to(currentRoom).emit('gift', { from: socket.id, fromName: userName, to:String(to||'').slice(0,30), gift:String(gift).slice(0,60), price:known?known[1]:Math.floor(Number(cg.price)||0), at: Date.now() });
  });

  socket.on('disconnect', () => {
    if (ytRoom) { const yk = ytRoom; setTimeout(() => { const r = io.sockets.adapter.rooms.get(yk); if (!r || r.size === 0) delete roomYoutube[yk]; }, 3000); }
    if (!currentRoom) return;
    const room = rooms[currentRoom];
    if (!room || !room.users.has(socket.id)) return;
    const user = room.users.get(socket.id);
    if (user && user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
    room.users.delete(socket.id);
    socket.to(currentRoom).emit('user-left', { id: socket.id, name: userName, roomId: currentRoom });
    io.to(currentRoom).emit('seats', room.seats, { roomId: currentRoom });
    const discKey=currentRoom;
    if (room.users.size === 0) { delete rooms[currentRoom]; delete roomSongs[currentRoom]; }
    emitPresence(discKey);
  });
});

app.use((err,req,res,next)=>{ /* AUDIT5 JSON errors, no stack */ if(res.headersSent) return next(err); const code=err&&err.type==='entity.too.large'?413:400; res.status(code).json({ok:false,error:code===413?'payload too large':'bad request'}); });
initDb().finally(()=>{ runRemovedGamesCleanup(); runPause3GamesMigration(); runPauseBotGamesMigration(); runExact11PriceMigration(); runTempRoomMigration(); /* AUDIT5 cleanup before pauses so gift-rain cannot re-enable */ if(!runId2CoinGrant()){ const t=setInterval(()=>{ if(runId2CoinGrant()) clearInterval(t); },30000); if(t.unref) t.unref(); } server.listen(PORT, () => console.log('Hala Chat server on port ' + PORT)); });
