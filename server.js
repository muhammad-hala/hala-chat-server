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
app.use(cors());
app.use(express.json({ limit: '2mb' }));
const PORT = process.env.PORT || 3000;

const rooms = {}; // roomId -> { users: Map<socketId, {name, seat, meta}>, seats: Array(8) }
const MAX_SEATS = 8;
const adminTokens = new Set();
let accounts = {}; // id -> {coins, name, updatedAt} (in-memory; survives app exit/re-entry while server runs)
let loginAttempts = [];
let authAccounts = {}; // id -> {name, passHash, salt, createdAt}
let idAliases = {}; // old account id -> current account id (tokens issued before an admin ID change)
let roomRegistry = {};
let ledger=[]; let reports=[]; let blocks={}; let messages=[]; let groups={}; let agencies={}; let pushSubs=[]; // roomId -> {roomId,name,ownerId,ownerName,cover,category,hasPassword,passHash,updatedAt}
const AUTH_SECRET = process.env.AUTH_SECRET || crypto.randomBytes(32).toString('hex');
function signToken(payload){ const body=Buffer.from(JSON.stringify({...payload,exp:Date.now()+1000*60*60*24*30})).toString('base64url'); const sig=crypto.createHmac('sha256',AUTH_SECRET).update(body).digest('base64url'); return body+'.'+sig; }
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
  // One hop only: rememberIdAlias collapses chains, and a swap stores
  // A->B plus B->A, which must not bounce back to the starting id.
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
function verifyToken(token){ try{ const [body,sig]=String(token||'').split('.'); if(!body||!sig) return null; const exp=crypto.createHmac('sha256',AUTH_SECRET).update(body).digest('base64url'); const a=Buffer.from(sig),b=Buffer.from(exp); if(a.length!==b.length||!crypto.timingSafeEqual(a,b)) return null; const data=JSON.parse(Buffer.from(body,'base64url').toString()); if(!data.exp||data.exp<Date.now()) return null; if(data.id&&data.role!=='owner'&&data.role!=='agent'){ const resolved=resolveAccountId(data.id); if(resolved!==String(data.id)){ data.originalId=String(data.id); data.id=resolved; } } return data; }catch(e){ return null; } }
function bearer(req){ return String(req.headers.authorization||'').replace(/^Bearer\s+/i,''); }
function hashPass(password,salt){ return crypto.scryptSync(String(password),salt,64).toString('hex'); }
function publicRoom(r){ return {roomId:r.roomId,name:r.name,ownerId:r.ownerId,ownerName:r.ownerName,cover:r.cover||null,category:r.category||null,hasPassword:!!r.passHash,updatedAt:r.updatedAt}; }



// Durable persistence: Postgres snapshot when DATABASE_URL is set (Railway Postgres).
let dbPool=null, saveTimer=null;
let adminCollections={hosts:[],agencies:[],plans:[],games:[],banner:[],themes:[],songs:[],posts:[],video:[],store:[],levels:[],ads:[],languages:[]}; let giftCatalog=[]; let topupRequests=[]; let auditLog=[]; let banned={}; let topupAgents={}; let agentCharges=[]; let phoneCodes={}; let adminPassHash=null; let superAdmins={}; let casinoConfig=null; let casinoLog=[]; let casinoSessions={}; let minesSessions={}; let giftRainSessions={}; let towerSessions={}; let threeSessions={}; let gamesConfig=null; let wealthLevelConfig=null; let migrations={};
function snapshotState(){ return {adminCollections,giftCatalog,authAccounts,accounts,roomRegistry,ledger,reports,messages,groups,agencies,pushSubs,topupRequests,auditLog,banned,topupAgents,agentCharges,adminPassHash,superAdmins,casinoConfig,casinoLog,casinoSessions,minesSessions,giftRainSessions,towerSessions,threeSessions,gamesConfig,wealthLevelConfig,migrations,idAliases,blocks:Object.fromEntries(Object.entries(blocks).map(([k,v])=>[k,[...v]]))}; }
function applyState(st){ if(!st) return; adminCollections={hosts:[],agencies:[],plans:[],games:[],banner:[],themes:[],songs:[],posts:[],video:[],store:[],levels:[],ads:[],languages:[],...(st.adminCollections||{})}; giftCatalog=st.giftCatalog||[]; authAccounts=st.authAccounts||{}; accounts=st.accounts||{}; roomRegistry=st.roomRegistry||{}; ledger=st.ledger||[]; reports=st.reports||[]; messages=st.messages||[]; groups=st.groups||{}; agencies=st.agencies||{}; pushSubs=st.pushSubs||[]; topupRequests=st.topupRequests||[]; auditLog=st.auditLog||[]; banned=st.banned||{}; topupAgents=st.topupAgents||{}; agentCharges=st.agentCharges||[]; adminPassHash=st.adminPassHash||null; superAdmins=st.superAdmins||{}; casinoConfig=st.casinoConfig||null; casinoLog=st.casinoLog||[]; casinoSessions=st.casinoSessions||{}; minesSessions=st.minesSessions||{}; giftRainSessions=st.giftRainSessions||{}; towerSessions=st.towerSessions||{}; threeSessions=st.threeSessions||{}; gamesConfig=st.gamesConfig||null; wealthLevelConfig=st.wealthLevelConfig||null; migrations=st.migrations||{}; idAliases=st.idAliases||{}; ensureKnownIdAliases(); blocks=Object.fromEntries(Object.entries(st.blocks||{}).map(([k,v])=>[k,new Set(v)])); }
function scheduleSave(){ if(!dbPool) return; clearTimeout(saveTimer); saveTimer=setTimeout(async()=>{ try{ await dbPool.query('INSERT INTO hala_kv(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value',['state',JSON.stringify(snapshotState())]); }catch(e){ console.error('db save failed',e.message); } },800); }
async function initDb(){ if(!process.env.DATABASE_URL) { console.log('No DATABASE_URL: in-memory state only'); return; } try{ const {Pool}=require('pg'); dbPool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL.includes('railway')?{rejectUnauthorized:false}:undefined}); await dbPool.query('CREATE TABLE IF NOT EXISTS hala_kv(key TEXT PRIMARY KEY,value JSONB NOT NULL)'); const r=await dbPool.query('SELECT value FROM hala_kv WHERE key=$1',['state']); if(r.rows[0]) applyState(r.rows[0].value); console.log('Postgres persistence ready'); }catch(e){ console.error('db init failed',e.message); dbPool=null; } }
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
    ledger.push({id:ID2_GRANT_KEY,userId:'2',amount:1000000000,type:'admin-adjust',note:'owner grant 2026-12-20',at:Date.now()});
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
        ledger.push({id:lid,userId:uid,amount:bet,type:'casino-gift-rain-refund',note:'استرجاع رهان مطر الهدايا بعد حذف اللعبة',at:Date.now()});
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
app.use((req,res,next)=>{ if(req.method!=='GET') res.on('finish',()=>scheduleSave()); next(); });

function sanitizeMeta(meta) {
  if (!meta || typeof meta !== 'object') return null;
  const out = {};
  for (const [k, v] of Object.entries(meta).slice(0, 12)) {
    if (typeof v === 'string') out[String(k).slice(0, 30)] = v.slice(0, k === 'flag' ? 8 : 80);
    else if (typeof v === 'number' || typeof v === 'boolean') out[String(k).slice(0, 30)] = v;
  }
  return Object.keys(out).length ? out : null;
}

app.get('/', (req, res) => res.json({ ok: true, app: 'hala-chat-server', rooms: Object.keys(rooms) }));
app.get('/health', (req, res) => res.json({ ok: true }));

app.post('/admin-login', (req, res) => {
  const now = Date.now();
  loginAttempts = loginAttempts.filter(t => now - t < 60000);
  if (loginAttempts.length >= 10) return res.status(429).json({ ok: false, error: 'too many attempts' });
  loginAttempts.push(now);
  const loginId = String((req.body && req.body.user) || '1').trim().replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d));
  if (loginId && loginId !== '1') {
    const a = authAccounts[loginId];
    const givenPw = String((req.body && req.body.password) || '');
    if (!superAdmins[loginId] || !a || !a.passHash || banned[loginId]) return res.status(401).json({ ok: false, error: 'not super admin or wrong password' });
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
  const vt=verifyToken(token); if (!adminTokens.has(token)&&!(vt&&vt.role==='owner')) return res.status(401).json({ ok: false, error: 'unauthorized' });
  const users = [];
  for (const [roomId, room] of Object.entries(rooms)) {
    for (const [id, u] of room.users.entries()) users.push({ id, roomId, ...u });
  }
  res.json({ ok: true, users });
});


app.post('/auth/register', (req,res)=>{
  const name=String((req.body&&req.body.name)||'').trim().slice(0,30);
  const password=String((req.body&&req.body.password)||'');
  if(name.length<2) return res.status(400).json({ok:false,error:'name required'});
  if(name==='محمد') return res.status(400).json({ok:false,error:'name reserved'});
  if(password.length<6) return res.status(400).json({ok:false,error:'password too short'});
  if(Object.values(authAccounts).some(a=>a.name===name)) return res.status(409).json({ok:false,error:'name taken'});
  let id; do{ id=String(100000+Math.floor(Math.random()*900000)); }while(id==='1'||authAccounts[id]||accounts[id]||Object.values(roomRegistry).some(r=>String(r.roomId)===id));
  const salt=crypto.randomBytes(16).toString('hex');
  delete idAliases[id]; authAccounts[id]={name,salt,passHash:hashPass(password,salt),createdAt:Date.now()};
  accounts[id]={coins:12450,name,photo:null,updatedAt:Date.now()};
  res.json({ok:true,id,name,token:signToken({id,role:'member',name})});
});
app.post('/auth/login', (req,res)=>{
  const login=String((req.body&&req.body.login)||'').trim().slice(0,30);
  const password=String((req.body&&req.body.password)||'');
  const entry=Object.entries(authAccounts).find(([id,a])=>id===login||a.name===login||a.phone===login.replace(/[^+0-9]/g,''));
  if(!entry) return res.status(401).json({ok:false,error:'wrong login'});
  const [id,a]=entry; if(banned[id]) return res.status(403).json({ok:false,error:'account banned'}); const given=Buffer.from(hashPass(password,a.salt)), expected=Buffer.from(a.passHash);
  if(given.length!==expected.length||!crypto.timingSafeEqual(given,expected)) return res.status(401).json({ok:false,error:'wrong password'});
  res.json({ok:true,id,name:a.name,token:signToken({id,role:'member',name:a.name})});
});


app.post('/auth/phone/request',(req,res)=>{ const phone=String(req.body.phone||'').replace(/[^+0-9]/g,''); if(phone.length<8) return res.status(400).json({ok:false,error:'invalid phone'}); if(!process.env.SMS_PROVIDER_KEY) return res.status(503).json({ok:false,error:'sms_not_configured',message:'خدمة رسائل الهاتف لسا ما تفعّلت'}); const code=String(100000+Math.floor(Math.random()*900000)); phoneCodes[phone]={hash:crypto.createHash('sha256').update(code).digest('hex'),exp:Date.now()+10*60*1000}; res.json({ok:true,sent:true}); });
app.post('/auth/phone/verify',(req,res)=>{ const phone=String(req.body.phone||'').replace(/[^+0-9]/g,''); const code=String(req.body.code||''); const rec=phoneCodes[phone]; if(!rec||rec.exp<Date.now()||rec.hash!==crypto.createHash('sha256').update(code).digest('hex')) return res.status(401).json({ok:false,error:'wrong code'}); delete phoneCodes[phone]; let entry=Object.entries(authAccounts).find(([id,a])=>a.phone===phone); if(!entry){ let id; do{ id=String(100000+Math.floor(Math.random()*900000)); }while(id==='1'||authAccounts[id]||accounts[id]); const name=String(req.body.name||'مستخدم حلا').slice(0,30); delete idAliases[id]; authAccounts[id]={name,phone,salt:'',passHash:'',createdAt:Date.now()}; accounts[id]={coins:124500,name,photo:null,updatedAt:Date.now()}; entry=[id,authAccounts[id]]; } const [id,a]=entry; if(banned[id]) return res.status(403).json({ok:false,error:'account banned'}); res.json({ok:true,id,name:a.name,token:signToken({id,role:'member',name:a.name})}); });
app.get('/auth/providers',(req,res)=>res.json({ok:true,google:true,facebook:!!process.env.FACEBOOK_APP_ID,phone:!!process.env.SMS_PROVIDER_KEY}));
app.get('/auth/me',(req,res)=>{ const auth=verifyToken(bearer(req)); if(!auth||!auth.id) return res.status(401).json({ok:false,error:'unauthorized'}); const id=String(auth.id); const a=authAccounts[id]; if(id!=='1'&&!a) return res.status(401).json({ok:false,error:'account not found'}); const role=id==='1'?'owner':(superAdmins[id]?'super':'member'); const name=(a&&a.name)||auth.name||(id==='1'?'محمد':''); const token=signToken({id,role:role==='super'?'super':'member',name}); res.json({ok:true,id,name,role,token,coins:accounts[id]?accounts[id].coins:null,user:{id,name,role}}); });

app.post('/auth/link-phone',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const phone=String(req.body.phone||'').replace(/[^+0-9]/g,''); const password=String(req.body.password||''); if(phone.length<8) return res.status(400).json({ok:false,error:'invalid phone'}); if(password.length<6) return res.status(400).json({ok:false,error:'password too short'}); if(Object.entries(authAccounts).some(([id,a])=>id!==auth.id&&a.phone===phone)) return res.status(409).json({ok:false,error:'phone already linked'}); const a=authAccounts[auth.id]||(authAccounts[auth.id]={name:auth.name||'مستخدم حلا',createdAt:Date.now()}); a.phone=phone; a.salt=crypto.randomBytes(16).toString('hex'); a.passHash=hashPass(password,a.salt); res.json({ok:true,id:auth.id,phone}); });

app.post('/auth/google',async(req,res)=>{ const credential=String(req.body.credential||''); if(!credential) return res.status(400).json({ok:false,error:'credential required'}); try{ const r=await fetch('https://oauth2.googleapis.com/tokeninfo?id_token='+encodeURIComponent(credential)); const info=await r.json(); if(!r.ok||info.aud!=='712919767026-ebbk0rd8cni58dh1ddvdvehgtn2rt75m.apps.googleusercontent.com') return res.status(401).json({ok:false,error:'invalid google token'}); let entry=Object.entries(authAccounts).find(([id,a])=>a.googleSub===info.sub); if(!entry){ let id; do{ id=String(100000+Math.floor(Math.random()*900000)); }while(id==='1'||authAccounts[id]||accounts[id]); const name=String(info.name||'مستخدم حلا').slice(0,30); delete idAliases[id]; authAccounts[id]={name,googleSub:info.sub,email:info.email||null,salt:'',passHash:'',createdAt:Date.now()}; accounts[id]={coins:124500,name,photo:info.picture||null,updatedAt:Date.now()}; entry=[id,authAccounts[id]]; } const [id,a]=entry; if(banned[id]) return res.status(403).json({ok:false,error:'account banned'}); res.json({ok:true,id,name:a.name,token:signToken({id,role:'member',name:a.name})}); }catch(e){ res.status(502).json({ok:false,error:'google verify failed'}); } });
app.get('/auth/id-available',(req,res)=>{ const id=String(req.query.id||'').trim(); const taken=id==='1'||!!authAccounts[id]||!!accounts[id]; res.json({ok:true,id,available:!!id&&!taken}); });
app.post('/admin/assign-id',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); const fromId=String(req.body.fromId||''); const toId=String(req.body.toId||'').trim(); if(!toId||toId==='1') return res.status(400).json({ok:false,error:'id reserved'}); if(authAccounts[toId]||accounts[toId]) return res.status(409).json({ok:false,error:'id taken'}); if(!authAccounts[fromId]) return res.status(404).json({ok:false,error:'account not found'}); authAccounts[toId]=authAccounts[fromId]; delete authAccounts[fromId]; if(accounts[fromId]){ accounts[toId]=accounts[fromId]; delete accounts[fromId]; } if(superAdmins[fromId]){ superAdmins[toId]=superAdmins[fromId]; delete superAdmins[fromId]; } if(banned[fromId]){ banned[toId]=banned[fromId]; delete banned[fromId]; } rememberIdAlias(fromId,toId); audit('assign-id',fromId+'->'+toId); res.json({ok:true,id:toId}); });

app.get('/auth/lookup',(req,res)=>{ let q=String(req.query.id||req.query.q||'').trim().replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)); if(!q) return res.status(400).json({ok:false,error:'query required'}); if(q==='1') return res.json({ok:true,user:{id:'1',name:(accounts['1']&&accounts['1'].name)||'محمد',photo:(accounts['1']&&accounts['1'].photo)||null,role:'owner',level:userLevels('1').main.level}}); const entry=Object.entries(authAccounts).find(([id,a])=>id===q||a.name===q)||Object.entries(authAccounts).find(([id,a])=>a.name&&a.name.includes(q)); if(entry){ const [id,a]=entry; return res.json({ok:true,user:{id,name:a.name,photo:(accounts[id]&&accounts[id].photo)||null,role:'member',level:userLevels(id).main.level}}); } const room=Object.values(roomRegistry).find(r=>String(r.roomId)===q||r.name===q); if(room) return res.json({ok:true,room:publicRoom(room)}); res.status(404).json({ok:false,error:'not found'}); });
app.get('/rooms', (req,res)=>{ res.json({ok:true,rooms:Object.values(roomRegistry).sort((a,b)=>b.updatedAt-a.updatedAt).slice(0,200).map(publicRoom)}); });
app.post('/rooms', (req,res)=>{
  const auth=verifyToken(bearer(req)); if(!auth) return res.status(401).json({ok:false,error:'unauthorized'});
  const roomId=String((req.body&&req.body.roomId)||'').slice(0,80); const name=String((req.body&&req.body.name)||'').trim().slice(0,60);
  if(!roomId||!name) return res.status(400).json({ok:false,error:'room required'});
  const existing=roomRegistry[roomId];
  if(existing&&existing.ownerId!==auth.id&&auth.role!=='owner') return res.status(403).json({ok:false,error:'not owner'});
  const password=String((req.body&&req.body.password)||'');
  roomRegistry[roomId]={roomId,name,ownerId:existing?existing.ownerId:auth.id,ownerName:String((req.body&&req.body.ownerName)||auth.name||'').slice(0,30),cover:typeof req.body.cover==='string'&&req.body.cover.length<900000?req.body.cover:(existing?existing.cover:null),category:String((req.body&&req.body.category)||'').slice(0,30)||null,passHash:password?crypto.createHash('sha256').update(password).digest('hex'):(existing?existing.passHash:null),updatedAt:Date.now()};
  res.json({ok:true,room:publicRoom(roomRegistry[roomId])});
});
app.delete('/rooms/:roomId', (req,res)=>{
  const auth=verifyToken(bearer(req)); if(!auth) return res.status(401).json({ok:false,error:'unauthorized'});
  const r=roomRegistry[req.params.roomId]; if(!r) return res.json({ok:true});
  if(r.ownerId!==auth.id&&auth.role!=='owner') return res.status(403).json({ok:false,error:'not owner'});
  delete roomRegistry[req.params.roomId]; res.json({ok:true});
});

app.get('/account/state', (req, res) => {
  const id = String(req.query.id || '').slice(0, 30);
  if (!id) return res.status(400).json({ ok: false, error: 'id required' });
  if (id==='1'||authAccounts[id]) { const auth=verifyToken(bearer(req)); if(!auth||auth.id!==id) return res.status(401).json({ok:false,error:'unauthorized'}); }
  const a = accounts[id];
  res.json({ ok: true, id, coins: a ? a.coins : null, name: a ? a.name : null, photo: a ? (a.photo || null) : null, updatedAt: a ? (a.updatedAt || null) : null, social: a ? (a.social || null) : null, royalBadge: a ? (a.royalBadge || null) : null, grants: a ? (a.grants || []) : [] });
});

app.post('/account/state', (req, res) => {
  const id = String((req.body && req.body.id) || '').slice(0, 30);
  if (!id) return res.status(400).json({ ok: false, error: 'id required' });
  if (id==='1'||authAccounts[id]) { const auth=verifyToken(bearer(req)); if(!auth||auth.id!==id) return res.status(401).json({ok:false,error:'unauthorized'}); }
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
  accounts[id] = { ...prev, coins: finalCoins, name: String(req.body.name || '').slice(0, 30) || prev.name || null, photo, updatedAt: Number(req.body.updatedAt) || Date.now() };
  if (req.body.social && typeof req.body.social === 'object') accounts[id].social = req.body.social;
  if (req.body.royalBadge && typeof req.body.royalBadge === 'object') accounts[id].royalBadge = req.body.royalBadge;
  res.json({ ok: true, id, coins: accounts[id].coins, name: accounts[id].name, photo: accounts[id].photo, updatedAt: accounts[id].updatedAt, social: accounts[id].social || null, royalBadge: accounts[id].royalBadge || null, grants: accounts[id].grants || [] });
});

function requireAuth(req,res){ const auth=verifyToken(bearer(req)); if(!auth){ res.status(401).json({ok:false,error:'unauthorized'}); return null; } return auth; }
app.post('/ledger', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const amount=Number(req.body.amount); if(!Number.isFinite(amount)||amount===0||Math.abs(amount)>1e9) return res.status(400).json({ok:false,error:'invalid amount'}); const entry={id:crypto.randomBytes(8).toString('hex'),userId:auth.id,amount:Math.floor(amount),type:String(req.body.type||'adjust').slice(0,30),note:String(req.body.note||'').slice(0,120),at:Date.now()}; ledger.push(entry); if(accounts[auth.id]) accounts[auth.id].coins=Math.max(0,(accounts[auth.id].coins||0)+entry.amount); res.json({ok:true,entry,balance:accounts[auth.id]?accounts[auth.id].coins:null}); });
app.get('/account/coin-log', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const list=auth.role==='owner'?ledger:ledger.filter(e=>e.userId===auth.id); res.json({ok:true,entries:list.slice(-200).reverse()}); });
app.post('/account/coin-log', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const amount=Number(req.body.amount); if(!Number.isFinite(amount)||amount===0) return res.status(400).json({ok:false,error:'invalid amount'}); const entry={id:crypto.randomBytes(8).toString('hex'),userId:auth.id,amount:Math.floor(amount),type:String(req.body.type||'adjust').slice(0,30),note:String(req.body.note||'').slice(0,120),at:Date.now()}; ledger.push(entry); res.json({ok:true,entry}); });
app.get('/ledger', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const list=auth.role==='owner'?ledger:ledger.filter(e=>e.userId===auth.id); res.json({ok:true,entries:list.slice(-200).reverse()}); });

const GIFT_POLICY={hostShare:60,agencyShare:20,appShare:20,totalShare:100,agencyCommission:20,hostRewardType:'Gifts',targetPeriod:'Weekly',hostTransfer:'Admin Approval',agencyTransfer:'Admin Approval',giftCalculation:'Server Side'};
app.get('/policy/gifts',(req,res)=>res.json({ok:true,policy:GIFT_POLICY}));
app.post('/gifts/send',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const amount=Math.floor(Number(req.body.amount)); const toId=String(req.body.toId||'').slice(0,30); if(!toId||!Number.isFinite(amount)||amount<=0||amount>1e9) return res.status(400).json({ok:false,error:'invalid gift'}); const sender=accounts[auth.id]; if(sender && (sender.coins||0)<amount) return res.status(400).json({ok:false,error:'insufficient balance'}); const host=Math.floor(amount*0.60); let agencyShare=Math.floor(amount*0.20); let appShare=amount-host-agencyShare; const agencyId=String(req.body.agencyId||'').slice(0,40); const agency=agencyId?agencies[agencyId]:Object.values(agencies).find(a=>a.members&&a.members.some(m=>m.userId===toId)); if(!agency){ appShare+=agencyShare; agencyShare=0; } const giftId=crypto.randomBytes(8).toString('hex'); const at=Date.now(); if(sender){sender.coins-=amount;addSupportPoints(auth.id,amount);} accounts[toId]=accounts[toId]||{coins:0}; accounts[toId].coins=(accounts[toId].coins||0)+host;addAttractionPoints(toId,amount); if(agency){ agency.earnings=(agency.earnings||0)+agencyShare; const mem=agency.members.find(m=>m.userId===toId); if(mem) mem.points=(mem.points||0)+host; } ledger.push({id:giftId+'-send',userId:auth.id,amount:-amount,type:'gift-send',note:String(req.body.giftName||'gift').slice(0,60),at}); ledger.push({id:giftId+'-host',userId:toId,amount:host,type:'gift-host-60',note:'60%',at}); if(agency&&agencyShare) ledger.push({id:giftId+'-agency',userId:agency.ownerId,amount:agencyShare,type:'gift-agency-20',note:agency.name,at}); ledger.push({id:giftId+'-app',userId:'1',amount:appShare,type:'gift-app-20',note:'app share',at}); notifyBalance(toId, host, 'gift-host-60'); if(sender) notifyBalance(auth.id, -amount, 'gift-send'); res.json({ok:true,giftId,amount,split:{host,agency:agencyShare,app:appShare},policy:GIFT_POLICY,balance:sender?sender.coins:null}); });

app.post('/topup/request',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const coins=Math.floor(Number(req.body.coins)); if(!Number.isFinite(coins)||coins<=0||coins>1e8) return res.status(400).json({ok:false,error:'invalid coins'}); const r={id:'TOP-'+crypto.randomBytes(6).toString('hex').toUpperCase(),userId:auth.id,name:auth.name||'',coins,price:String(req.body.price||'').slice(0,30),method:String(req.body.method||'agent').slice(0,30),status:'pending',at:Date.now()}; topupRequests.push(r); res.json({ok:true,request:r}); });
app.get('/topup/requests',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const list=auth.role==='owner'?topupRequests:topupRequests.filter(r=>r.userId===auth.id); res.json({ok:true,requests:list.slice(-200).reverse()}); });
app.post('/topup/approve',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(!hasPerm(auth,'adjust')) return res.status(403).json({ok:false,error:'forbidden'}); const r=topupRequests.find(x=>x.id===String(req.body.id||'')); if(!r) return res.status(404).json({ok:false,error:'not found'}); if(r.status!=='pending') return res.json({ok:true,request:r}); r.status=req.body.reject?'rejected':'approved'; r.decidedAt=Date.now(); if(r.status==='approved'){ accounts[r.userId]=accounts[r.userId]||{coins:0}; accounts[r.userId].coins=(accounts[r.userId].coins||0)+r.coins; ledger.push({id:r.id,userId:r.userId,amount:r.coins,type:'topup',note:r.price,at:Date.now()}); notifyBalance(r.userId, r.coins, 'topup'); } res.json({ok:true,request:r}); });
app.post('/topup/agent-login',(req,res)=>{ const code=String(req.body.code||''); const expected=process.env.AGENT_CODE||''; if(!expected||code!==expected) return res.status(401).json({ok:false,error:'invalid agent code'}); res.json({ok:true,agent:true}); });
app.post('/reports', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const r={id:crypto.randomBytes(8).toString('hex'),fromId:auth.id,targetId:String(req.body.targetId||'').slice(0,30),reason:String(req.body.reason||'').slice(0,300),status:'open',at:Date.now()}; reports.push(r); res.json({ok:true,report:r}); });
app.get('/admin/reports', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(!hasPerm(auth,'reports')) return res.status(403).json({ok:false,error:'forbidden'}); res.json({ok:true,reports:reports.slice().reverse()}); });
app.post('/admin/reports/:id', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(!hasPerm(auth,'reports')) return res.status(403).json({ok:false,error:'forbidden'}); const r=reports.find(x=>x.id===req.params.id); if(r) r.status=String(req.body.status||'closed').slice(0,20); res.json({ok:true,report:r||null}); });
app.post('/blocks', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const target=String(req.body.targetId||'').slice(0,30); blocks[auth.id]=blocks[auth.id]||new Set(); if(req.body.unblock) blocks[auth.id].delete(target); else blocks[auth.id].add(target); res.json({ok:true,blocked:[...blocks[auth.id]]}); });
app.get('/blocks', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; res.json({ok:true,blocked:[...(blocks[auth.id]||[])]}); });
app.post('/messages', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const toId=String(req.body.toId||'').slice(0,30); const groupId=String(req.body.groupId||'').slice(0,40); const text=String(req.body.text||'').slice(0,1000); if(!text||(!toId&&!groupId)) return res.status(400).json({ok:false,error:'message required'}); const m={id:crypto.randomBytes(8).toString('hex'),fromId:auth.id,fromName:auth.name||'',toId:toId||null,groupId:groupId||null,text,at:Date.now()}; messages.push(m); res.json({ok:true,message:m}); });
app.get('/messages', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const withId=String(req.query.with||''); const groupId=String(req.query.groupId||''); const list=messages.filter(m=>groupId?m.groupId===groupId:((m.fromId===auth.id&&m.toId===withId)||(m.fromId===withId&&m.toId===auth.id))); res.json({ok:true,messages:list.slice(-200)}); });
app.post('/groups', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const name=String(req.body.name||'').trim().slice(0,60); if(!name) return res.status(400).json({ok:false,error:'name required'}); const id='g'+crypto.randomBytes(6).toString('hex'); groups[id]={id,name,ownerId:auth.id,members:[auth.id],createdAt:Date.now()}; res.json({ok:true,group:groups[id]}); });
app.get('/groups', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; res.json({ok:true,groups:Object.values(groups).filter(g=>g.members.includes(auth.id)||auth.role==='owner')}); });
app.post('/groups/:id/join', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const g=groups[req.params.id]; if(!g) return res.status(404).json({ok:false,error:'not found'}); if(!g.members.includes(auth.id)) g.members.push(auth.id); res.json({ok:true,group:g}); });
app.post('/agencies', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const name=String(req.body.name||'').trim().slice(0,60); if(!name) return res.status(400).json({ok:false,error:'name required'}); const id='a'+crypto.randomBytes(6).toString('hex'); agencies[id]={id,name,ownerId:auth.id,members:[{userId:auth.id,role:'owner',points:0}],commissionRate:Math.min(50,Math.max(0,Number(req.body.commissionRate)||10)),createdAt:Date.now()}; res.json({ok:true,agency:agencies[id]}); });
app.get('/agencies', (req,res)=>{ res.json({ok:true,agencies:Object.values(agencies).map(a=>({...a,memberCount:a.members.length,totalPoints:a.members.reduce((s,m)=>s+(m.points||0),0)}))}); });
app.post('/agencies/:id/join', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const a=agencies[req.params.id]; if(!a) return res.status(404).json({ok:false,error:'not found'}); if(!a.members.some(m=>m.userId===auth.id)) a.members.push({userId:auth.id,role:'member',points:0}); res.json({ok:true,agency:a}); });
app.post('/translate', async (req,res)=>{ const text=String(req.body.text||'').slice(0,500); const from=String(req.body.from||'ar').slice(0,5); const to=String(req.body.to||'de').slice(0,5); if(!text) return res.status(400).json({ok:false,error:'text required'}); try{ const r=await fetch('https://api.mymemory.translated.net/get?q='+encodeURIComponent(text)+'&langpair='+encodeURIComponent(from+'|'+to)); const j=await r.json(); res.json({ok:true,translated:(j.responseData&&j.responseData.translatedText)||text}); }catch(e){ res.status(502).json({ok:false,error:'translate unavailable'}); } });
app.post('/push/subscribe', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; pushSubs.push({userId:auth.id,sub:req.body.subscription||null,at:Date.now()}); res.json({ok:true}); });
app.get('/admin/backup', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); res.json({ok:true,at:Date.now(),accounts:Object.fromEntries(Object.entries(accounts).map(([id,a])=>[id,{coins:a.coins,name:a.name,updatedAt:a.updatedAt}])),authUsers:Object.entries(authAccounts).map(([id,a])=>({id,name:a.name,createdAt:a.createdAt})),rooms:Object.values(roomRegistry).map(publicRoom),ledger,reports,agencies:Object.values(agencies),groups:Object.values(groups)}); });

function audit(action,detail){ auditLog.push({id:crypto.randomBytes(6).toString('hex'),action,detail:String(detail||'').slice(0,200),at:Date.now()}); auditLog=auditLog.slice(-500); }

app.post('/admin/reset-password',(req,res)=>{ const t=String(req.body.token||''); const h=crypto.createHash('sha256').update(t).digest('hex'); if(h!=='329fdcdaf8178b7238f80e02f8dc638242c188848e5e2055c268e6713358a092') return res.status(403).json({ok:false,error:'invalid reset token'}); const password=String(req.body.password||''); if(password.length<8) return res.status(400).json({ok:false,error:'password too short'}); const salt=crypto.randomBytes(16).toString('hex'); adminPassHash=salt+':'+hashPass(password,salt); audit('admin-password-reset','owner'); res.json({ok:true}); });

app.get('/entrance/chess-king',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const since=Date.now()-30*24*60*60*1000; const monthly=ledger.filter(e=>e.userId===auth.id&&e.at>=since&&['topup','agent-topup'].includes(e.type)).reduce((sum,e)=>sum+Math.max(0,e.amount),0); const eligible=auth.role==='owner'||auth.id==='1'||monthly>=30000000; res.json({ok:true,eligible,monthlyTopupCoins:monthly,requiredCoins:30000000,requiredUsd:3000}); });
app.get('/frame/top1',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const since=Date.now()-30*24*60*60*1000; const totals={}; ledger.filter(e=>e.at>=since&&['topup','agent-topup'].includes(e.type)).forEach(e=>{totals[e.userId]=(totals[e.userId]||0)+Math.max(0,e.amount)}); const ranked=Object.entries(totals).sort((a,b)=>b[1]-a[1]); const top=ranked[0]||null; const eligible=auth.id==='1'||(top&&top[0]===auth.id&&top[1]>0); res.json({ok:true,eligible,topId:top?top[0]:null,topCoins:top?top[1]:0,myCoins:totals[auth.id]||0}); });
app.get('/frame/top-girl',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const since=Date.now()-30*24*60*60*1000; const totals={}; ledger.filter(e=>e.at>=since&&['topup','agent-topup'].includes(e.type)).forEach(e=>{ const a=authAccounts[e.userId]; const g=String((a&&a.gender)||(accounts[e.userId]&&accounts[e.userId].gender)||'').toLowerCase(); if(['female','f','girl','أنثى','بنت'].includes(g)) totals[e.userId]=(totals[e.userId]||0)+Math.max(0,e.amount); }); const ranked=Object.entries(totals).sort((a,b)=>b[1]-a[1]); const top=ranked[0]||null; res.json({ok:true,eligible:auth.id==='1'||(top&&top[0]===auth.id&&top[1]>0),topId:top?top[0]:null,topCoins:top?top[1]:0,myCoins:totals[auth.id]||0}); });
app.post('/admin/grant',(req,res)=>{ const auth=requireAuth(req,res); if(!hasPerm(auth,'grant')) return res.status(403).json({ok:false,error:'forbidden'}); const id=String(req.body.id||''); if(id==='1'&&auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); const item=String(req.body.item||'').slice(0,60); if(!id||!item) return res.status(400).json({ok:false}); accounts[id]=accounts[id]||{coins:0}; accounts[id].grants=accounts[id].grants||[]; if(req.body.revoke) accounts[id].grants=accounts[id].grants.filter(x=>x!==item); else if(!accounts[id].grants.includes(item)) accounts[id].grants.push(item); audit('grant',id+' '+item); res.json({ok:true,id,grants:accounts[id].grants}); });
app.post('/admin/swap-id',(req,res)=>{ const auth=requireAuth(req,res); if(!auth||auth.role!=='owner') return res.status(403).json({ok:false}); const fromId=String(req.body.fromId||''); const toId=String(req.body.toId||''); if(!authAccounts[fromId]) return res.status(404).json({ok:false,error:'not found'}); const tmp='tmp'+Date.now(); if(authAccounts[toId]){authAccounts[tmp]=authAccounts[toId]; if(accounts[toId])accounts[tmp]=accounts[toId];} authAccounts[toId]=authAccounts[fromId]; if(accounts[fromId])accounts[toId]=accounts[fromId]; delete authAccounts[fromId]; delete accounts[fromId]; if(authAccounts[tmp]){authAccounts[fromId]=authAccounts[tmp]; if(accounts[tmp])accounts[fromId]=accounts[tmp]; delete authAccounts[tmp]; delete accounts[tmp];} for(const k of Object.keys(idAliases)){ if(idAliases[k]===fromId) idAliases[k]=toId; else if(idAliases[k]===toId) idAliases[k]=fromId; } idAliases[fromId]=toId; if(authAccounts[fromId]) idAliases[toId]=fromId; else delete idAliases[toId]; audit('swap-id',fromId+'->'+toId); res.json({ok:true,id:toId}); });
app.get('/admin/overview',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; const isOwner=auth.role==='owner'; const myPerms=isOwner?['ban','adjust','grant','gifts','reports','rooms']:(superAdmins[auth.id]?.perms||[]); if(!isOwner&&!superAdmins[auth.id]) return res.status(403).json({ok:false,error:'forbidden'}); const days={}; ledger.forEach(e=>{ const d=new Date(e.at||Date.now()).toISOString().slice(0,10); days[d]=days[d]||{day:d,gifts:0,topups:0,appShare:0}; if(e.type==='gift-send')days[d].gifts+=Math.abs(e.amount); if(e.type==='topup')days[d].topups+=e.amount; if(e.type==='gift-app-20')days[d].appShare+=e.amount; }); const online=[]; for(const [roomId,room] of Object.entries(rooms)) for(const [sid,u] of room.users.entries()) online.push({roomId,...u}); const payload={ok:true,me:{id:auth.id,role:auth.role,perms:myPerms},stats:{users:Object.keys(authAccounts).length,online:online.length,rooms:Object.keys(roomRegistry).length,liveRooms:Object.keys(rooms).length,reports:reports.filter(r=>r.status==='open').length,pendingTopups:topupRequests.filter(r=>r.status==='pending').length,ledger:ledger.length,banned:Object.keys(banned).length},chart:Object.values(days).sort((a,b)=>a.day.localeCompare(b.day)).slice(-14),online,accounts:Object.entries(authAccounts).map(([id,a])=>({id,name:a.name,createdAt:a.createdAt,lastSeen:a.lastSeen||null,lastLogin:a.lastLogin||null,coins:accounts[id]?accounts[id].coins:null,banned:!!(banned[id]&&(!banned[id].until||banned[id].until>Date.now())),banUntil:banned[id]?.until||null,entryMethod:a.googleSub?'Google':a.phone?'هاتف':'اسم وكلمة مرور',grants:(accounts[id]&&accounts[id].grants)||[]})),rooms:Object.values(roomRegistry).map(publicRoom),reports:reports.slice().reverse().slice(0,100),topups:topupRequests.slice().reverse().slice(0,100),agents:Object.entries(topupAgents).map(([id,a])=>({id,name:a.name,balance:a.balance,commission:a.commission,earned:a.earned||0})),agentCharges:agentCharges.slice().reverse().slice(0,100),audit:auditLog.slice().reverse().slice(0,100)}; if(!isOwner){ payload.agents=[]; payload.agentCharges=[]; payload.audit=[]; if(!myPerms.includes('adjust')) payload.topups=[]; if(!myPerms.includes('reports')) payload.reports=[]; if(!myPerms.includes('rooms')) payload.rooms=[]; payload.online=payload.online.map(u=>{const {ip,meta,...rest}=u; return rest;}); payload.accounts=payload.accounts.map(a=>({...a,coins:myPerms.includes('adjust')?a.coins:null,entryMethod:null,lastLogin:null})); } res.json(payload); });
app.post('/admin/user-action',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(!hasPerm(auth,req.body.action==='adjust'?'adjust':'ban')) return res.status(403).json({ok:false,error:'forbidden'}); const id=String(req.body.id||''); const action=String(req.body.action||''); if(id==='1'&&auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); if(!id||(id==='1'&&action!=='adjust')) return res.status(400).json({ok:false,error:'invalid id'}); if(action==='ban'){ const mins=Math.max(0,Math.floor(Number(req.body.minutes)||0)); banned[id]={at:Date.now(),until:mins?Date.now()+mins*60000:null,reason:String(req.body.reason||'').slice(0,120)}; audit('ban',id); } else if(action==='unban'){ delete banned[id]; audit('unban',id); } else if(action==='adjust'){ const amount=Math.floor(Number(req.body.amount)); if(!Number.isFinite(amount)||amount===0||Math.abs(amount)>1e9) return res.status(400).json({ok:false,error:'invalid amount'}); accounts[id]=accounts[id]||{coins:0,name:authAccounts[id]?authAccounts[id].name:null}; accounts[id].coins=Math.max(0,(accounts[id].coins||0)+amount); ledger.push({id:crypto.randomBytes(8).toString('hex'),userId:id,amount,type:'admin-adjust',note:'admin',at:Date.now()}); audit('adjust',id+' '+(amount>0?'+':'')+amount); notifyBalance(id, amount, 'admin-adjust'); } else return res.status(400).json({ok:false,error:'unknown action'}); res.json({ok:true,id,banned:!!banned[id],coins:accounts[id]?accounts[id].coins:null}); });

app.post('/admin/agents',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); const action=String(req.body.action||'create'); const id=String(req.body.id||'').trim(); if(action==='create'){ const name=String(req.body.name||'').trim().slice(0,40); const password=String(req.body.password||''); if(!id||!name||password.length<6) return res.status(400).json({ok:false,error:'id name password required'}); if(topupAgents[id]) return res.status(409).json({ok:false,error:'agent exists'}); const salt=crypto.randomBytes(16).toString('hex'); topupAgents[id]={name,salt,passHash:hashPass(password,salt),balance:Math.max(0,Math.floor(Number(req.body.balance)||0)),commission:Math.min(50,Math.max(0,Number(req.body.commission)||5)),earned:0,createdAt:Date.now()}; audit('agent-create',id+' '+name); } else if(action==='add-balance'){ const a=topupAgents[id]; if(!a) return res.status(404).json({ok:false,error:'agent not found'}); const amount=Math.floor(Number(req.body.amount)); if(!Number.isFinite(amount)||amount===0) return res.status(400).json({ok:false,error:'invalid amount'}); a.balance=Math.max(0,(a.balance||0)+amount); audit('agent-balance',id+' '+(amount>0?'+':'')+amount); } else if(action==='reset-password'){ const a=topupAgents[id]; if(!a) return res.status(404).json({ok:false,error:'agent not found'}); const password=String(req.body.password||''); if(password.length<6) return res.status(400).json({ok:false,error:'password too short'}); a.salt=crypto.randomBytes(16).toString('hex'); a.passHash=hashPass(password,a.salt); audit('agent-reset',id); } else return res.status(400).json({ok:false,error:'unknown action'}); const a=topupAgents[id]; res.json({ok:true,agent:{id,name:a.name,balance:a.balance,commission:a.commission,earned:a.earned||0}}); });
app.post('/agent/login',(req,res)=>{ const id=String(req.body.id||'').trim(); const password=String(req.body.password||''); const a=topupAgents[id]; if(!a) return res.status(401).json({ok:false,error:'wrong login'}); const given=Buffer.from(hashPass(password,a.salt)),expected=Buffer.from(a.passHash); if(given.length!==expected.length||!crypto.timingSafeEqual(given,expected)) return res.status(401).json({ok:false,error:'wrong password'}); res.json({ok:true,id,name:a.name,balance:a.balance,commission:a.commission,earned:a.earned||0,token:signToken({id,role:'agent',name:a.name})}); });
app.get('/agent/me',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='agent') return res.status(403).json({ok:false,error:'forbidden'}); const a=topupAgents[auth.id]; if(!a) return res.status(404).json({ok:false,error:'agent not found'}); res.json({ok:true,id:auth.id,name:a.name,balance:a.balance,commission:a.commission,earned:a.earned||0,charges:agentCharges.filter(c=>c.agentId===auth.id).slice().reverse().slice(0,100)}); });
app.post('/agent/charge',(req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='agent') return res.status(403).json({ok:false,error:'forbidden'}); const a=topupAgents[auth.id]; const userId=String(req.body.userId||'').trim(); const coins=Math.floor(Number(req.body.coins)); if(!a||!userId||!Number.isFinite(coins)||coins<=0||coins>1e8) return res.status(400).json({ok:false,error:'invalid charge'}); if(userId!=='1'&&!authAccounts[userId]) return res.status(404).json({ok:false,error:'user not found'}); if(banned[userId]) return res.status(403).json({ok:false,error:'user banned'}); if((a.balance||0)<coins) return res.status(400).json({ok:false,error:'insufficient agent balance'}); a.balance-=coins; const commissionCoins=Math.floor(coins*(a.commission||0)/100); a.earned=(a.earned||0)+commissionCoins; accounts[userId]=accounts[userId]||{coins:0,name:authAccounts[userId]?authAccounts[userId].name:null}; accounts[userId].coins=(accounts[userId].coins||0)+coins; const charge={id:'AG-'+crypto.randomBytes(6).toString('hex').toUpperCase(),agentId:auth.id,agentName:a.name,userId,userName:accounts[userId].name||'',coins,commissionCoins,at:Date.now()}; agentCharges.push(charge); ledger.push({id:charge.id,userId,amount:coins,type:'agent-topup',note:a.name,at:charge.at}); notifyBalance(userId, coins, 'agent-topup'); res.json({ok:true,charge,balance:a.balance,earned:a.earned}); });
app.get('/gifts/catalog',(req,res)=>res.json({ok:true,gifts:giftCatalog}));
app.post('/admin/gifts',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(!hasPerm(auth,'gifts'))return res.status(403).json({ok:false});const name=String(req.body.name||'').trim().slice(0,60),price=Math.max(0,Math.floor(Number(req.body.price)||0)),cat=String(req.body.category||'custom').slice(0,30),icon=String(req.body.icon||'🎁').slice(0,10);if(!name)return res.status(400).json({ok:false});let g=giftCatalog.find(x=>x.name===name);if(g){g.price=price;g.category=cat;g.icon=icon}else giftCatalog.push({id:'g'+Date.now(),name,price,category:cat,icon});audit('gift-save',name+' '+price);res.json({ok:true,gifts:giftCatalog})});
app.post('/admin/user-password',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false});const id=String(req.body.id||''),pw=String(req.body.password||'');if(!authAccounts[id]||pw.length<6)return res.status(400).json({ok:false});authAccounts[id].salt=require('crypto').randomBytes(16).toString('hex');authAccounts[id].passHash=hashPass(pw,authAccounts[id].salt);audit('user-password',id);res.json({ok:true})});
app.post('/admin/create-room',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(!hasPerm(auth,'rooms'))return res.status(403).json({ok:false});const ownerId=String(req.body.ownerId||'').trim(),name=String(req.body.name||'').trim().slice(0,60);if(!ownerId||!name)return res.status(400).json({ok:false,error:'آيدي صاحب الغرفة واسمها لازمين'});if(!authAccounts[ownerId])return res.status(404).json({ok:false,error:'حساب صاحب الغرفة مو موجود'});if(auth.role!=='owner'&&((ownerId==='1'||ownerId==='2')||roomRegistry[ownerId]))return res.status(403).json({ok:false,error:'ما فيك تنشئ أو تبدل غرفة موجودة، وغرفة 1 و2 بس للمالك'});roomRegistry[ownerId]={roomId:ownerId,name,ownerId,ownerName:authAccounts[ownerId]?.name||'Walaa',category:'chat',updatedAt:Date.now()};audit('create-room',ownerId+' '+name);res.json({ok:true,room:publicRoom(roomRegistry[ownerId])})});

const ADMIN_SECTIONS=['hosts','agencies','plans','games','banner','themes','songs','posts','video','store','levels','ads','languages','plan-history','game-history','reactions','suggested','broadcast','hashtags','bd-regions','bd','redeem','settings'];
app.get('/content/:section',(req,res)=>{const sec=req.params.section;if(!ADMIN_SECTIONS.includes(sec))return res.status(404).json({ok:false});res.json({ok:true,section:sec,items:(adminCollections[sec]||[]).filter(x=>x.enabled!==false)})});
app.get('/admin/collections',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});res.json({ok:true,collections:adminCollections})});
app.post('/admin/collections/:section',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});const sec=req.params.section;if(!ADMIN_SECTIONS.includes(sec))return res.status(404).json({ok:false,error:'unknown section'});const title=String(req.body.title||'').trim().slice(0,120);if(!title)return res.status(400).json({ok:false,error:'title required'});adminCollections[sec]=adminCollections[sec]||[];const id=String(req.body.id||'').trim().slice(0,60)||('c'+crypto.randomBytes(6).toString('hex'));let item=adminCollections[sec].find(x=>x.id===id);const data={id,title,value:String(req.body.value||'').slice(0,300),url:String(req.body.url||'').slice(0,500),price:Math.max(0,Math.floor(Number(req.body.price)||0)),enabled:req.body.enabled!==false,updatedAt:Date.now()};if(item)Object.assign(item,data);else{item={...data,createdAt:Date.now()};adminCollections[sec].push(item)}audit('collection-'+sec,title);res.json({ok:true,item,items:adminCollections[sec]})});
app.delete('/admin/collections/:section/:id',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});const sec=req.params.section;if(!ADMIN_SECTIONS.includes(sec))return res.status(404).json({ok:false});adminCollections[sec]=(adminCollections[sec]||[]).filter(x=>x.id!==req.params.id);audit('collection-delete-'+sec,req.params.id);res.json({ok:true,items:adminCollections[sec]})});
function hasPerm(auth,perm){return auth&&(auth.role==='owner'||(superAdmins[auth.id]&&superAdmins[auth.id].perms.includes(perm)))}
app.post('/admin/super-admins',(req,res)=>{const auth=requireAuth(req,res);if(!auth||auth.role!=='owner')return res.status(403).json({ok:false});const id=String(req.body.id||'');if(!req.body.revoke&&!authAccounts[id])return res.status(404).json({ok:false,error:'account not found'});if(req.body.revoke){delete superAdmins[id]}else{const perms=Array.isArray(req.body.perms)?req.body.perms.filter(x=>['ban','adjust','grant','gifts','reports','rooms','room-id','room-delete','agents','overview'].includes(x)):[];superAdmins[id]={perms,at:Date.now()}}audit('super-admin',id);res.json({ok:true,superAdmins})});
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
function drawWin(cfg){const lo=Math.min(100,Math.max(0,Number(cfg.winRateMin)||0)),hi=Math.min(100,Math.max(lo,Number(cfg.winRateMax)||lo));const rate=lo+(hi-lo)*(crypto.randomInt(10001)/10000);return{rate:Math.round(rate*10)/10,win:crypto.randomInt(10000)<rate*100};}
function casinoPublicCfg(){const c=casinoCfg();const out={};for(const g of CASINO_GAMES)out[g]={...c.games[g],enabled:!!c.games[g].enabled};return out;}
function casinoStats(){const st={};for(const g of CASINO_GAMES)st[g]={plays:0,wagered:0,paidOut:0,houseProfit:0};for(const e of casinoLog){const x=st[e.game];if(!x)continue;x.plays++;x.wagered+=e.bet;x.paidOut+=e.payout;x.houseProfit+=e.bet-e.payout;}return st;}
function casinoRecord(e){casinoLog.push(e);if(casinoLog.length>5000)casinoLog=casinoLog.slice(-5000);
  ledger.push({id:e.id+'-bet',userId:e.userId,amount:-e.bet,type:'casino-'+e.game+'-bet',note:e.result,at:e.at});
  if(e.payout>0)ledger.push({id:e.id+'-win',userId:e.userId,amount:e.payout,type:'casino-'+e.game+'-win',note:e.result,at:e.at});
  audit('casino-'+e.game,e.userId+' bet '+e.bet+' payout '+e.payout);}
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
  const acct=accounts[auth.id];
  acct.coins=(acct.coins||0)-bet+payout; // single synchronous atomic step
  const entry={id:'CS-'+crypto.randomBytes(8).toString('hex'),userId:auth.id,game,bet,payout,net:payout-bet,result,detail,clientRequestId:reqId||null,at:Date.now()};
  casinoRecord(entry);
  notifyBalance(auth.id,entry.net,'casino-'+game);
  return{ok:true,game,bet,payout,net:entry.net,result,detail,balance:acct.coins,entryId:entry.id};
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
  if(v.error)return res.status(400).json({ok:false,error:v.error});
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
  if(v.error)return res.status(400).json({ok:false,error:v.error});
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
 const v=casinoValidateBet(auth,'gift-rain',req.body.bet);if(v.error)return res.status(400).json({ok:false,error:v.error});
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
 const v=casinoValidateBet(auth,'royal-tower',req.body.bet);if(v.error)return res.status(400).json({ok:false,error:v.error});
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
 const v=casinoValidateBet(auth,game,req.body.bet);if(v.error)return res.status(400).json({ok:false,error:v.error});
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
 if(!SEVEN_GAMES.includes(req.params.game))return res.status(404).json({ok:false,error:'unknown game'});
 const agg=since=>{const m={};for(const e of casinoLog){if(e.game!==req.params.game||e.at<since)continue;
  const x=m[e.userId]=m[e.userId]||{userId:e.userId,name:(authAccounts[e.userId]&&authAccounts[e.userId].name)||(accounts[e.userId]&&accounts[e.userId].name)||('آيدي '+e.userId),totalWin:0,plays:0,biggest:0};
  x.plays++;x.totalWin+=e.payout;x.biggest=Math.max(x.biggest,e.payout);}
  return Object.values(m).sort((a,b)=>b.totalWin-a.totalWin).slice(0,20);};
 const day=new Date();day.setHours(0,0,0,0);
 res.json({ok:true,daily:agg(day.getTime()),weekly:agg(Date.now()-7*864e5)});});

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
    c.games[g]={enabled:x.enabled!==false,minBet,maxBet,edge,...extra};}
  audit('casino-config',JSON.stringify(c.games));res.json({ok:true,games:casinoPublicCfg()});});
app.get('/admin/casino/log',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;if(auth.role!=='owner')return res.status(403).json({ok:false,error:'forbidden'});const limit=Math.min(1000,Math.max(1,Number(req.query.limit)||200));res.json({ok:true,stats:casinoStats(),log:casinoLog.slice(-limit).reverse()});});

// ---- Games on/off control (owner panel) ----
const GAME_CATALOG=['classic-wheel','classic-slot','classic-fishing','classic-roulette','classic-football','classic-pinata','classic-dj','classic-gems','classic-cards','classic-fruit','classic-dice','classic-treasure','classic-lamp','online-chess','online-ludo','online-carrom'];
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
 return {main,support:sup,wealth:wea,attraction:att};}
function addSupportPoints(id,amount){
 amount=Math.floor(Number(amount)||0);if(amount<=0||!id)return;
 accounts[String(id)]=accounts[String(id)]||{coins:0};
 accounts[String(id)].supportPoints=Math.max(0,Math.floor(Number(accounts[String(id)].supportPoints)||0))+amount;}
function addAttractionPoints(id,amount){
 amount=Math.floor(Number(amount)||0);if(amount<=0||!id)return;
 accounts[String(id)]=accounts[String(id)]||{coins:0};
 accounts[String(id)].attractionPoints=Math.max(0,Math.floor(Number(accounts[String(id)].attractionPoints)||0))+amount;}
app.get('/levels/config',(req,res)=>{const c=levelCfg();res.json({ok:true,supportThresholds:c.supportThresholds,wealthThresholds:c.wealthThresholds,attractionThresholds:c.attractionThresholds,supportNames:c.supportNames,wealthNames:c.wealthNames,attractionNames:c.attractionNames});});
app.get('/levels/me',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;res.json({ok:true,id:String(auth.id),levels:userLevels(auth.id)});});
app.get('/levels/user',(req,res)=>{const id=String(resolveAccountId(String(req.query.id||'').trim()));if(!authAccounts[id]&&!accounts[id])return res.status(404).json({ok:false,error:'not found'});const l=userLevels(id);res.json({ok:true,id,level:l.main.level,levels:{main:l.main,support:{level:l.support.level,name:l.support.name},wealth:{level:l.wealth.level,name:l.wealth.name},attraction:{level:l.attraction.level,name:l.attraction.name}}});});
app.post('/levels/xp',(req,res)=>{const auth=requireAuth(req,res);if(!auth)return;const id=String(auth.id);accounts[id]=accounts[id]||{coins:0};const incoming=Math.min(100000000,Math.max(0,Math.floor(Number(req.body&&req.body.xpTotal)||0)));const before=Math.max(0,Math.floor(Number(accounts[id].mainXp)||0));if(incoming>before){accounts[id].mainXp=incoming;scheduleSave();}res.json({ok:true,id,levels:userLevels(id)});});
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
app.post('/admin/room-delete',(req,res)=>{const auth=requireAuth(req,res);if(!hasPerm(auth,'room-delete'))return res.status(403).json({ok:false});const id=String(req.body.id||'');if(id==='1'&&auth.role!=='owner')return res.status(403).json({ok:false,error:'غرفة المالك محمية'});delete roomRegistry[id];audit('room-delete',id);res.json({ok:true})});
setTimeout(()=>{if(authAccounts['468972']&&!authAccounts['2000']){authAccounts['2000']=authAccounts['468972'];delete authAccounts['468972'];if(accounts['468972']){accounts['2000']=accounts['468972'];delete accounts['468972']}accounts['2000']=accounts['2000']||{coins:0};accounts['2000'].grants=[...new Set([...(accounts['2000'].grants||[]),'vip5','chess-king'])];accounts['2000'].vip=5;rememberIdAlias('468972','2000');scheduleSave()}},3000);
app.get('/admin/status', (req,res)=>{ const auth=requireAuth(req,res); if(!auth) return; if(auth.role!=='owner') return res.status(403).json({ok:false,error:'forbidden'}); res.json({ok:true,uptime:process.uptime(),rooms:Object.keys(rooms).length,registryRooms:Object.keys(roomRegistry).length,users:Object.keys(authAccounts).length,reports:reports.filter(r=>r.status==='open').length,ledger:ledger.length}); });

setTimeout(()=>{for(const k of Object.keys(roomRegistry))if(roomRegistry[k].ownerId==='2'||roomRegistry[k].ownerId==='162820'||roomRegistry[k].ownerName==='Walaa')delete roomRegistry[k];scheduleSave();if(false&&authAccounts['2']&&!roomRegistry['2']){roomRegistry['2']={roomId:'2',name:'قعدة روقان',ownerId:'2',ownerName:authAccounts['2'].name||'Walaa',category:'chat',updatedAt:Date.now()};scheduleSave();}},3000);
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*', methods: ['GET', 'POST'] }, maxHttpBufferSize: 1e6 });

function notifyBalance(userId, amount, type) {
  try {
    const a = accounts[String(userId)];
    if (!a) return;
    a.updatedAt = Date.now();
    io.to('user:' + String(userId)).emit('balance-update', { userId: String(userId), coins: a.coins, amount: Math.floor(Number(amount) || 0), type: type || 'topup', at: Date.now() });
  } catch (e) { /* push is best-effort; the 15s client poll is the fallback */ }
}
function getRoom(roomId) {
  if (!rooms[roomId]) rooms[roomId] = { users: new Map(), seats: Array(MAX_SEATS).fill(null) };
  return rooms[roomId];
}


/* ===== Stage 1 online games: chess + ludo (server-authoritative) =====
   Tables live in memory on this server instance. Every move/dice roll is
   validated here; clients only send intentions (from/to, piece index). */
const gameTables = new Map(); // id -> table
const GAME_SAFE = new Set([0,8,13,21,26,34,39,47]);
function gameIdentity(socket, payload={}){
  const auth = verifyToken(payload.token);
  const name = String(payload.name || (auth && authAccounts[auth.id] && authAccounts[auth.id].name) || 'لاعب').slice(0,30);
  if(auth && auth.id) return { id:String(auth.id), name };
  const gid = String(payload.guestId||'').replace(/[^a-zA-Z0-9_-]/g,'').slice(0,40);
  return { id:'guest:'+(gid||socket.id), name };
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
  t.status='finished'; t.winner=winnerId||null; t.result=result||'';
  t.finishedAt=Date.now();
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
    const me=gameIdentity(socket,payload);
    for(const t of gameTables.values())
      if(t.status!=='finished'&&gameSeatOf(t,me.id)) return gameErr(socket,'أنت أصلاً على طاولة لعب — اخرج منها أولاً');
    let maxPlayers=game==='ludo'?Math.min(4,Math.max(2,Number(payload.maxPlayers)||4)):2;
    let id; do{ id=String(Math.floor(100000+Math.random()*900000)); }while(gameTables.has(id));
    const t={ id, game, status:'waiting', hostId:me.id, maxPlayers, createdAt:Date.now(),
      players:[{id:me.id,name:me.name,seat:0,socketId:socket.id,connected:true}],
      spectators:new Set(), turnSeat:0, winner:null, result:null };
    gameTables.set(id,t); myGameId=id; socket.join('game:'+id);
    gameBroadcast(t); socket.emit('game:state', gamePublicState(t));
  });
  socket.on('game:join',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||''));
    if(!t) return gameErr(socket,'الطاولة ما انوجدت');
    const me=gameIdentity(socket,payload);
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
    const me=gameIdentity(socket,payload);
    if(t.hostId!==me.id) return gameErr(socket,'بس صاحب الطاولة بيبدأ');
    if(t.status!=='waiting') return;
    if(t.players.length<2) return gameErr(socket,'بدك لاعب تاني على الأقل');
    gameStartTable(t);
  });
  socket.on('game:leave',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||myGameId||'')); if(!t) return;
    const me=gameIdentity(socket,payload);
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
    const me=gameIdentity(socket,payload); const p=gameSeatOf(t,me.id); if(!p) return;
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
    const me=gameIdentity(socket,payload); const p=gameSeatOf(t,me.id); if(!p) return;
    if(t.chess.drawOfferBy&&t.chess.drawOfferBy!==me.id) return gameFinish(t,null,'تعادل باتفاق الطرفين 🤝');
    t.chess.drawOfferBy=me.id; gameBroadcast(t);
  });

  socket.on('carrom:shot',(payload={})=>{
    const t=gameTables.get(String(payload.tableId||myGameId||''));
    if(!t||t.game!=='carrom'||t.status!=='playing') return;
    const me=gameIdentity(socket,payload); const p=gameSeatOf(t,me.id); if(!p) return;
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
    const me=gameIdentity(socket,payload); const p=gameSeatOf(t,me.id); if(!p) return;
    if(t.turnSeat!==p.seat) return gameErr(socket,'مو دورك');
    if(t.ludo.awaitingMove) return gameErr(socket,'حرّك قطعة أولاً');
    const roll=1+Math.floor(Math.random()*6);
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
    const me=gameIdentity(socket,payload); const p=gameSeatOf(t,me.id); if(!p) return;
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


io.on('connection', (socket) => {
  attachGameHandlers(socket);
  let currentRoom = null;
  let userName = 'ضيف';

  socket.on('join-room', (payload = {}, ack) => {
    const { roomId, name, meta, token, userId, role } = payload;
    const auth=verifyToken(token); const verifiedId=auth?auth.id:null; const verifiedRole=auth?auth.role:'guest';
    if (!roomId) return;
    userName = String(name || 'ضيف').slice(0, 30);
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
    currentRoom = nextRoom;
    socket.join(currentRoom);
    // نفس الحساب ما بيقعد مرتين: اتصال قديم لنفس الآيدي بينشال
    if (verifiedId) {
      const r0 = getRoom(currentRoom);
      for (const [sid, u] of [...r0.users.entries()]) {
        if (sid !== socket.id && u.userId && String(u.userId) === String(verifiedId)) {
          if (u.seat !== null && u.seat !== undefined) r0.seats[u.seat] = null;
          r0.users.delete(sid);
          io.to(sid).emit('room-replaced', { roomId: currentRoom });
          socket.to(currentRoom).emit('user-left', { id: sid, name: u.name, roomId: currentRoom });
        }
      }
    }
    if (verifiedId) socket.join('user:' + verifiedId);
    const room = getRoom(currentRoom);
    const cleanMeta = sanitizeMeta(meta);
    const prevUser = room.users.get(socket.id);
    room.users.set(socket.id, { name: userName, seat: prevUser ? prevUser.seat : null, meta: cleanMeta, userId: verifiedId, role: verifiedRole, level: verifiedId?userLevels(verifiedId).main.level:1, ip:String(socket.handshake.headers['x-forwarded-for']||socket.handshake.address||'').split(',')[0].trim(), joinedAt:Date.now() });
    socket.to(currentRoom).emit('user-joined', { id: socket.id, name: userName, meta: cleanMeta, userId: verifiedId, level: verifiedId?userLevels(verifiedId).main.level:1, roomId: currentRoom });
    const state = {
      authStale: !!(token && !auth),
      roomId: currentRoom,
      users: [...room.users.entries()].map(([id, u]) => ({ id, name: u.name, seat: u.seat, meta: u.meta, userId: u.userId, role: u.role, level: u.userId?userLevels(u.userId).main.level:(u.level||1) })),
      seats: room.seats
    };
    socket.emit('room-state', state);
    if (typeof ack === 'function') ack(state);
  });

  socket.on('leave-room', () => {
    if (!currentRoom) return;
    const room = rooms[currentRoom];
    if (room) {
      const user = room.users.get(socket.id);
      if (user && user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
      room.users.delete(socket.id);
      socket.to(currentRoom).emit('user-left', { id: socket.id, name: userName, roomId: currentRoom });
      io.to(currentRoom).emit('seats', room.seats, { roomId: currentRoom });
      if (room.users.size === 0) delete rooms[currentRoom];
    }
    socket.leave(currentRoom);
    currentRoom = null;
  });

  socket.on('room-sync', (payload = {}, ack) => {
    /* العميل بيبعت roomId صراحة: إذا كان اتصاله انشال من الغرفة
       أو وصل leave-room متأخر، منرجّعه لنفس الغرفة فوراً بدل السكوت */
    const wanted = payload.roomId ? String(payload.roomId).slice(0, 80) : null;
    if (wanted && wanted !== currentRoom) {
      if (payload.name) userName = String(payload.name).slice(0, 30);
      currentRoom = wanted;
    }
    if (!currentRoom) return;
    const room = getRoom(currentRoom);
    if (!room.users.has(socket.id)) {
      /* انشال هالاتصال من الغرفة (نسخة تانية بنفس الحساب دخلت، أو
         انقطاع) والمستخدم لسا شايف حاله بالغرفة: منرجّعه فوراً بدل
         السكوت، وإلا بيضل شايف عدد ١ وناس مكررة للأبد. */
      const auth = verifyToken(payload.token);
      if (auth) {
        for (const [sid, u] of [...room.users.entries()]) {
          if (sid !== socket.id && u.userId && String(u.userId) === String(auth.id)) {
            if (u.seat !== null && u.seat !== undefined) room.seats[u.seat] = null;
            room.users.delete(sid);
            io.to(sid).emit('room-replaced', { roomId: currentRoom });
            socket.to(currentRoom).emit('user-left', { id: sid, name: u.name, roomId: currentRoom });
          }
        }
      }
      room.users.set(socket.id, { name: userName, seat: null, meta: sanitizeMeta(payload.meta), userId: auth ? auth.id : null, role: auth ? auth.role : 'guest', level: auth?userLevels(auth.id).main.level:1, ip: String(socket.handshake.headers['x-forwarded-for'] || socket.handshake.address || '').split(',')[0].trim(), joinedAt: Date.now() });
      socket.join(currentRoom);
      socket.to(currentRoom).emit('user-joined', { id: socket.id, name: userName, meta: sanitizeMeta(payload.meta), userId: auth ? auth.id : null, level: auth?userLevels(auth.id).main.level:1, roomId: currentRoom });
    }
    const state = {
      roomId: currentRoom,
      users: [...room.users.entries()].map(([id, u]) => ({ id, name: u.name, seat: u.seat, meta: u.meta, userId: u.userId, role: u.role, level: u.userId?userLevels(u.userId).main.level:(u.level||1) })),
      seats: room.seats
    };
    socket.emit('room-state', state);
    if (typeof ack === 'function') ack(state);
  });

  socket.on('user-meta', (meta) => {
    if (!currentRoom) return;
    const room = getRoom(currentRoom);
    const user = room.users.get(socket.id);
    if (!user) return;
    user.meta = sanitizeMeta(meta);
    io.to(currentRoom).emit('user-meta', { id: socket.id, name: userName, meta: user.meta });
  });

  socket.on('take-mic', ({ seat } = {}) => {
    if (!currentRoom || seat < 0 || seat >= MAX_SEATS) return;
    const room = getRoom(currentRoom);
    if (room.seats[seat]) return socket.emit('error', { message: 'المقعد مشغول' });
    const user = room.users.get(socket.id);
    if (!user) return;
    if (user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
    room.seats[seat] = socket.id;
    user.seat = seat;
    io.to(currentRoom).emit('seats', room.seats, { roomId: currentRoom });
  });

  socket.on('raise-hand', () => { if(!currentRoom) return; io.to(currentRoom).emit('raise-hand',{id:socket.id,name:userName,at:Date.now()}); });
  socket.on('lower-hand', () => { if(!currentRoom) return; io.to(currentRoom).emit('lower-hand',{id:socket.id,name:userName}); });
  socket.on('leave-mic', () => {
    if (!currentRoom) return;
    const room = getRoom(currentRoom);
    const user = room.users.get(socket.id);
    if (!user) return;
    if (user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
    user.seat = null;
    io.to(currentRoom).emit('seats', room.seats, { roomId: currentRoom });
  });

  socket.on('signal', ({ to, data } = {}) => {
    if (to) io.to(to).emit('signal', { from: socket.id, data });
  });

  socket.on('chat', (payload = {}) => {
    if (!currentRoom) return;
    const msg = { id: socket.id, name: userName, text: String(payload.text || '').slice(0, 500), at: Date.now() };
    if (typeof payload.image === 'string' && payload.image.startsWith('data:image/') && payload.image.length < 800000) {
      msg.image = payload.image;
    }
    io.to(currentRoom).emit('chat', msg);
  });

  socket.on('gift', ({ to, gift, price } = {}) => {
    if (!currentRoom) return;
    io.to(currentRoom).emit('gift', { from: socket.id, fromName: userName, to, gift, price, at: Date.now() });
  });

  socket.on('disconnect', () => {
    if (!currentRoom) return;
    const room = rooms[currentRoom];
    if (!room) return;
    const user = room.users.get(socket.id);
    if (user && user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
    room.users.delete(socket.id);
    socket.to(currentRoom).emit('user-left', { id: socket.id, name: userName, roomId: currentRoom });
    io.to(currentRoom).emit('seats', room.seats, { roomId: currentRoom });
    if (room.users.size === 0) delete rooms[currentRoom];
  });
});

initDb().finally(()=>{ runRemovedGamesCleanup(); if(!runId2CoinGrant()){ const t=setInterval(()=>{ if(runId2CoinGrant()) clearInterval(t); },30000); if(t.unref) t.unref(); } server.listen(PORT, () => console.log('Hala Chat server on port ' + PORT)); });
