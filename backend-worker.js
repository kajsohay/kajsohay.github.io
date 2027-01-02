// KajSohay Backend — Cloudflare Worker + D1
// Accounts, stores, products, orders, manual bKash, domain connect, agent catalog answer.
// Security: allowlisted CORS, security headers, rate limits, hashed session tokens,
// PBKDF2 password hashing (versioned iterations), input caps. No secrets in this file.
const uid=()=>crypto.randomUUID();
const slugify=s=>String(s||'').toLowerCase().trim().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
const str=(v,max)=>String(v??'').trim().slice(0,max);
const num=(v,min,max)=>{const n=+v;return Number.isFinite(n)?Math.min(max,Math.max(min,n)):null};
const PW_ITER=100000; // Cloudflare Workers PBKDF2 cap is 100000 iterations; higher throws (error 1101)
async function hashPw(pw,salt){
  const m=String(salt).match(/^v2\$(\d+)\$(.+)$/);
  const iter=Math.min(100000,m?+m[1]:100000), rawSalt=m?m[2]:String(salt);
  const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(String(pw)),'PBKDF2',false,['deriveBits']);
  const b=await crypto.subtle.deriveBits({name:'PBKDF2',salt:new TextEncoder().encode(rawSalt),iterations:iter,hash:'SHA-256'},k,256);
  return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');}
const newSalt=()=>'v2$'+PW_ITER+'$'+uid();
const safeEq=(a,b)=>{a=String(a);b=String(b);if(a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0};
async function sha256hex(x){const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(String(x)));return [...new Uint8Array(b)].map(v=>v.toString(16).padStart(2,'0')).join('')}
// Best-effort per-isolate rate limit (resets on isolate recycle; use KV/Durable Object or
// Cloudflare rate-limiting rules for a hard guarantee at scale).
const RL=new Map();
function rateLimited(key,limit,windowMs){
  const now=Date.now();let e=RL.get(key);
  if(!e||now-e.start>=windowMs){e={start:now,count:0};RL.set(key,e)}
  e.count++;
  if(RL.size>5000){for(const [k,v] of RL)if(now-v.start>=windowMs)RL.delete(k)}
  return e.count>limit?Math.ceil((e.start+windowMs-now)/1000):0;}
const ALLOWED_ORIGINS=new Set(['https://kajsohay.github.io','https://kajsohay.com','https://www.kajsohay.com']);
function corsOrigin(req){
  const o=req.headers.get('origin')||'';
  if(ALLOWED_ORIGINS.has(o))return o;
  try{const u=new URL(o);
    if(u.protocol==='https:'&&u.hostname.endsWith('.kajsohay.com'))return o;
    if((u.hostname==='localhost'||u.hostname==='127.0.0.1')&&(u.protocol==='http:'||u.protocol==='https:'))return o;
  }catch(e){}
  return null;}
function makeJson(req){
  const origin=corsOrigin(req);
  // 204/205/304 are null-body statuses: Response constructor throws if given a body,
  // which broke CORS preflight (OPTIONS returned 500 instead of 204).
  return (o,status=200,extra={})=>{const nullBody=status===204||status===205||status===304;
    return new Response(nullBody?null:JSON.stringify(o),{status,headers:{
    ...(nullBody?{}:{'content-type':'application/json; charset=utf-8'}),
    'x-content-type-options':'nosniff','x-frame-options':'DENY','referrer-policy':'no-referrer',
    'cache-control':'no-store',"content-security-policy":"default-src 'none'; frame-ancestors 'none'",
    ...(origin?{'access-control-allow-origin':origin,'vary':'Origin',
      'access-control-allow-headers':'content-type,authorization',
      'access-control-allow-methods':'GET,POST,OPTIONS','access-control-max-age':'86400'}:{}),
    ...extra}});};} 
const validImage=v=>{const x=String(v||'');return !x||/^https:\/\/[^\s"'<>]+$/i.test(x)||/^data:image\/(png|jpe?g|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(x)};
export async function handle(req,env){
  const url=new URL(req.url),p=url.pathname;
  const json=makeJson(req);
  if(req.method==='OPTIONS')return corsOrigin(req)?json(null,204):json({error:'origin not allowed'},403);
  const db=env.DB;
  let body={};
  if(req.method!=='GET'){
    const text=await req.text().catch(()=>'');
    if(text.length>1500000)return json({error:'তথ্য অনেক বড় হয়ে গেছে'},413);
    try{body=text?JSON.parse(text):{}}catch(e){return json({error:'সঠিক তথ্য দিন'},400)}
    if(!body||typeof body!=='object'||Array.isArray(body))return json({error:'সঠিক তথ্য দিন'},400);
  }
  const ip=req.headers.get('cf-connecting-ip')||req.headers.get('x-forwarded-for')||'unknown';
  const limited=(bucket,limit,windowMs)=>{const retry=rateLimited(bucket+':'+ip,limit,windowMs);
    return retry?json({error:'অনেকবার চেষ্টা হয়েছে, কিছুক্ষণ পর আবার চেষ্টা করুন'},429,{'retry-after':String(retry)}):null};
  const auth=async()=>{const t=(req.headers.get('authorization')||'').replace(/^Bearer\s+/i,'').trim();if(!t||t.length>200)return null;
    const s=await db.prepare('SELECT * FROM sessions WHERE token=? AND expires_at>?').bind(await sha256hex(t),Date.now()).first();return s?s.user_id:null;};
  const newSession=async(userId)=>{const token=uid()+uid();
    await db.prepare('INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)').bind(await sha256hex(token),userId,Date.now()+30*864e5).run();return token};
  // --- KajSohay parity layer: config/coupons/landing/courier/abandoned live in service_requests (details=JSON, service='ks:*') so no DB migration is needed to deploy. Proper tables are in schema-v2.sql for later.
  const parseJ=(x,f)=>{try{return JSON.parse(x||'')}catch(e){return f}};
  const isBooking=o=>{const i=parseJ(o&&o.items,null);return !!(i&&!Array.isArray(i)&&i.type==='booking')};
  const allConfigs=async()=>((await db.prepare('SELECT * FROM service_requests').all()).results||[]).filter(r=>String(r.service||'').startsWith('ks:')&&r.status!=='deleted').map(r=>({...r,data:parseJ(r.details,{})}));
  const storeConfigs=async(storeId,kind)=> (await allConfigs()).filter(r=>r.data.store_id===storeId&&(!kind||r.service==='ks:'+kind));
  const latestConfig=async(storeId,kind)=>{const r=await storeConfigs(storeId,kind);return r.length?r[r.length-1].data:null};
  const saveConfig=async(userId,kind,data)=>{const id=uid();await db.prepare('INSERT INTO service_requests(id,user_id,service,details,status,created_at) VALUES(?,?,?,?,?,?)').bind(id,userId,'ks:'+kind,JSON.stringify(data),'active',Date.now()).run();return id};
  const ownStore=async(storeId)=>{const userId=await auth();if(!userId)return{error:json({error:'লগইন করুন'},401)};const st=await db.prepare('SELECT * FROM stores WHERE id=? AND owner_id=?').bind(storeId||'',userId).first();if(!st)return{error:json({error:'দোকান আপনার নয়'},403)};return{userId,store:st}};
  const myStoreIds=async(userId)=>((await db.prepare('SELECT * FROM stores WHERE owner_id=?').bind(userId).all()).results||[]);
  const myAllOrders=async(userId)=>{const stores=await myStoreIds(userId);const ids=stores.map(x=>x.id);const r=await db.prepare('SELECT o.* FROM orders o JOIN stores s ON s.id=o.store_id WHERE s.owner_id=? ORDER BY o.created_at DESC').bind(userId).all();return{stores,orders:(r.results||[]).filter(o=>ids.includes(o.store_id))}};
  if(p==='/health')return json({ok:true,service:'kajsohay-backend',version:'mvp-1'});
  if(p==='/api/signup'&&req.method==='POST'){
    const rl=limited('signup',20,3600e3);if(rl)return rl;
    const name=str(body.name,80),identity=str(body.identity,120).toLowerCase(),password=typeof body.password==='string'?body.password:'';
    if(!name||!identity||password.length<8||password.length>128)return json({error:'নাম, ইমেইল/মোবাইল ও কমপক্ষে ৮ অক্ষরের পাসওয়ার্ড দিন'},400);
    if(!(/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(identity)||/^\+?[0-9]{10,15}$/.test(identity)))return json({error:'সঠিক ইমেইল বা মোবাইল নম্বর দিন'},400);
    const exist=await db.prepare('SELECT id FROM users WHERE identity=?').bind(identity).first();
    if(exist)return json({error:'এই ইমেইল/মোবাইলে অ্যাকাউন্ট আছে, লগইন করুন'},409);
    const id=uid(),salt=newSalt(),hash=await hashPw(password,salt);
    await db.prepare('INSERT INTO users(id,name,identity,pw_hash,pw_salt,created_at) VALUES(?,?,?,?,?,?)').bind(id,name,identity,hash,salt,Date.now()).run();
    const token=await newSession(id);
    return json({token,user:{id,name,identity}},201);
  }
  if(p==='/api/login'&&req.method==='POST'){
    const identity=str(body.identity,120).toLowerCase();
    const rl=limited('login:'+identity,10,600e3);if(rl)return rl;
    const password=typeof body.password==='string'?body.password.slice(0,128):'';
    const u=await db.prepare('SELECT * FROM users WHERE identity=?').bind(identity).first();
    // Always run one hash (dummy salt if no user) so timing does not reveal registered identities.
    const hash=await hashPw(password,u?u.pw_salt:'v2$'+PW_ITER+'$dummy-salt');
    if(!u||!safeEq(hash,u.pw_hash))return json({error:'ইমেইল/মোবাইল বা পাসওয়ার্ড ভুল'},401);
    if(!String(u.pw_salt).startsWith('v2$')){const salt=newSalt();
      await db.prepare('UPDATE users SET pw_hash=? WHERE id=?').bind(await hashPw(password,salt),u.id).run();
      await db.prepare('UPDATE users SET pw_salt=? WHERE id=?').bind(salt,u.id).run();}
    const token=await newSession(u.id);
    return json({token,user:{id:u.id,name:u.name,identity:u.identity}});
  }
  if(p==='/api/logout'&&req.method==='POST'){
    const t=(req.headers.get('authorization')||'').replace(/^Bearer\s+/i,'').trim();
    if(t)await db.prepare('DELETE FROM sessions WHERE token=?').bind(await sha256hex(t)).run();
    return json({ok:true});
  }
  if(p==='/api/stores'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const slug=slugify(body.slug||body.name).slice(0,60);
    const storeName=str(body.name,80);
    const THEMES=['Noir Atelier','Velvet Glow','Saffron Table','Azure Clinic','Verdant Market','Oud Royale','Arena Pulse','Maison Noir','Lumière Skin','Nova Circuit','Casa Serene','Scholar Pro'];
    if(!storeName||!slug)return json({error:'দোকানের নাম দিন'},400);
    if(body.theme&&!THEMES.includes(body.theme))return json({error:'সঠিক থিম বাছুন'},400);
    if(await db.prepare('SELECT id FROM stores WHERE slug=?').bind(slug).first())return json({error:'এই ঠিকানা নেওয়া হয়ে গেছে, অন্য নাম দিন'},409);
    const id=uid();
    await db.prepare('INSERT INTO stores(id,owner_id,name,slug,category,theme,created_at) VALUES(?,?,?,?,?,?,?)').bind(id,userId,storeName,slug,str(body.category,40)||'general',body.theme||'Noir Atelier',Date.now()).run();
    return json({store:{id,name:storeName,slug,url:`https://${slug}.kajsohay.com`,fallback_url:`https://kajsohay.github.io/store.html?s=${slug}`}},201);
  }
  if(p==='/api/my/stores'){const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const r=await db.prepare('SELECT * FROM stores WHERE owner_id=?').bind(userId).all();return json({stores:r.results});}
  const storeMatch=p.match(/^\/api\/stores\/([a-z0-9-]+)$/);
  if(storeMatch&&req.method==='GET'){
    const s=await db.prepare('SELECT * FROM stores WHERE slug=?').bind(storeMatch[1]).first();
    if(!s)return json({error:'দোকান পাওয়া যায়নি'},404);
    const pr=await db.prepare('SELECT * FROM products WHERE store_id=? AND active=1').bind(s.id).all();
    const settings=await latestConfig(s.id,'settings');const landing=await latestConfig(s.id,'landing');
    const cats=await storeConfigs(s.id,'category');const pcats=await storeConfigs(s.id,'product-cat');
    const catMap={};pcats.forEach(r=>{catMap[r.data.product_id]=r.data.category});
    const products=(pr.results||[]).map(x=>({...x,category:catMap[x.id]||''}));
    const pubSettings={};for(const k of ['cod','bkash','nagad','delivery_inside','delivery_outside','courier','whatsapp','announcement','spotlight','pixel_id'])if(settings&&settings[k]!==undefined)pubSettings[k]=settings[k];
    const {owner_id,...pubStore}=s;
    return json({store:pubStore,products,settings:pubSettings,landing:landing||null,categories:[...new Set([...cats.map(r=>r.data.name),...products.map(x=>x.category)].filter(Boolean))]});
  }
  if(p==='/api/products'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const s=await db.prepare('SELECT * FROM stores WHERE id=? AND owner_id=?').bind(body.store_id||'',userId).first();
    if(!s)return json({error:'দোকান আপনার নয়'},403);
    const price=num(body.price,1,10000000);
    if(!str(body.name,120)||price===null)return json({error:'পণ্যের নাম ও দাম দিন'},400);
    if(!validImage(body.image_url))return json({error:'ছবির লিংক সঠিক নয়'},400);
    const id=uid();
    await db.prepare('INSERT INTO products(id,store_id,name,price,sizes,image_url,stock,active,created_at) VALUES(?,?,?,?,?,?,?,1,?)').bind(id,s.id,str(body.name,120),price,str(body.sizes,100),String(body.image_url||''),num(body.stock??99,0,1000000)??99,Date.now()).run();
    if(body.category)await saveConfig(userId,'product-cat',{store_id:s.id,product_id:id,category:String(body.category).slice(0,60)});
    return json({product:{id,name:str(body.name,120),price,category:str(body.category,60)}},201);
  }
  if(p==='/api/orders'&&req.method==='POST'){
    const rl=limited('order',60,600e3);if(rl)return rl;
    const s=await db.prepare('SELECT * FROM stores WHERE slug=?').bind(body.store_slug||'').first();
    if(!s)return json({error:'দোকান পাওয়া যায়নি'},404);
    if(!str(body.customer_name,80)||!str(body.phone,20)||!str(body.address,300)||!Array.isArray(body.items)||!body.items.length||body.items.length>50)return json({error:'নাম, মোবাইল, ঠিকানা ও পণ্য দিন'},400);
    let subtotal=0;const items=[];const stockRows=[];
    for(const it of body.items){const pr=await db.prepare('SELECT * FROM products WHERE id=? AND store_id=? AND active=1').bind(it.product_id,s.id).first();
      if(!pr)return json({error:'পণ্য পাওয়া যায়নি'},400);
      const qty=Math.min(100,Math.max(1,Math.floor(+it.qty)||1));
      if(pr.stock!==null&&pr.stock!==undefined&&pr.stock<qty)return json({error:`${pr.name} স্টকে মাত্র ${pr.stock}টি আছে`},400);
      subtotal+=pr.price*qty;items.push({product_id:pr.id,name:pr.name,price:pr.price,qty,size:str(it.size,40)});stockRows.push({pr,qty});}
    const settings=await latestConfig(s.id,'settings')||{};
    let discount=0,coupon=null;
    if(body.coupon){const code=String(body.coupon).trim().toUpperCase();const found=(await storeConfigs(s.id,'discount')).map(r=>r.data).filter(d=>String(d.code||'').toUpperCase()===code&&d.active!==false).pop();
      if(!found)return json({error:'ডিসকাউন্ট কোডটি সঠিক নয়'},400);
      if(found.min_order&&subtotal<found.min_order)return json({error:`এই কোডে কমপক্ষে ${found.min_order} টাকার অর্ডার লাগবে`},400);
      discount=found.type==='flat'?Math.min(subtotal,Math.max(0,+found.value||0)):Math.round(subtotal*Math.min(100,Math.max(0,+found.value||0))/100);coupon=code;}
    const delivery=Math.max(0,body.area==='inside'?(settings.delivery_inside??60):(settings.delivery_outside??120)); // never trust a client-sent delivery charge
    const total=subtotal-discount+delivery;
    const id=uid();
    await db.prepare('INSERT INTO orders(id,store_id,customer_name,phone,address,items,total,status,created_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(id,s.id,str(body.customer_name,80),str(body.phone,20),str(body.address,300),JSON.stringify(items),total,'pending',Date.now()).run();
    for(const {pr,qty} of stockRows){if(pr.stock!==null&&pr.stock!==undefined)await db.prepare('UPDATE products SET stock=? WHERE id=?').bind(Math.max(0,pr.stock-qty),pr.id).run();}
    const payNote=settings.bkash?`ক্যাশ অন ডেলিভারি অথবা বিকাশ (${settings.bkash})-এ অগ্রিম পাঠিয়ে শেষ ৩ ডিজিট জানান`:'ক্যাশ অন ডেলিভারি অথবা বিকাশে অগ্রিম পাঠিয়ে শেষ ৩ ডিজিট জানান';
    return json({order:{id,total,subtotal,discount,delivery,coupon,status:'pending',payment:payNote}},201);
  }
  if(p==='/api/my/orders'){const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const {orders}=await myAllOrders(userId);return json({orders:orders.filter(o=>!isBooking(o))});}
  const orderStatuses=['pending','confirmed','shipped','delivered','cancelled'];
  if(p==='/api/my/orders/status'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    if(!orderStatuses.includes(body.status))return json({error:'সঠিক অর্ডারের অবস্থা বাছুন'},400);
    const o=await db.prepare('SELECT o.* FROM orders o JOIN stores s ON s.id=o.store_id WHERE o.id=? AND s.owner_id=?').bind(body.order_id||'',userId).first();
    if(!o)return json({error:'অর্ডার আপনার দোকানের নয়'},403);
    await db.prepare('UPDATE orders SET status=? WHERE id=?').bind(body.status,o.id).run();
    return json({ok:true,order:{id:o.id,status:body.status}});
  }
  const orderTrack=p.match(/^\/api\/orders\/([A-Za-z0-9-]+)$/);
  if(orderTrack&&req.method==='GET'){
    const o=await db.prepare('SELECT * FROM orders WHERE id=?').bind(orderTrack[1]).first();
    if(!o)return json({error:'অর্ডার পাওয়া যায়নি, আইডি ঠিক করে দিন'},404);
    let items=parseJ(o.items,[]);if(!Array.isArray(items))items=[{name:items.service||'বুকিং',qty:1,size:items.date||''}];
    const courier=(await storeConfigs(o.store_id,'courier')).map(r=>r.data).filter(d=>d.order_id===o.id).pop()||null;
    return json({order:{id:o.id,status:o.status,total:o.total,courier,items:items.map(i=>({name:i.name,qty:i.qty,size:i.size||''})),created_at:o.created_at}});
  }
  if(p==='/api/payments/bkash'&&req.method==='POST'){
    const rl=limited('bkash',30,600e3);if(rl)return rl;
    if(!body.order_id||!/^\d{3}$/.test(body.last3||''))return json({error:'অর্ডার ও বিকাশ নম্বরের শেষ ৩ ডিজিট দিন'},400);
    const ord=await db.prepare('SELECT * FROM orders WHERE id=?').bind(body.order_id).first();
    if(!ord)return json({error:'অর্ডার পাওয়া যায়নি'},404);
    const dup=(await db.prepare('SELECT * FROM payments').all()).results.find(x=>x.order_id===ord.id&&x.last3===body.last3&&x.status==='pending-verification');
    if(dup)return json({payment:{id:dup.id,status:'pending-verification',note:'যাচাইয়ের পর নিশ্চিত করা হবে'}},201);
    const id=uid();
    await db.prepare('INSERT INTO payments(id,order_id,method,last3,amount,status,created_at) VALUES(?,?,?,?,?,?,?)').bind(id,ord.id,'bkash-manual',body.last3,ord.total,'pending-verification',Date.now()).run();
    return json({payment:{id,status:'pending-verification',note:'যাচাইয়ের পর নিশ্চিত করা হবে'}},201);
  }
  if(p==='/api/domains'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const s=await db.prepare('SELECT * FROM stores WHERE id=? AND owner_id=?').bind(body.store_id||'',userId).first();
    if(!s)return json({error:'দোকান আপনার নয়'},403);
    const domain=String(body.domain||'').toLowerCase().replace(/^https?:\/\//,'').replace(/\/.*$/,'');
    if(domain.length>253||!/^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(domain))return json({error:'সঠিক ডোমেইন দিন'},400);
    await db.prepare('INSERT INTO domains(id,store_id,domain,status,created_at) VALUES(?,?,?,?,?)').bind(uid(),s.id,domain,'pending-dns',Date.now()).run();
    return json({domain,status:'pending-dns',instructions:`আপনার ডোমেইনের DNS-এ CNAME রেকর্ড যোগ করুন: www → ${s.slug}.kajsohay.com । ডোমেইন আমরা বিক্রি করি না, আপনি কিনে আনবেন।`},201);
  }
  if(p==='/api/stores/theme'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const themes=['Noir Atelier','Velvet Glow','Saffron Table','Azure Clinic','Verdant Market','Oud Royale','Arena Pulse','Maison Noir','Lumière Skin','Nova Circuit','Casa Serene','Scholar Pro'];
    if(!themes.includes(body.theme))return json({error:'সঠিক থিম বাছুন'},400);
    const st=await db.prepare('SELECT * FROM stores WHERE id=? AND owner_id=?').bind(body.store_id||'',userId).first();
    if(!st)return json({error:'দোকান আপনার নয়'},403);
    await db.prepare('UPDATE stores SET theme=? WHERE id=?').bind(body.theme,st.id).run();
    return json({ok:true,theme:body.theme,store:{id:st.id,slug:st.slug,theme:body.theme}});
  }
  if(p==='/api/agent/chat'&&req.method==='POST'){
    const rl=limited('agent',60,60e3);if(rl)return rl;
    const s=await db.prepare('SELECT * FROM stores WHERE slug=?').bind(body.store_slug||'').first();
    if(!s)return json({error:'দোকান পাওয়া যায়নি'},404);
    const pr=await db.prepare('SELECT * FROM products WHERE store_id=? AND active=1').bind(s.id).all();
    const products=pr.results||[];
    const raw=str(body.message,500);
    const norm=x=>String(x||'').toLowerCase().replace(/[?।!,.:;'"()\-_]/g,' ').replace(/\s+/g,' ').trim();
    const msg=norm(raw);
    const greet=body.greeted?'':`আসসালামু আলাইকুম, ${s.name}-এ স্বাগতম। `;
    const list=products.length?products.map(x=>`• ${x.name} — ${x.price} টাকা${x.sizes?` (সাইজ: ${x.sizes})`:''}`).join('\n'):'এখনো কোনো পণ্য যোগ হয়নি।';
    if(!msg)return json({reply:greet+'কোন পণ্যটি দেখতে চান?'});
    let best=null,bestScore=0;
    for(const x of products){
      const name=norm(x.name);let score=0;
      if(msg.includes(name)||name.includes(msg))score=100;
      const words=name.split(' ').filter(w=>w.length>1);
      for(const w of words){if(msg.includes(w))score+=Math.max(10,w.length*4);
        else{for(const mw of msg.split(' ')){if(mw.length>3&&w.length>3&&(w.startsWith(mw)||mw.startsWith(w)))score+=6;}}}
      if(score>bestScore){bestScore=score;best=x}
    }
    const wantsList=/(কি কি|কী কী|সব পণ্য|পণ্য আছে|আছে কি|আছে নাকি|তালিকা|list|products|কি আছে|কী আছে)/.test(msg);
    const asksPrice=/(দাম|কত|price|টাকা)/.test(msg);
    const asksSize=/(সাইজ|size|মাপ)/.test(msg);
    const asksDelivery=/(ডেলিভারি|delivery|চার্জ|পাঠাবেন|কুরিয়ার|ক্যাশ)/.test(msg);
    const asksOrder=/(অর্ডার|order|কিনতে|নিতে চাই|নিব|নেব)/.test(msg);
    const isGreeting=/(আসসালামু|সালাম|হ্যালো|hello|hi|হাই)/.test(msg)&&msg.length<30;
    if(isGreeting&&!best)return json({reply:greet+'আমাদের পণ্যগুলো:\n'+list+'\nকোনটি নিতে চান?'});
    if(asksDelivery&&!best)return json({reply:greet+'সারা দেশে ক্যাশ অন ডেলিভারিতে পাঠানো হয়, ডেলিভারি চার্জ অর্ডারের সময় মোটের সঙ্গে যোগ হয়। অর্ডার করতে পণ্য বেছে নাম, ঠিকানা ও মোবাইল নম্বর দিন।'});
    if(best&&bestScore>=10){
      let r=`${best.name} আছে — দাম ${best.price} টাকা।`;
      if(best.sizes)r+=` সাইজ: ${best.sizes}।`;
      else if(asksSize)r+=' এই পণ্যের আলাদা সাইজ নেই।';
      if(best.stock!==null&&best.stock!==undefined&&best.stock<=0)r=`এই মুহূর্তে ${best.name} এখন স্টকে নেই। অন্য পণ্যগুলো:\n`+list;
      else r+=' অর্ডার করতে নাম, ঠিকানা ও মোবাইল নম্বর দিন।';
      return json({reply:greet+r});
    }
    const stop=new Set(['আছে','নাকি','কি','কী','দাম','কত','টাকা','সাইজ','অর্ডার','কিনতে','চাই','নিতে','নিব','নেব','পণ্য','সব','তালিকা','ডেলিভারি','চার্জ','কুরিয়ার','ক্যাশ','price','size','order','list','products','delivery','আসসালামু','সালাম','হ্যালো','hello','hi','হাই','আপনাদের','কাছে','হবে','পাব','পাওয়া','যাবে','দিন','বলুন','জানতে']);
    const specific=msg.split(' ').filter(w=>w.length>1&&!stop.has(w));
    if(specific.length&&!(best&&bestScore>=10))return json({reply:greet+`“${raw}” নামে কোনো পণ্য পাইনি — আমাদের দোকানে নেই। আমাদের কাছে যা আছে:\n`+list+'\nএর মধ্যে কোনটি নিতে চান?'});
    if(wantsList||asksPrice||asksOrder)return json({reply:greet+'আমাদের পণ্যগুলো:\n'+list+'\nকোনটির দাম/সাইজ জানতে চান, নাম লিখুন।'});
    return json({reply:greet+`“${raw}” নামে কোনো পণ্য পাইনি। আমাদের কাছে যা আছে:\n`+list+'\nএর মধ্যে কোনটি নিতে চান?'});
  }

  const requireAdmin=async()=>{const userId=await auth();if(!userId)return null;const u=await db.prepare('SELECT * FROM users WHERE id=?').bind(userId).first();return u&&u.role==='admin'?u:null;};
  // ---- Parity: products/stock/categories/bulk ----
  if(p==='/api/my/products'){const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const stores=await myStoreIds(userId);let products=[];
    for(const st of stores){const pr=await db.prepare('SELECT * FROM products WHERE store_id=? AND active=1').bind(st.id).all();
      const pcats=await storeConfigs(st.id,'product-cat');const catMap={};pcats.forEach(r=>{catMap[r.data.product_id]=r.data.category});
      products.push(...(pr.results||[]).map(x=>({...x,store_name:st.name,store_slug:st.slug,category:catMap[x.id]||'',low_stock:(x.stock??99)<=5})));}
    return json({products,low_stock:products.filter(x=>x.low_stock)});}
  if(p==='/api/products/update'&&req.method==='POST'){
    const pr0=await db.prepare('SELECT * FROM products WHERE id=? AND store_id=? AND active=1').bind(body.product_id||'',body.store_id||'').first();
    const own=await ownStore(body.store_id);if(own.error)return own.error;if(!pr0)return json({error:'পণ্য পাওয়া যায়নি'},404);
    if(body.price!==undefined){const pr=num(body.price,1,10000000);if(pr===null)return json({error:'সঠিক দাম দিন'},400);await db.prepare('UPDATE products SET price=? WHERE id=?').bind(pr,pr0.id).run();}
    if(body.stock!==undefined)await db.prepare('UPDATE products SET stock=? WHERE id=?').bind(num(body.stock,0,1000000)??0,pr0.id).run();
    if(body.name)await db.prepare('UPDATE products SET name=? WHERE id=?').bind(String(body.name).slice(0,120),pr0.id).run();
    if(body.sizes!==undefined)await db.prepare('UPDATE products SET sizes=? WHERE id=?').bind(str(body.sizes,100),pr0.id).run();
    if(body.active!==undefined)await db.prepare('UPDATE products SET active=? WHERE id=?').bind(body.active?1:0,pr0.id).run();
    if(body.category!==undefined)await saveConfig(own.userId,'product-cat',{store_id:own.store.id,product_id:pr0.id,category:String(body.category).slice(0,60)});
    return json({ok:true,product_id:pr0.id});}
  if(p==='/api/products/bulk'&&req.method==='POST'){
    const own=await ownStore(body.store_id);if(own.error)return own.error;
    const rows=Array.isArray(body.products)?body.products.slice(0,200):[];let added=0;
    for(const r of rows){if(!r.name||!(r.price>0)||r.price>10000000||!validImage(r.image_url))continue;const id=uid();
      await db.prepare('INSERT INTO products(id,store_id,name,price,sizes,image_url,stock,active,created_at) VALUES(?,?,?,?,?,?,?,1,?)').bind(id,own.store.id,String(r.name).slice(0,120),+r.price,str(r.sizes,100),String(r.image_url||''),num(r.stock??99,0,1000000)??99,Date.now()).run();
      if(r.category)await saveConfig(own.userId,'product-cat',{store_id:own.store.id,product_id:id,category:String(r.category).slice(0,60)});added++;}
    return json({ok:true,added},201);}
  if(p==='/api/my/categories'&&req.method==='POST'){
    const own=await ownStore(body.store_id);if(own.error)return own.error;
    if(!body.name)return json({error:'ক্যাটাগরির নাম দিন'},400);
    const id=await saveConfig(own.userId,'category',{store_id:own.store.id,name:String(body.name).slice(0,60)});
    return json({ok:true,id,name:body.name},201);}
  // ---- Parity: booking (stored in orders, items={type:'booking'}) ----
  if(p==='/api/bookings'&&req.method==='POST'){
    const rl=limited('booking',60,600e3);if(rl)return rl;
    const s=await db.prepare('SELECT * FROM stores WHERE slug=?').bind(body.store_slug||'').first();
    if(!s)return json({error:'দোকান পাওয়া যায়নি'},404);
    if(!body.customer_name||!body.phone||!body.service||!body.date)return json({error:'নাম, মোবাইল, সার্ভিস ও তারিখ দিন'},400);
    const id=uid();const item={type:'booking',service:String(body.service).slice(0,120),date:body.date,time:body.time||'',note:String(body.note||'').slice(0,300)};
    await db.prepare('INSERT INTO orders(id,store_id,customer_name,phone,address,items,total,status,created_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(id,s.id,str(body.customer_name,80),str(body.phone,20),str(body.address,300),JSON.stringify(item),0,'pending',Date.now()).run(); // price is set by the owner, never the client
    return json({booking:{id,status:'pending',...item}},201);}
  if(p==='/api/my/bookings'){const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const {orders}=await myAllOrders(userId);
    return json({bookings:orders.filter(isBooking).map(o=>({...o,booking:parseJ(o.items,{})}))});}
  // ---- Parity: customers + analytics (derived from orders) ----
  if(p==='/api/my/customers'){const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const {orders}=await myAllOrders(userId);const map={};
    for(const o of orders){const k=o.phone||o.customer_name;if(!map[k])map[k]={name:o.customer_name,phone:o.phone,address:o.address,orders:0,bookings:0,spent:0,last_at:0};
      if(isBooking(o))map[k].bookings++;else{map[k].orders++;if(o.status!=='cancelled')map[k].spent+=o.total||0;}
      map[k].last_at=Math.max(map[k].last_at,o.created_at||0);map[k].address=o.address||map[k].address;}
    return json({customers:Object.values(map).sort((a,b)=>b.last_at-a.last_at)});}
  if(p==='/api/my/analytics'){const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const {stores,orders}=await myAllOrders(userId);const real=orders.filter(o=>!isBooking(o));const now=Date.now();
    const sum=list=>list.filter(o=>o.status!=='cancelled').reduce((a,o)=>a+(o.total||0),0);
    const top={};real.filter(o=>o.status!=='cancelled').forEach(o=>{(parseJ(o.items,[])||[]).forEach(i=>{top[i.name]=(top[i.name]||0)+(i.qty||1)})});
    let low=[];for(const st of stores){const pr=await db.prepare('SELECT * FROM products WHERE store_id=? AND active=1').bind(st.id).all();low.push(...(pr.results||[]).filter(x=>(x.stock??99)<=5).map(x=>({name:x.name,stock:x.stock,store:st.name})));}
    return json({analytics:{stores:stores.length,orders:real.length,bookings:orders.length-real.length,pending:real.filter(o=>o.status==='pending').length,
      revenue:sum(real),revenue_today:sum(real.filter(o=>now-(o.created_at||0)<864e5)),revenue_7d:sum(real.filter(o=>now-(o.created_at||0)<7*864e5)),revenue_30d:sum(real.filter(o=>now-(o.created_at||0)<30*864e5)),
      customers:new Set(real.map(o=>o.phone)).size,top_products:Object.entries(top).sort((a,b)=>b[1]-a[1]).slice(0,5).map(([name,qty])=>({name,qty})),low_stock:low}});}
  // ---- Parity: settings (payment/delivery/courier/marketing) + landing + discount ----
  if(p==='/api/my/settings'&&req.method==='POST'){
    const own=await ownStore(body.store_id);if(own.error)return own.error;
    const prev=await latestConfig(own.store.id,'settings')||{};
    const data={...prev,store_id:own.store.id,cod:body.cod!==false,bkash:String(body.bkash||prev.bkash||'').slice(0,20),nagad:String(body.nagad||prev.nagad||'').slice(0,20),
      delivery_inside:body.delivery_inside!==undefined?Math.max(0,+body.delivery_inside||0):(prev.delivery_inside??60),
      delivery_outside:body.delivery_outside!==undefined?Math.max(0,+body.delivery_outside||0):(prev.delivery_outside??120),
      courier:String(body.courier||prev.courier||'').slice(0,40),whatsapp:String(body.whatsapp||prev.whatsapp||'').slice(0,20),
      announcement:String(body.announcement??prev.announcement??'').slice(0,200),spotlight:String(body.spotlight??prev.spotlight??'').slice(0,300),
      pixel_id:String(body.pixel_id??prev.pixel_id??'').slice(0,40)};
    await saveConfig(own.userId,'settings',data);return json({ok:true,settings:data});}
  if(p==='/api/my/settings'){const own=await ownStore(url.searchParams.get('store_id'));if(own.error)return own.error;
    return json({settings:await latestConfig(own.store.id,'settings')||{},landing:await latestConfig(own.store.id,'landing')});}
  if(p==='/api/my/landing'&&req.method==='POST'){
    const own=await ownStore(body.store_id);if(own.error)return own.error;
    if(!body.headline)return json({error:'ল্যান্ডিং পেজের শিরোনাম দিন'},400);
    const data={store_id:own.store.id,headline:String(body.headline).slice(0,140),sub:String(body.sub||'').slice(0,300),product_id:body.product_id||'',cta:String(body.cta||'এখনই অর্ডার করুন').slice(0,60),active:body.active!==false};
    await saveConfig(own.userId,'landing',data);
    return json({ok:true,landing:data,url:`https://kajsohay.github.io/store.html?s=${own.store.slug}&landing=1`});}
  if(p==='/api/my/discounts'&&req.method==='POST'){
    const own=await ownStore(body.store_id);if(own.error)return own.error;
    const code=String(body.code||'').trim().toUpperCase();if(!/^[A-Z0-9-]{3,24}$/.test(code))return json({error:'কোড ইংরেজি অক্ষর/সংখ্যায় ৩-২৪ অক্ষরের দিন'},400);
    if(!(body.value>0)||(body.type!=='flat'&&body.value>100)||body.value>10000000)return json({error:'ছাড়ের পরিমাণ সঠিক দিন'},400);
    const data={store_id:own.store.id,code,type:body.type==='flat'?'flat':'percent',value:+body.value,min_order:+body.min_order||0,active:true};
    const id=await saveConfig(own.userId,'discount',data);return json({ok:true,id,discount:data},201);}
  if(p==='/api/my/discounts'){const own=await ownStore(url.searchParams.get('store_id'));if(own.error)return own.error;
    const rows=await storeConfigs(own.store.id,'discount');
    return json({discounts:rows.map(r=>({id:r.id,...r.data}))});}
  if(p==='/api/my/discounts/delete'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const row=(await allConfigs()).find(r=>r.id===body.id&&r.user_id===userId&&r.service==='ks:discount');
    if(!row)return json({error:'কোড পাওয়া যায়নি'},404);
    await db.prepare('UPDATE service_requests SET status=? WHERE id=?').bind('deleted',row.id).run();
    return json({ok:true});}
  // ---- Parity: courier booking (manual partner handoff, tracking saved) ----
  if(p==='/api/my/orders/courier'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const {orders}=await myAllOrders(userId);const o=orders.find(x=>x.id===body.order_id);
    if(!o)return json({error:'অর্ডার আপনার দোকানের নয়'},403);
    const data={store_id:o.store_id,order_id:o.id,courier:String(body.courier||'নিজে ডেলিভারি').slice(0,40),tracking:String(body.tracking||'').slice(0,80),at:Date.now()};
    await saveConfig(userId,'courier',data);
    await db.prepare('UPDATE orders SET status=? WHERE id=?').bind('shipped',o.id).run();
    return json({ok:true,courier:data,status:'shipped'});}
  // ---- Parity: abandoned cart capture + list ----
  if(p==='/api/cart/abandoned'&&req.method==='POST'){
    const rl=limited('abandoned',60,600e3);if(rl)return rl;
    const s=await db.prepare('SELECT * FROM stores WHERE slug=?').bind(body.store_slug||'').first();
    if(!s)return json({error:'দোকান পাওয়া যায়নি'},404);
    if(!body.phone||!Array.isArray(body.items)||!body.items.length)return json({error:'মোবাইল ও কার্ট দিন'},400);
    const id=await saveConfig(s.owner_id,'abandoned',{store_id:s.id,phone:String(body.phone).slice(0,20),name:String(body.name||'').slice(0,80),items:body.items.slice(0,20).map(i=>({name:str(i&&i.name,120),qty:Math.min(100,Math.max(1,Math.floor(+(i&&i.qty))||1))})),at:Date.now()});
    return json({ok:true,id},201);}
  if(p==='/api/my/abandoned'){const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const stores=await myStoreIds(userId);const ids=stores.map(x=>x.id);
    const rows=(await allConfigs()).filter(r=>r.service==='ks:abandoned'&&ids.includes(r.data.store_id));
    return json({abandoned:rows.map(r=>({id:r.id,...r.data})).reverse()});}
  if(p==='/api/services/request'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    if(!['website','video','post','agent','domain'].includes(body.service))return json({error:'সার্ভিস বাছুন'},400);
    const id=uid();
    await db.prepare('INSERT INTO service_requests(id,user_id,service,details,status,created_at) VALUES(?,?,?,?,?,?)').bind(id,userId,body.service,str(body.details,2000),'pending',Date.now()).run();
    return json({request:{id,service:body.service,status:'pending'}},201);
  }
  if(p.startsWith('/api/admin/')){
    const admin=await requireAdmin();if(!admin)return json({error:'অ্যাডমিন অনুমতি নেই'},403);
    if(p==='/api/admin/overview'){
      const c=async(t)=>(await db.prepare(`SELECT * FROM ${t}`).all()).results.length;
      return json({customers:await c('users'),stores:await c('stores'),orders:await c('orders'),payments_pending:(await db.prepare('SELECT * FROM payments').all()).results.filter(x=>x.status==='pending-verification').length,service_requests:(await db.prepare('SELECT * FROM service_requests').all()).results.filter(x=>x.status==='pending').length});
    }
    if(p==='/api/admin/customers')return json({customers:(await db.prepare('SELECT * FROM users').all()).results.map(({pw_hash,pw_salt,...u})=>u)});
    if(p==='/api/admin/stores')return json({stores:(await db.prepare('SELECT * FROM stores').all()).results});
    if(p==='/api/admin/orders')return json({orders:(await db.prepare('SELECT * FROM orders').all()).results});
    if(p==='/api/admin/orders/status'&&req.method==='POST'){
      if(!['pending','confirmed','shipped','delivered','cancelled'].includes(body.status))return json({error:'সঠিক অর্ডারের অবস্থা বাছুন'},400);
      const o=await db.prepare('SELECT * FROM orders WHERE id=?').bind(body.order_id||'').first();
      if(!o)return json({error:'অর্ডার পাওয়া যায়নি'},404);
      await db.prepare('UPDATE orders SET status=? WHERE id=?').bind(body.status,o.id).run();
      return json({ok:true,order:{id:o.id,status:body.status}});
    }
    if(p==='/api/admin/payments')return json({payments:(await db.prepare('SELECT * FROM payments').all()).results});
    if(p==='/api/admin/services')return json({service_requests:(await db.prepare('SELECT * FROM service_requests').all()).results.filter(x=>!String(x.service||'').startsWith('ks:'))});
    if(p==='/api/admin/payments/verify'&&req.method==='POST'){
      const pay=(await db.prepare('SELECT * FROM payments').all()).results.find(x=>x.id===body.payment_id);
      if(!pay)return json({error:'পেমেন্ট পাওয়া যায়নি'},404);
      await db.prepare('UPDATE payments SET status=? WHERE id=?').bind(body.approve?'verified':'rejected',pay.id).run();
      return json({ok:true,status:body.approve?'verified':'rejected'});
    }
    if(p==='/api/admin/services/update'&&req.method==='POST'){
      if(!['pending','in-progress','done','cancelled'].includes(body.status||'done'))return json({error:'সঠিক অবস্থা বাছুন'},400);
      await db.prepare('UPDATE service_requests SET status=? WHERE id=?').bind(body.status||'done',body.request_id||'').run();
      return json({ok:true,status:body.status||'done'});
    }
  }
  return json({error:'পাওয়া যায়নি'},404);
}
export default {fetch:(req,env)=>handle(req,env)};
