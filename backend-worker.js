// KajSohay Backend MVP — Cloudflare Worker + D1
// Accounts, stores (subdomain slug), products, orders, manual bKash, domain connect, agent catalog answer.
// NOT deployed. Local tests use in-memory DB adapter (test/db.mjs).
const json=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{'content-type':'application/json','access-control-allow-origin':'*','access-control-allow-headers':'content-type,authorization','access-control-allow-methods':'GET,POST,PUT,DELETE,OPTIONS'}});
const uid=()=>crypto.randomUUID();
const slugify=s=>String(s||'').toLowerCase().trim().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
async function hashPw(pw,salt){const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']);const b=await crypto.subtle.deriveBits({name:'PBKDF2',salt:new TextEncoder().encode(salt),iterations:100000,hash:'SHA-256'},k,256);return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');}
export async function handle(req,env){
  const url=new URL(req.url),p=url.pathname;
  if(req.method==='OPTIONS')return json({});
  const db=env.DB;
  const body=req.method==='GET'?{}:await req.json().catch(()=>({}));
  const auth=async()=>{const t=(req.headers.get('authorization')||'').replace('Bearer ','');if(!t)return null;const s=await db.prepare('SELECT * FROM sessions WHERE token=? AND expires_at>?').bind(t,Date.now()).first();return s?s.user_id:null;};
  if(p==='/health')return json({ok:true,service:'kajsohay-backend',version:'mvp-1'});
  if(p==='/api/signup'&&req.method==='POST'){
    const {name,identity,password}=body;
    if(!name||!identity||!password||password.length<6)return json({error:'নাম, ইমেইল/মোবাইল ও কমপক্ষে ৬ অক্ষরের পাসওয়ার্ড দিন'},400);
    const exist=await db.prepare('SELECT id FROM users WHERE identity=?').bind(identity).first();
    if(exist)return json({error:'এই ইমেইল/মোবাইলে অ্যাকাউন্ট আছে, লগইন করুন'},409);
    const id=uid(),salt=uid(),hash=await hashPw(password,salt);
    await db.prepare('INSERT INTO users(id,name,identity,pw_hash,pw_salt,created_at) VALUES(?,?,?,?,?,?)').bind(id,name,identity,hash,salt,Date.now()).run();
    const token=uid()+uid();
    await db.prepare('INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)').bind(token,id,Date.now()+30*864e5).run();
    return json({token,user:{id,name,identity}},201);
  }
  if(p==='/api/login'&&req.method==='POST'){
    const u=await db.prepare('SELECT * FROM users WHERE identity=?').bind(body.identity||'').first();
    if(!u||await hashPw(body.password||'',u.pw_salt)!==u.pw_hash)return json({error:'ইমেইল/মোবাইল বা পাসওয়ার্ড ভুল'},401);
    const token=uid()+uid();
    await db.prepare('INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)').bind(token,u.id,Date.now()+30*864e5).run();
    return json({token,user:{id:u.id,name:u.name,identity:u.identity}});
  }
  if(p==='/api/stores'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const slug=slugify(body.slug||body.name);
    if(!body.name||!slug)return json({error:'দোকানের নাম দিন'},400);
    if(await db.prepare('SELECT id FROM stores WHERE slug=?').bind(slug).first())return json({error:'এই ঠিকানা নেওয়া হয়ে গেছে, অন্য নাম দিন'},409);
    const id=uid();
    await db.prepare('INSERT INTO stores(id,owner_id,name,slug,category,theme,created_at) VALUES(?,?,?,?,?,?,?)').bind(id,userId,body.name,slug,body.category||'general',body.theme||'Noir Atelier',Date.now()).run();
    return json({store:{id,name:body.name,slug,url:`https://${slug}.kajsohay.com`,fallback_url:`https://kajsohay.github.io/store.html?s=${slug}`}},201);
  }
  if(p==='/api/my/stores'){const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const r=await db.prepare('SELECT * FROM stores WHERE owner_id=?').bind(userId).all();return json({stores:r.results});}
  const storeMatch=p.match(/^\/api\/stores\/([a-z0-9-]+)$/);
  if(storeMatch&&req.method==='GET'){
    const s=await db.prepare('SELECT * FROM stores WHERE slug=?').bind(storeMatch[1]).first();
    if(!s)return json({error:'দোকান পাওয়া যায়নি'},404);
    const pr=await db.prepare('SELECT * FROM products WHERE store_id=? AND active=1').bind(s.id).all();
    return json({store:s,products:pr.results});
  }
  if(p==='/api/products'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const s=await db.prepare('SELECT * FROM stores WHERE id=? AND owner_id=?').bind(body.store_id||'',userId).first();
    if(!s)return json({error:'দোকান আপনার নয়'},403);
    if(!body.name||!(body.price>0))return json({error:'পণ্যের নাম ও দাম দিন'},400);
    const id=uid();
    await db.prepare('INSERT INTO products(id,store_id,name,price,sizes,image_url,stock,active,created_at) VALUES(?,?,?,?,?,?,?,1,?)').bind(id,s.id,body.name,body.price,body.sizes||'',body.image_url||'',body.stock??99,Date.now()).run();
    return json({product:{id,name:body.name,price:body.price}},201);
  }
  if(p==='/api/orders'&&req.method==='POST'){
    const s=await db.prepare('SELECT * FROM stores WHERE slug=?').bind(body.store_slug||'').first();
    if(!s)return json({error:'দোকান পাওয়া যায়নি'},404);
    if(!body.customer_name||!body.phone||!body.address||!Array.isArray(body.items)||!body.items.length)return json({error:'নাম, মোবাইল, ঠিকানা ও পণ্য দিন'},400);
    let total=0;const items=[];
    for(const it of body.items){const pr=await db.prepare('SELECT * FROM products WHERE id=? AND store_id=? AND active=1').bind(it.product_id,s.id).first();
      if(!pr)return json({error:'পণ্য পাওয়া যায়নি'},400);
      const qty=Math.max(1,it.qty||1);total+=pr.price*qty;items.push({product_id:pr.id,name:pr.name,price:pr.price,qty,size:it.size||''});}
    const delivery=body.delivery_charge??100;total+=delivery;
    const id=uid();
    await db.prepare('INSERT INTO orders(id,store_id,customer_name,phone,address,items,total,status,created_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(id,s.id,body.customer_name,body.phone,body.address,JSON.stringify(items),total,'pending',Date.now()).run();
    return json({order:{id,total,status:'pending',payment:'ক্যাশ অন ডেলিভারি অথবা বিকাশে অগ্রিম পাঠিয়ে শেষ ৩ ডিজিট জানান'}},201);
  }
  if(p==='/api/my/orders'){const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const r=await db.prepare('SELECT o.* FROM orders o JOIN stores s ON s.id=o.store_id WHERE s.owner_id=? ORDER BY o.created_at DESC').bind(userId).all();return json({orders:r.results});}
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
    let items=[];try{items=JSON.parse(o.items||'[]')}catch(e){}
    return json({order:{id:o.id,status:o.status,total:o.total,items:items.map(i=>({name:i.name,qty:i.qty,size:i.size||''})),created_at:o.created_at}});
  }
  if(p==='/api/payments/bkash'&&req.method==='POST'){
    if(!body.order_id||!/^\d{3}$/.test(body.last3||''))return json({error:'অর্ডার ও বিকাশ নম্বরের শেষ ৩ ডিজিট দিন'},400);
    const id=uid();
    await db.prepare('INSERT INTO payments(id,order_id,method,last3,amount,status,created_at) VALUES(?,?,?,?,?,?,?)').bind(id,body.order_id,'bkash-manual',body.last3,body.amount||0,'pending-verification',Date.now()).run();
    return json({payment:{id,status:'pending-verification',note:'যাচাইয়ের পর নিশ্চিত করা হবে'}},201);
  }
  if(p==='/api/domains'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    const s=await db.prepare('SELECT * FROM stores WHERE id=? AND owner_id=?').bind(body.store_id||'',userId).first();
    if(!s)return json({error:'দোকান আপনার নয়'},403);
    const domain=String(body.domain||'').toLowerCase().replace(/^https?:\/\//,'').replace(/\/.*$/,'');
    if(!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain))return json({error:'সঠিক ডোমেইন দিন'},400);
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
    const s=await db.prepare('SELECT * FROM stores WHERE slug=?').bind(body.store_slug||'').first();
    if(!s)return json({error:'দোকান পাওয়া যায়নি'},404);
    const pr=await db.prepare('SELECT * FROM products WHERE store_id=? AND active=1').bind(s.id).all();
    const products=pr.results||[];
    const raw=String(body.message||'').trim();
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
        else{for(const mw of msg.split(' ')){if(mw.length>2&&w.length>2&&(w.startsWith(mw.slice(0,3))||mw.startsWith(w.slice(0,3))))score+=6;}}}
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
    if(wantsList||asksPrice||asksOrder)return json({reply:greet+'আমাদের পণ্যগুলো:\n'+list+'\nকোনটির দাম/সাইজ জানতে চান, নাম লিখুন।'});
    return json({reply:greet+`“${raw}” নামে কোনো পণ্য পাইনি। আমাদের কাছে যা আছে:\n`+list+'\nএর মধ্যে কোনটি নিতে চান?'});
  }

  const requireAdmin=async()=>{const userId=await auth();if(!userId)return null;const u=await db.prepare('SELECT * FROM users WHERE id=?').bind(userId).first();return u&&u.role==='admin'?u:null;};
  if(p==='/api/services/request'&&req.method==='POST'){
    const userId=await auth();if(!userId)return json({error:'লগইন করুন'},401);
    if(!['website','video','post','agent','domain'].includes(body.service))return json({error:'সার্ভিস বাছুন'},400);
    const id=uid();
    await db.prepare('INSERT INTO service_requests(id,user_id,service,details,status,created_at) VALUES(?,?,?,?,?,?)').bind(id,userId,body.service,body.details||'','pending',Date.now()).run();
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
    if(p==='/api/admin/services')return json({service_requests:(await db.prepare('SELECT * FROM service_requests').all()).results});
    if(p==='/api/admin/payments/verify'&&req.method==='POST'){
      await db.prepare('UPDATE payments SET status=? WHERE id=?').bind(body.approve?'verified':'rejected',body.payment_id||'').run();
      return json({ok:true,status:body.approve?'verified':'rejected'});
    }
    if(p==='/api/admin/services/update'&&req.method==='POST'){
      await db.prepare('UPDATE service_requests SET status=? WHERE id=?').bind(body.status||'done',body.request_id||'').run();
      return json({ok:true,status:body.status||'done'});
    }
  }
  return json({error:'পাওয়া যায়নি'},404);
}
export default {fetch:(req,env)=>handle(req,env)};
