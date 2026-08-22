const express = require('express');
const session = require('express-session');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');

const app = express();
const db = new Database('mvp.db');
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === 'production';
const sessionSecret = process.env.SESSION_SECRET || (!isProduction ? 'dev-only-change-me' : null);
if (!sessionSecret) throw new Error('SESSION_SECRET must be set in production');

if (isProduction) app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isProduction) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});
app.use(express.urlencoded({ extended: true, limit: '50kb' }));
app.use(express.json({ limit: '50kb' }));
app.use(session({
  name: 'mvp01.sid',
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction,
    maxAge: 1000 * 60 * 60 * 12
  }
}));

// Lightweight same-origin protection for browser form submissions.
app.use((req, res, next) => {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
  const origin = req.get('origin');
  const referer = req.get('referer');
  const source = origin || referer;
  if (!source) return next();
  try {
    const sourceUrl = new URL(source);
    const expectedHost = req.get('host');
    if (sourceUrl.host !== expectedHost || (sourceUrl.protocol !== req.protocol && !(isProduction && sourceUrl.protocol === 'https:' && req.protocol === 'http:'))) {
      return res.status(403).send('Geçersiz istek kaynağı.');
    }
  } catch {
    return res.status(403).send('Geçersiz istek kaynağı.');
  }
  next();
});

db.pragma('foreign_keys=ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,email TEXT NOT NULL UNIQUE,password TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS staff(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,name TEXT NOT NULL,phone TEXT,email TEXT,status TEXT DEFAULT 'active',created_at TEXT DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,name TEXT NOT NULL,phone TEXT NOT NULL,email TEXT,note TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,name TEXT NOT NULL,price INTEGER NOT NULL DEFAULT 0,duration INTEGER NOT NULL DEFAULT 30,status TEXT DEFAULT 'active',FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS appointments(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,customer_id INTEGER NOT NULL,staff_id INTEGER NOT NULL,service_id INTEGER NOT NULL,appointment_date TEXT NOT NULL,appointment_time TEXT NOT NULL,price INTEGER NOT NULL,duration INTEGER NOT NULL,status TEXT DEFAULT 'active',note TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,FOREIGN KEY(customer_id) REFERENCES customers(id),FOREIGN KEY(staff_id) REFERENCES staff(id),FOREIGN KEY(service_id) REFERENCES services(id));
CREATE TABLE IF NOT EXISTS blocked_times(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,staff_id INTEGER,block_date TEXT NOT NULL,start_time TEXT NOT NULL,end_time TEXT NOT NULL,reason TEXT,FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,FOREIGN KEY(staff_id) REFERENCES staff(id));
`);

function requireLogin(req, res, next) {
  if (!req.session.userId) return res.redirect('/login');
  next();
}
function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
}
function page(body, title = 'MVP-01') {
  return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>
*{box-sizing:border-box}body{margin:0;background:#f5f7fb;color:#111827;font-family:Inter,Arial,sans-serif}a{color:inherit}.wrap{max-width:1180px;margin:auto;padding:20px}.nav{background:#111827;color:white}.navin{max-width:1180px;margin:auto;padding:14px 20px;display:flex;align-items:center;justify-content:space-between;gap:16px}.brand{font-weight:900}.navlinks{display:flex;gap:8px;flex-wrap:wrap}.navlinks a{padding:8px 10px;border-radius:9px;text-decoration:none;color:#d1d5db;font-size:13px}.navlinks a:hover{background:#1f2937;color:white}.hero{background:linear-gradient(145deg,#111827,#263244);color:#fff;border-radius:24px;padding:28px;margin-bottom:20px;box-shadow:0 15px 40px #11182718}.hero h1{margin:0 0 8px;font-size:30px}.hero p{color:#d1d5db;margin:0}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.grid2{display:grid;grid-template-columns:repeat(2,1fr);gap:16px}.card{background:white;border:1px solid #e5e7eb;border-radius:20px;padding:20px;box-shadow:0 7px 24px #1118270a;margin-bottom:16px}.stat b{font-size:30px;display:block;margin-top:8px}.muted{color:#6b7280}.btn{display:inline-block;border:0;border-radius:11px;padding:11px 15px;background:#111827;color:white;text-decoration:none;font-weight:800;cursor:pointer}.btn.light{background:#f3f4f6;color:#111827}.btn.danger{background:#fee2e2;color:#991b1b}.actions{display:flex;gap:8px;flex-wrap:wrap}.tablewrap{overflow:auto}.table{width:100%;border-collapse:collapse}.table th,.table td{text-align:left;padding:13px 10px;border-bottom:1px solid #eee;white-space:nowrap}.table th{font-size:12px;color:#6b7280}.formgrid{display:grid;grid-template-columns:repeat(2,1fr);gap:14px}.field{display:flex;flex-direction:column;gap:6px}.field.full{grid-column:1/-1}label{font-weight:800;font-size:13px}input,select,textarea{width:100%;padding:12px;border:1px solid #d1d5db;border-radius:11px;font:inherit;background:white}textarea{min-height:110px}.empty{text-align:center;padding:40px;color:#6b7280}.badge{display:inline-block;padding:5px 9px;border-radius:999px;background:#ecfdf5;color:#047857;font-size:12px;font-weight:800}.toprow{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px}.flash{background:#ecfdf5;color:#065f46;border:1px solid #a7f3d0;padding:12px;border-radius:12px;margin-bottom:15px}.login{min-height:100vh;display:grid;place-items:center;padding:20px}.loginbox{width:min(430px,100%)}@media(max-width:800px){.grid,.grid2,.formgrid{grid-template-columns:1fr}.navin{align-items:flex-start;flex-direction:column}.wrap{padding:14px}.hero{padding:22px}.table th,.table td{padding:10px 7px}}
</style></head><body>${reqNav(req)}<main class="wrap">${body}</main></body></html>`;
}
function reqNav(req) {
  return `<div class="nav"><div class="navin"><div class="brand">MVP-01</div>${req.session.userId ? `<div class="navlinks"><a href="/dashboard">Dashboard</a><a href="/appointments">Randevular</a><a href="/customers">Müşteriler</a><a href="/staff">Personeller</a><a href="/staff-calendar">Takvim</a><a href="/blocked-times">Saat Kapat</a><a href="/services">Hizmetler</a><a href="/change-password">Şifre</a><a href="/logout">Çıkış</a></div>` : ''}</div></div>`;
}

const loginAttempts = new Map();
function loginRateLimit(req, res, next) {
  const key = `${req.ip}:${String(req.body.email || '').trim().toLowerCase()}`;
  const now = Date.now();
  const entry = loginAttempts.get(key);
  if (entry && now - entry.first < 15 * 60 * 1000 && entry.count >= 10) return res.status(429).send('Çok fazla başarısız giriş denemesi. 15 dakika sonra tekrar deneyin.');
  if (!entry || now - entry.first >= 15 * 60 * 1000) loginAttempts.set(key, { first: now, count: 0 });
  next();
}

app.get('/login', (req, res) => res.send(page(`<div class="login"><div class="loginbox card"><h1>Giriş Yap</h1><p class="muted">İşletme hesabınıza giriş yapın.</p>${req.query.error ? '<div class="flash">E-posta veya şifre hatalı.</div>' : ''}<form method="post" action="/login"><div class="field"><label>E-posta</label><input name="email" type="email" autocomplete="username" required></div><br><div class="field"><label>Şifre</label><input name="password" type="password" autocomplete="current-password" required></div><br><button class="btn" style="width:100%">Giriş Yap</button></form></div></div>`, 'Giriş')));
app.post('/login', loginRateLimit, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!u || !bcrypt.compareSync(password, u.password)) {
    const key = `${req.ip}:${email}`;
    const entry = loginAttempts.get(key) || { first: Date.now(), count: 0 };
    entry.count += 1;
    loginAttempts.set(key, entry);
    return res.redirect('/login?error=1');
  }
  loginAttempts.delete(`${req.ip}:${email}`);
  req.session.regenerate(err => {
    if (err) return res.status(500).send('Oturum oluşturulamadı.');
    req.session.userId = u.id;
    res.redirect('/dashboard');
  });
});
app.get('/logout', requireLogin, (req, res) => req.session.destroy(() => res.redirect('/login')));

function seedUser() {
  if (isProduction && process.env.SEED_DEMO !== 'true') return;
  let u = db.prepare('SELECT * FROM users WHERE email=?').get('demo@mvp01.local');
  if (!u) {
    const r = db.prepare('INSERT INTO users(name,email,password) VALUES(?,?,?)').run('Demo İşletme', 'demo@mvp01.local', bcrypt.hashSync(process.env.DEMO_PASSWORD || '123456', 12));
    u = { id: r.lastInsertRowid };
  }
  if (!db.prepare('SELECT 1 FROM staff WHERE user_id=?').get(u.id)) db.prepare('INSERT INTO staff(user_id,name,phone) VALUES(?,?,?)').run(u.id, 'Harun', '0555 111 22 33');
  if (!db.prepare('SELECT 1 FROM services WHERE user_id=?').get(u.id)) {
    const ins = db.prepare('INSERT INTO services(user_id,name,price,duration) VALUES(?,?,?,?)');
    [['Saç Kesimi',600,30],['Sakal',200,15],['Saç + Sakal',800,45],['Detaylı Bakım',1000,60]].forEach(x => ins.run(u.id, ...x));
  }
}
seedUser();

app.get('/', (req, res) => res.redirect(req.session.userId ? '/dashboard' : '/login'));
app.get('/dashboard', requireLogin, (req, res) => {
  const uid = req.session.userId;
  const today = new Date().toISOString().slice(0,10);
  const c = db.prepare('SELECT COUNT(*) c FROM customers WHERE user_id=?').get(uid).c;
  const s = db.prepare("SELECT COUNT(*) c FROM staff WHERE user_id=? AND status='active'").get(uid).c;
  const ap = db.prepare("SELECT a.*,c.name customer_name,s.name staff_name,v.name service FROM appointments a JOIN customers c ON c.id=a.customer_id JOIN staff s ON s.id=a.staff_id JOIN services v ON v.id=a.service_id WHERE a.user_id=? AND a.appointment_date=? AND a.status='active' ORDER BY a.appointment_time").all(uid,today);
  const rev = ap.reduce((x,a) => x + a.price, 0);
  res.send(page(`<div class="hero"><h1>Hoş geldin 👋</h1><p>İşletmenizin bugünkü durumunu tek ekrandan yönetin.</p><br><a class="btn" href="/appointments/new">+ Yeni Randevu</a></div><div class="grid"><div class="card stat"><span class="muted">Bugünkü Randevular</span><b>${ap.length}</b></div><div class="card stat"><span class="muted">Bugünkü Ciro</span><b>${rev.toLocaleString('tr-TR')} TL</b></div><div class="card stat"><span class="muted">Toplam Müşteri</span><b>${c}</b></div></div><div class="card"><div class="toprow"><h2>Bugünkü Randevular</h2><a class="btn light" href="/appointments">Tümünü Gör</a></div>${ap.length ? `<div class="tablewrap"><table class="table"><tr><th>Saat</th><th>Müşteri</th><th>Hizmet</th><th>Personel</th><th>Tutar</th></tr>${ap.map(a => `<tr><td><b>${esc(a.appointment_time)}</b></td><td>${esc(a.customer_name)}</td><td>${esc(a.service)}</td><td>${esc(a.staff_name)}</td><td>${a.price} TL</td></tr>`).join('')}</table></div>` : '<div class="empty">Bugün aktif randevu yok.</div>'}</div><div class="grid2"><div class="card"><h3>İşletme</h3><p class="muted">${s} aktif personel</p><div class="actions"><a class="btn" href="/staff">Personeller</a><a class="btn light" href="/services">Hizmetler</a></div></div><div class="card"><h3>Hızlı İşlemler</h3><div class="actions"><a class="btn" href="/customers/new">+ Müşteri</a><a class="btn" href="/blocked-times/new">Saat Kapat</a></div></div></div>`, 'Dashboard'));
});

app.get('/customers', requireLogin, (req,res) => {
  const cs = db.prepare('SELECT * FROM customers WHERE user_id=? ORDER BY name').all(req.session.userId);
  res.send(page(`<div class="hero"><h1>Müşteriler</h1><p>Kayıtlı müşterilerinizi yönetin.</p><br><a class="btn" href="/customers/new">+ Yeni Müşteri</a></div><div class="card"><h2>Toplam ${cs.length} müşteri</h2>${cs.length ? `<div class="tablewrap"><table class="table"><tr><th>Ad Soyad</th><th>Telefon</th><th>E-posta</th><th>İşlem</th></tr>${cs.map(c => `<tr><td><b>${esc(c.name)}</b></td><td>${esc(c.phone)}</td><td>${esc(c.email||'-')}</td><td><div class="actions"><a class="btn light" href="/customers/${c.id}/edit">Düzenle</a><form method="post" action="/customers/${c.id}/delete"><button class="btn danger" onclick="return confirm('Silinsin mi?')">Sil</button></form></div></td></tr>`).join('')}</table></div>` : '<div class="empty">Henüz müşteri yok.</div>'}</div>`, 'Müşteriler'));
});
function customerForm(c={}, action='/customers', title='Yeni Müşteri') { return page(`<div class="hero"><h1>${title}</h1><p>Müşteri bilgilerini kaydedin.</p></div><div class="card"><form method="post" action="${action}"><div class="formgrid"><div class="field"><label>Ad Soyad</label><input name="name" required value="${esc(c.name)}"></div><div class="field"><label>Telefon</label><input name="phone" required value="${esc(c.phone)}"></div><div class="field"><label>E-posta</label><input name="email" type="email" value="${esc(c.email)}"></div><div class="field full"><label>Not</label><textarea name="note">${esc(c.note)}</textarea></div></div><br><div class="actions"><button class="btn">Kaydet</button><a class="btn light" href="/customers">İptal</a></div></form></div>`, title); }
app.get('/customers/new', requireLogin, (req,res) => res.send(customerForm()));
app.post('/customers', requireLogin, (req,res) => { const b=req.body; if(!String(b.name||'').trim() || !String(b.phone||'').trim()) return res.status(400).send('Ad ve telefon zorunlu'); db.prepare('INSERT INTO customers(user_id,name,phone,email,note) VALUES(?,?,?,?,?)').run(req.session.userId,String(b.name).trim(),String(b.phone).trim(),String(b.email||'').trim()||null,String(b.note||'').trim()||null); res.redirect('/customers'); });
app.get('/customers/:id/edit', requireLogin, (req,res) => { const c=db.prepare('SELECT * FROM customers WHERE id=? AND user_id=?').get(req.params.id,req.session.userId); if(!c) return res.status(404).send('Müşteri bulunamadı'); res.send(customerForm(c,`/customers/${c.id}/edit`,'Müşteri Düzenle')); });
app.post('/customers/:id/edit', requireLogin, (req,res) => { db.prepare('UPDATE customers SET name=?,phone=?,email=?,note=? WHERE id=? AND user_id=?').run(req.body.name,req.body.phone,req.body.email||null,req.body.note||null,req.params.id,req.session.userId); res.redirect('/customers'); });
app.post('/customers/:id/delete', requireLogin, (req,res) => { db.prepare('DELETE FROM customers WHERE id=? AND user_id=?').run(req.params.id,req.session.userId); res.redirect('/customers'); });

app.get('/staff', requireLogin, (req,res) => { const ss=db.prepare('SELECT * FROM staff WHERE user_id=? ORDER BY name').all(req.session.userId); res.send(page(`<div class="hero"><h1>Personeller</h1><p>Ekibinizi yönetin.</p><br><a class="btn" href="/staff/new">+ Personel Ekle</a></div><div class="grid2">${ss.map(s=>`<div class="card"><h2>${esc(s.name)}</h2><p class="muted">${esc(s.phone||'Telefon yok')}</p><span class="badge">${s.status==='active'?'Aktif':'Pasif'}</span><br><br><div class="actions"><a class="btn light" href="/staff/${s.id}/edit">Düzenle</a><form method="post" action="/staff/${s.id}/delete"><button class="btn danger" onclick="return confirm('Silinsin mi?')">Sil</button></form></div></div>`).join('')}</div>`, 'Personeller')); });
function staffForm(s={},action='/staff',title='Yeni Personel'){return page(`<div class="hero"><h1>${title}</h1><p>Personel bilgilerini girin.</p></div><div class="card"><form method="post" action="${action}"><div class="formgrid"><div class="field"><label>Ad Soyad</label><input name="name" required value="${esc(s.name)}"></div><div class="field"><label>Telefon</label><input name="phone" value="${esc(s.phone)}"></div><div class="field"><label>E-posta</label><input name="email" value="${esc(s.email)}"></div><div class="field"><label>Durum</label><select name="status"><option value="active" ${s.status!=='inactive'?'selected':''}>Aktif</option><option value="inactive" ${s.status==='inactive'?'selected':''}>Pasif</option></select></div></div><br><button class="btn">Kaydet</button></form></div>`,title)}
app.get('/staff/new',requireLogin,(req,res)=>res.send(staffForm()));
app.post('/staff',requireLogin,(req,res)=>{db.prepare('INSERT INTO staff(user_id,name,phone,email,status) VALUES(?,?,?,?,?)').run(req.session.userId,req.body.name,req.body.phone||null,req.body.email||null,req.body.status==='inactive'?'inactive':'active');res.redirect('/staff')});
app.get('/staff/:id/edit',requireLogin,(req,res)=>{const s=db.prepare('SELECT * FROM staff WHERE id=? AND user_id=?').get(req.params.id,req.session.userId);if(!s)return res.status(404).send('Personel bulunamadı');res.send(staffForm(s,`/staff/${s.id}/edit`,'Personel Düzenle'))});
app.post('/staff/:id/edit',requireLogin,(req,res)=>{db.prepare('UPDATE staff SET name=?,phone=?,email=?,status=? WHERE id=? AND user_id=?').run(req.body.name,req.body.phone||null,req.body.email||null,req.body.status==='inactive'?'inactive':'active',req.params.id,req.session.userId);res.redirect('/staff')});
app.post('/staff/:id/delete',requireLogin,(req,res)=>{db.prepare('DELETE FROM staff WHERE id=? AND user_id=?').run(req.params.id,req.session.userId);res.redirect('/staff')});

app.get('/services',requireLogin,(req,res)=>{const vs=db.prepare('SELECT * FROM services WHERE user_id=? ORDER BY name').all(req.session.userId);res.send(page(`<div class="hero"><h1>Hizmetler</h1><p>Fiyat ve süreleri yönetin.</p><br><a class="btn" href="/services/new">+ Hizmet Ekle</a></div><div class="grid2">${vs.map(v=>`<div class="card"><h2>${esc(v.name)}</h2><p><b>${v.price.toLocaleString('tr-TR')} TL</b> · ${v.duration} dk</p><span class="badge">${v.status==='active'?'Aktif':'Pasif'}</span><br><br><div class="actions"><a class="btn light" href="/services/${v.id}/edit">Düzenle</a><form method="post" action="/services/${v.id}/delete"><button class="btn danger">Sil</button></form></div></div>`).join('')}</div>`, 'Hizmetler'))});
function serviceForm(v={},action='/services',title='Yeni Hizmet'){return page(`<div class="hero"><h1>${title}</h1><p>Hizmet adı, fiyatı ve süresi.</p></div><div class="card"><form method="post" action="${action}"><div class="formgrid"><div class="field"><label>Hizmet</label><input name="name" required value="${esc(v.name)}"></div><div class="field"><label>Fiyat (TL)</label><input name="price" type="number" min="0" max="10000000" required value="${v.price||0}"></div><div class="field"><label>Süre (dakika)</label><input name="duration" type="number" min="5" max="1440" required value="${v.duration||30}"></div><div class="field"><label>Durum</label><select name="status"><option value="active" ${v.status!=='inactive'?'selected':''}>Aktif</option><option value="inactive" ${v.status==='inactive'?'selected':''}>Pasif</option></select></div></div><br><button class="btn">Kaydet</button></form></div>`,title)}
app.get('/services/new',requireLogin,(req,res)=>res.send(serviceForm()));
app.post('/services',requireLogin,(req,res)=>{const price=Number(req.body.price),duration=Number(req.body.duration);if(!Number.isInteger(price)||price<0||price>10000000||!Number.isInteger(duration)||duration<5||duration>1440)return res.status(400).send('Geçersiz fiyat veya süre.');db.prepare('INSERT INTO services(user_id,name,price,duration,status) VALUES(?,?,?,?,?)').run(req.session.userId,req.body.name,price,duration,req.body.status==='inactive'?'inactive':'active');res.redirect('/services')});
app.get('/services/:id/edit',requireLogin,(req,res)=>{const v=db.prepare('SELECT * FROM services WHERE id=? AND user_id=?').get(req.params.id,req.session.userId);if(!v)return res.status(404).send('Hizmet bulunamadı');res.send(serviceForm(v,`/services/${v.id}/edit`,'Hizmet Düzenle'))});
app.post('/services/:id/edit',requireLogin,(req,res)=>{const price=Number(req.body.price),duration=Number(req.body.duration);if(!Number.isInteger(price)||price<0||price>10000000||!Number.isInteger(duration)||duration<5||duration>1440)return res.status(400).send('Geçersiz fiyat veya süre.');db.prepare('UPDATE services SET name=?,price=?,duration=?,status=? WHERE id=? AND user_id=?').run(req.body.name,price,duration,req.body.status==='inactive'?'inactive':'active',req.params.id,req.session.userId);res.redirect('/services')});
app.post('/services/:id/delete',requireLogin,(req,res)=>{try{db.prepare('DELETE FROM services WHERE id=? AND user_id=?').run(req.params.id,req.session.userId);res.redirect('/services')}catch{res.status(409).send('Kullanılan bir hizmet silinemez.')}});

function ownedAppointmentInputs(uid, customerId, staffId, serviceId, activeOnly=true) {
  const customer=db.prepare('SELECT id FROM customers WHERE id=? AND user_id=?').get(customerId,uid);
  const staff=db.prepare(`SELECT id FROM staff WHERE id=? AND user_id=?${activeOnly?' AND status=\'active\'':''}`).get(staffId,uid);
  const service=db.prepare(`SELECT * FROM services WHERE id=? AND user_id=?${activeOnly?' AND status=\'active\'':''}`).get(serviceId,uid);
  return {customer,staff,service};
}
function conflict(uid,staffId,date,time,duration,ignore){
  const rows=db.prepare("SELECT appointment_time,duration FROM appointments WHERE user_id=? AND staff_id=? AND appointment_date=? AND status='active' AND id!=?").all(uid,staffId,date,ignore||0);
  const toMin=t=>{const [h,m]=String(t).split(':').map(Number);return h*60+m};
  const a=toMin(time),b=a+duration;
  return rows.some(r=>{const x=toMin(r.appointment_time),y=x+Number(r.duration);return a<y&&x<b});
}
function appointmentForm(a={},title='Yeni Randevu',action='/appointments',uid){
  const cs=db.prepare('SELECT id,name,phone FROM customers WHERE user_id=? ORDER BY name').all(uid);
  const ss=db.prepare("SELECT id,name FROM staff WHERE user_id=? AND status='active' ORDER BY name").all(uid);
  const vs=db.prepare("SELECT id,name,price,duration FROM services WHERE user_id=? AND status='active' ORDER BY name").all(uid);
  return page(`<div class="hero"><h1>${title}</h1><p>Randevu bilgilerini girin.</p></div><div class="card"><form method="post" action="${action}"><div class="formgrid"><div class="field"><label>Müşteri</label><select name="customer_id" required><option value="">Seçin</option>${cs.map(c=>`<option value="${c.id}" ${String(a.customer_id)===String(c.id)?'selected':''}>${esc(c.name)} — ${esc(c.phone)}</option>`).join('')}</select></div><div class="field"><label>Personel</label><select name="staff_id" required>${ss.map(s=>`<option value="${s.id}" ${String(a.staff_id)===String(s.id)?'selected':''}>${esc(s.name)}</option>`).join('')}</select></div><div class="field"><label>Hizmet</label><select name="service_id" required>${vs.map(v=>`<option value="${v.id}" ${String(a.service_id)===String(v.id)?'selected':''}>${esc(v.name)} — ${v.price} TL / ${v.duration} dk</option>`).join('')}</select></div><div class="field"><label>Tarih</label><input name="appointment_date" type="date" required value="${esc(a.appointment_date||new Date().toISOString().slice(0,10))}"></div><div class="field"><label>Saat</label><input name="appointment_time" type="time" required value="${esc(a.appointment_time||'09:00')}"></div><div class="field"><label>Not</label><input name="note" maxlength="1000" value="${esc(a.note)}"></div></div><br><button class="btn">Kaydet</button> <a class="btn light" href="/appointments">İptal</a></form></div>`,title);
}
app.get('/appointments',requireLogin,(req,res)=>{const as=db.prepare("SELECT a.*,c.name customer_name,s.name staff_name,v.name service FROM appointments a JOIN customers c ON c.id=a.customer_id JOIN staff s ON s.id=a.staff_id JOIN services v ON v.id=a.service_id WHERE a.user_id=? ORDER BY a.appointment_date DESC,a.appointment_time DESC").all(req.session.userId);res.send(page(`<div class="hero"><h1>Randevular</h1><p>Tüm randevularınızı yönetin.</p><br><a class="btn" href="/appointments/new">+ Yeni Randevu</a></div><div class="card"><div class="tablewrap"><table class="table"><tr><th>Tarih</th><th>Saat</th><th>Müşteri</th><th>Hizmet</th><th>Personel</th><th>Tutar</th><th>Durum</th><th>İşlem</th></tr>${as.length?as.map(a=>`<tr><td>${esc(a.appointment_date)}</td><td><b>${esc(a.appointment_time)}</b></td><td>${esc(a.customer_name)}</td><td>${esc(a.service)}</td><td>${esc(a.staff_name)}</td><td>${a.price} TL</td><td><span class="badge">${a.status==='active'?'Aktif':'İptal'}</span></td><td><a class="btn light" href="/appointments/${a.id}/edit">Düzenle</a>${a.status==='active'?` <form style="display:inline" method="post" action="/appointments/${a.id}/cancel"><button class="btn danger">İptal</button></form>`:''}</td></tr>`).join(''):'<tr><td colspan="8">Henüz randevu yok.</td></tr>'}</table></div></div>`, 'Randevular'))});
app.get('/appointments/new',requireLogin,(req,res)=>res.send(appointmentForm({},'Yeni Randevu','/appointments',req.session.userId)));
app.post('/appointments',requireLogin,(req,res)=>{
  const uid=req.session.userId;
  const date=String(req.body.appointment_date||''); const time=String(req.body.appointment_time||'');
  if(!/^\d{4}-\d{2}-\d{2}$/.test(date)||!/^\d{2}:\d{2}$/.test(time)) return res.status(400).send('Geçersiz tarih veya saat.');
  const {customer,staff,service}=ownedAppointmentInputs(uid,req.body.customer_id,req.body.staff_id,req.body.service_id,true);
  if(!customer||!staff||!service)return res.status(400).send('Seçilen müşteri, personel veya hizmet bu işletmeye ait değil.');
  if(conflict(uid,staff.id,date,time,service.duration,0))return res.status(409).send(page(`<div class="card"><h1>Saat dolu</h1><p>Bu personelin seçtiğiniz saatte başka bir aktif randevusu var.</p><a class="btn" href="/appointments/new">Geri dön</a></div>`,'Saat dolu'));
  db.prepare('INSERT INTO appointments(user_id,customer_id,staff_id,service_id,appointment_date,appointment_time,price,duration,note) VALUES(?,?,?,?,?,?,?,?,?)').run(uid,customer.id,staff.id,service.id,date,time,service.price,service.duration,String(req.body.note||'').slice(0,1000)||null);
  res.redirect('/appointments');
});
app.get('/appointments/:id/edit',requireLogin,(req,res)=>{const a=db.prepare('SELECT * FROM appointments WHERE id=? AND user_id=?').get(req.params.id,req.session.userId);if(!a)return res.status(404).send('Randevu bulunamadı');res.send(appointmentForm(a,'Randevu Düzenle',`/appointments/${a.id}/edit`,req.session.userId))});
app.post('/appointments/:id/edit',requireLogin,(req,res)=>{
  const uid=req.session.userId;
  const a=db.prepare('SELECT * FROM appointments WHERE id=? AND user_id=?').get(req.params.id,uid); if(!a)return res.status(404).send('Randevu bulunamadı');
  const {customer,staff,service}=ownedAppointmentInputs(uid,req.body.customer_id,req.body.staff_id,req.body.service_id,true);
  if(!customer||!staff||!service)return res.status(400).send('Seçilen müşteri, personel veya hizmet bu işletmeye ait değil.');
  if(conflict(uid,staff.id,req.body.appointment_date,req.body.appointment_time,service.duration,req.params.id))return res.status(409).send('Seçilen saat dolu.');
  db.prepare('UPDATE appointments SET customer_id=?,staff_id=?,service_id=?,appointment_date=?,appointment_time=?,price=?,duration=?,note=? WHERE id=? AND user_id=?').run(customer.id,staff.id,service.id,req.body.appointment_date,req.body.appointment_time,service.price,service.duration,String(req.body.note||'').slice(0,1000)||null,req.params.id,uid);res.redirect('/appointments');
});
app.post('/appointments/:id/cancel',requireLogin,(req,res)=>{db.prepare("UPDATE appointments SET status='cancelled' WHERE id=? AND user_id=?").run(req.params.id,req.session.userId);res.redirect('/appointments')});

app.get('/staff-calendar',requireLogin,(req,res)=>{const uid=req.session.userId,date=/^\d{4}-\d{2}-\d{2}$/.test(String(req.query.date||''))?req.query.date:new Date().toISOString().slice(0,10),ss=db.prepare("SELECT * FROM staff WHERE user_id=? AND status='active' ORDER BY name").all(uid),as=db.prepare("SELECT a.*,c.name customer_name,s.name staff_name,v.name service FROM appointments a JOIN customers c ON c.id=a.customer_id JOIN staff s ON s.id=a.staff_id JOIN services v ON v.id=a.service_id WHERE a.user_id=? AND a.appointment_date=? AND a.status='active' ORDER BY a.appointment_time").all(uid,date);res.send(page(`<div class="hero"><h1>Personel Takvimi</h1><p>Günlük randevu yoğunluğunu görün.</p></div><div class="card"><form class="actions"><input type="date" name="date" value="${date}"><button class="btn">Günü Göster</button></form></div><div class="grid2">${ss.map(s=>`<div class="card"><h2>${esc(s.name)}</h2>${as.filter(a=>a.staff_id===s.id).length?as.filter(a=>a.staff_id===s.id).map(a=>`<div style="padding:12px 0;border-bottom:1px solid #eee"><b>${esc(a.appointment_time)}</b> · ${esc(a.customer_name)}<div class="muted">${esc(a.service)}</div></div>`).join(''):'<div class="empty">Bu gün randevu yok.</div>'}</div>`).join('')}</div>`, 'Personel Takvimi'))});

app.get('/blocked-times',requireLogin,(req,res)=>{const bs=db.prepare('SELECT b.*,s.name staff_name FROM blocked_times b LEFT JOIN staff s ON s.id=b.staff_id WHERE b.user_id=? ORDER BY b.block_date DESC,b.start_time DESC').all(req.session.userId);res.send(page(`<div class="hero"><h1>Saat Kapat</h1><p>İzin, mola veya özel durumlar için saatleri kapatın.</p><br><a class="btn" href="/blocked-times/new">+ Saat Kapat</a></div><div class="card"><div class="tablewrap"><table class="table"><tr><th>Tarih</th><th>Saat</th><th>Personel</th><th>Neden</th><th>İşlem</th></tr>${bs.map(b=>`<tr><td>${esc(b.block_date)}</td><td>${esc(b.start_time)} - ${esc(b.end_time)}</td><td>${esc(b.staff_name||'Tüm personel')}</td><td>${esc(b.reason||'-')}</td><td><form method="post" action="/blocked-times/${b.id}/delete"><button class="btn danger">Sil</button></form></td></tr>`).join('')}</table></div></div>`, 'Saat Kapat'))});
app.get('/blocked-times/new',requireLogin,(req,res)=>{const ss=db.prepare("SELECT * FROM staff WHERE user_id=? AND status='active'").all(req.session.userId);res.send(page(`<div class="hero"><h1>Saat Kapat</h1><p>Belirli bir personelin veya tüm işletmenin saatini kapatın.</p></div><div class="card"><form method="post" action="/blocked-times"><div class="formgrid"><div class="field"><label>Tarih</label><input name="block_date" type="date" required value="${new Date().toISOString().slice(0,10)}"></div><div class="field"><label>Personel</label><select name="staff_id"><option value="">Tüm personel</option>${ss.map(s=>`<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div><div class="field"><label>Başlangıç</label><input name="start_time" type="time" required></div><div class="field"><label>Bitiş</label><input name="end_time" type="time" required></div><div class="field full"><label>Neden</label><input name="reason" maxlength="500"></div></div><br><button class="btn">Kaydet</button></form></div>`, 'Saat Kapat'))});
app.post('/blocked-times',requireLogin,(req,res)=>{if(req.body.start_time>=req.body.end_time)return res.status(400).send('Bitiş saati başlangıçtan sonra olmalı.');if(req.body.staff_id&&!db.prepare('SELECT 1 FROM staff WHERE id=? AND user_id=?').get(req.body.staff_id,req.session.userId))return res.status(400).send('Personel bu işletmeye ait değil.');db.prepare('INSERT INTO blocked_times(user_id,staff_id,block_date,start_time,end_time,reason) VALUES(?,?,?,?,?,?)').run(req.session.userId,req.body.staff_id||null,req.body.block_date,req.body.start_time,req.body.end_time,String(req.body.reason||'').slice(0,500)||null);res.redirect('/blocked-times')});
app.post('/blocked-times/:id/delete',requireLogin,(req,res)=>{db.prepare('DELETE FROM blocked_times WHERE id=? AND user_id=?').run(req.params.id,req.session.userId);res.redirect('/blocked-times')});

app.get('/change-password',requireLogin,(req,res)=>res.send(page(`<div class="hero"><h1>Şifre Değiştir</h1></div><div class="card"><form method="post"><div class="field"><label>Mevcut şifre</label><input name="current" type="password" autocomplete="current-password" required></div><br><div class="field"><label>Yeni şifre</label><input name="next" type="password" autocomplete="new-password" minlength="8" required></div><br><button class="btn">Şifreyi Değiştir</button></form></div>`, 'Şifre Değiştir')));
app.post('/change-password',requireLogin,(req,res)=>{const next=String(req.body.next||'');if(next.length<8)return res.status(400).send('Yeni şifre en az 8 karakter olmalı.');const u=db.prepare('SELECT * FROM users WHERE id=?').get(req.session.userId);if(!u||!bcrypt.compareSync(String(req.body.current||''),u.password))return res.status(400).send('Mevcut şifre hatalı.');db.prepare('UPDATE users SET password=? WHERE id=?').run(bcrypt.hashSync(next,12),u.id);req.session.regenerate(err=>{if(err)return res.status(500).send('Oturum yenilenemedi.');res.redirect('/login')});});

app.use((err, req, res, next) => { console.error(err); if (res.headersSent) return next(err); res.status(500).send('Sunucu hatası.'); });
app.listen(PORT,()=>console.log(`MVP-01 çalışıyor: http://localhost:${PORT}`));
