const express = require('express');
const session = require('express-session');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const db = new Database(process.env.DB_PATH || 'mvp.db');
const isProduction = process.env.NODE_ENV === 'production';

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.urlencoded({ extended: true, limit: '50kb' }));
app.use(express.json({ limit: '50kb' }));
app.use(session({
  secret: process.env.SESSION_SECRET || 'mvp01-local-development-secret-change-in-production',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction,
    maxAge: 1000 * 60 * 60 * 12
  }
}));

db.pragma('foreign_keys = ON');
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS staff (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  phone TEXT,
  email TEXT,
  status TEXT DEFAULT 'active',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS customers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT,
  note TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  price INTEGER NOT NULL DEFAULT 0,
  duration INTEGER NOT NULL DEFAULT 30,
  status TEXT DEFAULT 'active',
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS appointments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  customer_id INTEGER NOT NULL,
  staff_id INTEGER NOT NULL,
  service_id INTEGER NOT NULL,
  appointment_date TEXT NOT NULL,
  appointment_time TEXT NOT NULL,
  price INTEGER NOT NULL,
  duration INTEGER NOT NULL,
  status TEXT DEFAULT 'active',
  note TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY(customer_id) REFERENCES customers(id),
  FOREIGN KEY(staff_id) REFERENCES staff(id),
  FOREIGN KEY(service_id) REFERENCES services(id)
);
CREATE TABLE IF NOT EXISTS blocked_times (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  staff_id INTEGER,
  block_date TEXT NOT NULL,
  start_time TEXT NOT NULL,
  end_time TEXT NOT NULL,
  reason TEXT,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY(staff_id) REFERENCES staff(id)
);
`);

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[char]));
}
function today() {
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Istanbul' }).format(new Date());
}
function money(value) {
  return `${Number(value || 0).toLocaleString('tr-TR')} TL`;
}
function validDate(value) { return /^\d{4}-\d{2}-\d{2}$/.test(String(value || '')); }
function validTime(value) { return /^([01]\d|2[0-3]):[0-5]\d$/.test(String(value || '')); }
function toMinutes(time) { const [h, m] = String(time).split(':').map(Number); return h * 60 + m; }
function endTime(start, duration) {
  const end = toMinutes(start) + Number(duration || 0);
  return `${String(Math.floor(end / 60) % 24).padStart(2, '0')}:${String(end % 60).padStart(2, '0')}`;
}
function overlap(startA, durationA, startB, durationB) {
  const a1 = toMinutes(startA), a2 = a1 + Number(durationA);
  const b1 = toMinutes(startB), b2 = b1 + Number(durationB);
  return a1 < b2 && b1 < a2;
}
function redirectError(res, path, message) {
  return res.redirect(`${path}${path.includes('?') ? '&' : '?'}error=${encodeURIComponent(message)}`);
}

function ensureUserData(userId) {
  if (!db.prepare('SELECT 1 FROM staff WHERE user_id=?').get(userId)) {
    db.prepare('INSERT INTO staff(user_id,name,phone,status) VALUES(?,?,?,?)').run(userId, 'Harun', '', 'active');
  }
  if (!db.prepare('SELECT 1 FROM services WHERE user_id=?').get(userId)) {
    const insert = db.prepare('INSERT INTO services(user_id,name,price,duration,status) VALUES(?,?,?,?,?)');
    for (const item of [
      ['Saç Kesimi', 600, 30],
      ['Sakal', 200, 15],
      ['Saç + Sakal', 800, 45],
      ['Detaylı Bakım', 1000, 60]
    ]) insert.run(userId, item[0], item[1], item[2], 'active');
  }
}

function seedDemo() {
  let user = db.prepare('SELECT * FROM users WHERE email=?').get('demo@mvp01.local');
  if (!user) {
    const result = db.prepare('INSERT INTO users(name,email,password) VALUES(?,?,?)')
      .run('Demo İşletme', 'demo@mvp01.local', bcrypt.hashSync('123456', 12));
    user = db.prepare('SELECT * FROM users WHERE id=?').get(result.lastInsertRowid);
  }
  ensureUserData(user.id);
}
seedDemo();

function requireLogin(req, res, next) {
  if (!req.session.userId) return res.redirect('/login');
  next();
}
function getUser(req) {
  return db.prepare('SELECT id,name,email FROM users WHERE id=?').get(req.session.userId);
}
function csrfToken(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(24).toString('hex');
  return req.session.csrfToken;
}
function csrfField(req) { return `<input type="hidden" name="_csrf" value="${esc(csrfToken(req))}">`; }
function csrfMiddleware(req, res, next) {
  if (req.method !== 'POST') return next();
  const token = req.body && req.body._csrf;
  if (!req.session.csrfToken || token !== req.session.csrfToken) return res.status(403).send(page(req, '<div class="card"><h1>403</h1><p>Form oturumu geçersiz. Sayfayı yenileyip tekrar deneyin.</p><a class="btn" href="/">Ana sayfa</a></div>', '403'));
  next();
}
app.use(csrfMiddleware);

function page(req, body, title = 'MVP-01') {
  const logged = Boolean(req.session.userId);
  const user = logged ? getUser(req) : null;
  return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#111827"><title>${esc(title)} · MVP-01</title><style>
*{box-sizing:border-box}body{margin:0;background:#f5f7fb;color:#111827;font-family:Inter,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif}a{color:inherit}.nav{background:#111827;color:#fff}.navin{max-width:1180px;margin:auto;padding:13px 18px;display:flex;align-items:center;justify-content:space-between;gap:14px}.brand{font-weight:900;font-size:18px}.navlinks{display:flex;gap:5px;flex-wrap:wrap;justify-content:flex-end}.navlinks a{padding:8px 9px;border-radius:9px;text-decoration:none;color:#d1d5db;font-size:13px}.navlinks a:hover{background:#1f2937;color:#fff}.wrap{max-width:1180px;margin:auto;padding:18px}.hero{background:linear-gradient(145deg,#111827,#273449);color:#fff;border-radius:22px;padding:25px;margin-bottom:18px;box-shadow:0 16px 40px #11182718}.hero h1{margin:0 0 7px;font-size:29px}.hero p{color:#d1d5db;margin:0}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:15px}.grid2{display:grid;grid-template-columns:repeat(2,1fr);gap:15px}.card{background:#fff;border:1px solid #e5e7eb;border-radius:18px;padding:18px;box-shadow:0 7px 24px #1118270a;margin-bottom:15px}.stat b{display:block;font-size:29px;margin-top:8px}.muted{color:#6b7280}.btn{display:inline-block;border:0;border-radius:10px;padding:10px 14px;background:#111827;color:#fff;text-decoration:none;font-weight:800;cursor:pointer;font-size:14px}.btn.light{background:#f3f4f6;color:#111827}.btn.danger{background:#fee2e2;color:#991b1b}.actions{display:flex;gap:7px;flex-wrap:wrap;align-items:center}.toprow{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}.toprow h2{margin:0}.tablewrap{overflow:auto}.table{width:100%;border-collapse:collapse}.table th,.table td{text-align:left;padding:11px 9px;border-bottom:1px solid #edf0f3;vertical-align:middle;white-space:nowrap}.table th{font-size:12px;color:#6b7280}.formgrid{display:grid;grid-template-columns:repeat(2,1fr);gap:13px}.field{display:flex;flex-direction:column;gap:6px}.field.full{grid-column:1/-1}label{font-weight:800;font-size:13px}input,select,textarea{width:100%;padding:11px 12px;border:1px solid #d1d5db;border-radius:10px;font:inherit;background:#fff}textarea{min-height:100px;resize:vertical}.empty{text-align:center;padding:35px;color:#6b7280}.badge{display:inline-block;padding:5px 9px;border-radius:999px;background:#ecfdf5;color:#047857;font-size:12px;font-weight:800}.badge.off{background:#f3f4f6;color:#6b7280}.flash{background:#ecfdf5;color:#065f46;border:1px solid #a7f3d0;padding:11px;border-radius:11px;margin-bottom:13px}.error{background:#fef2f2;color:#991b1b;border:1px solid #fecaca;padding:11px;border-radius:11px;margin-bottom:13px}.login{min-height:100vh;display:grid;place-items:center;padding:18px}.loginbox{width:min(430px,100%)}.mini{font-size:12px;color:#6b7280}.calendar{display:grid;grid-template-columns:repeat(7,minmax(120px,1fr));overflow:auto}.calhead,.calcell{border:1px solid #e5e7eb;background:#fff;padding:10px;min-height:90px}.calhead{min-height:auto;font-weight:800;background:#f9fafb}.appt{display:block;background:#eef2ff;border-radius:8px;padding:6px;margin-top:5px;font-size:12px;text-decoration:none}.section-title{margin:4px 0 13px}.userbox{font-size:12px;color:#9ca3af}.dangertext{color:#b91c1c}@media(max-width:820px){.grid,.grid2,.formgrid{grid-template-columns:1fr}.navin{align-items:flex-start;flex-direction:column}.navlinks{justify-content:flex-start}.wrap{padding:12px}.hero{padding:21px;border-radius:18px}.hero h1{font-size:25px}.table th,.table td{padding:9px 7px}.btn{padding:10px 12px}.calendar{grid-template-columns:repeat(7,120px)}}
</style></head><body>${logged ? `<div class="nav"><div class="navin"><div><div class="brand">MVP-01</div><div class="userbox">${esc(user?.name || '')}</div></div><div class="navlinks"><a href="/dashboard">Panel</a><a href="/appointments">Randevular</a><a href="/customers">Müşteriler</a><a href="/staff">Personeller</a><a href="/staff-calendar">Takvim</a><a href="/blocked-times">Saat Kapat</a><a href="/services">Hizmetler</a><a href="/change-password">Şifre</a><a href="/logout">Çıkış</a></div></div></div>` : ''}<main class="wrap">${body}</main></body></html>`;
}
function formError(message) { return `<div class="error">${esc(message)}</div>`; }

app.get('/health', (req, res) => res.json({ ok: true, service: 'MVP-01', time: new Date().toISOString() }));

app.get('/login', (req, res) => {
  if (req.session.userId) return res.redirect('/dashboard');
  const error = req.query.error ? formError(req.query.error) : '';
  res.send(page(req, `<div class="login"><div class="loginbox card"><h1>Giriş Yap</h1><p class="muted">İşletme hesabınıza giriş yapın.</p>${error}<form method="post" action="/login">${csrfField(req)}<div class="field"><label>E-posta</label><input name="email" type="email" autocomplete="email" required></div><br><div class="field"><label>Şifre</label><input name="password" type="password" autocomplete="current-password" required></div><br><button class="btn" style="width:100%">Giriş Yap</button></form><p class="mini">Demo: demo@mvp01.local / 123456</p></div></div>`, 'Giriş'));
});
app.post('/login', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!user || !bcrypt.compareSync(password, user.password)) return redirectError(res, '/login', 'E-posta veya şifre hatalı.');
  req.session.regenerate(err => {
    if (err) return res.status(500).send(page(req, formError('Oturum başlatılamadı.'), 'Hata'));
    req.session.userId = user.id;
    req.session.csrfToken = crypto.randomBytes(24).toString('hex');
    ensureUserData(user.id);
    res.redirect('/dashboard');
  });
});
app.get('/logout', (req, res) => req.session.destroy(() => res.redirect('/login')));

app.get('/', (req, res) => res.redirect(req.session.userId ? '/dashboard' : '/login'));

app.get('/dashboard', requireLogin, (req, res) => {
  const uid = req.session.userId;
  ensureUserData(uid);
  const day = req.query.date && validDate(req.query.date) ? req.query.date : today();
  const customers = db.prepare('SELECT COUNT(*) AS count FROM customers WHERE user_id=?').get(uid).count;
  const staff = db.prepare("SELECT COUNT(*) AS count FROM staff WHERE user_id=? AND status='active'").get(uid).count;
  const appointments = db.prepare(`SELECT a.*, c.name customer_name, c.phone customer_phone, s.name staff_name, v.name service_name FROM appointments a JOIN customers c ON c.id=a.customer_id JOIN staff s ON s.id=a.staff_id JOIN services v ON v.id=a.service_id WHERE a.user_id=? AND a.appointment_date=? AND a.status='active' ORDER BY a.appointment_time`).all(uid, day);
  const revenue = appointments.reduce((sum, item) => sum + Number(item.price), 0);
  res.send(page(req, `<div class="hero"><h1>Hoş geldin 👋</h1><p>Bugünkü işletme durumunu tek ekrandan yönet.</p><br><div class="actions"><a class="btn" href="/appointments/new">+ Yeni Randevu</a><a class="btn light" href="/customers/new">+ Müşteri</a></div></div><div class="grid"><div class="card stat"><span class="muted">${day === today() ? 'Bugünkü' : day} Randevu</span><b>${appointments.length}</b></div><div class="card stat"><span class="muted">Günlük Ciro</span><b>${money(revenue)}</b></div><div class="card stat"><span class="muted">Toplam Müşteri</span><b>${customers}</b></div></div><div class="card"><div class="toprow"><h2>${day === today() ? 'Bugünkü Randevular' : `${esc(day)} Randevuları`}</h2><a class="btn light" href="/appointments">Tümü</a></div>${appointments.length ? `<div class="tablewrap"><table class="table"><tr><th>Saat</th><th>Müşteri</th><th>Hizmet</th><th>Personel</th><th>Tutar</th><th></th></tr>${appointments.map(a => `<tr><td><b>${esc(a.appointment_time)}</b></td><td>${esc(a.customer_name)}<br><span class="mini">${esc(a.customer_phone)}</span></td><td>${esc(a.service_name)}</td><td>${esc(a.staff_name)}</td><td>${money(a.price)}</td><td><a class="btn light" href="/appointments/${a.id}/edit">Düzenle</a></td></tr>`).join('')}</table></div>` : '<div class="empty">Bu gün için aktif randevu yok.</div>'}</div><div class="grid2"><div class="card"><h3>İşletme</h3><p class="muted">${staff} aktif personel</p><div class="actions"><a class="btn" href="/staff">Personeller</a><a class="btn light" href="/services">Hizmetler</a></div></div><div class="card"><h3>Hızlı İşlemler</h3><div class="actions"><a class="btn" href="/staff-calendar">Takvim</a><a class="btn light" href="/blocked-times">Saat Kapat</a></div></div></div>`, 'Dashboard'));
});

function customerForm(req, customer, action, title) {
  return page(req, `<div class="hero"><h1>${title}</h1><p>Müşteri bilgilerini kaydedin.</p></div><div class="card"><form method="post" action="${action}">${csrfField(req)}<div class="formgrid"><div class="field"><label>Ad Soyad</label><input name="name" required value="${esc(customer?.name)}"></div><div class="field"><label>Telefon</label><input name="phone" required value="${esc(customer?.phone)}"></div><div class="field"><label>E-posta</label><input name="email" type="email" value="${esc(customer?.email)}"></div><div class="field full"><label>Not</label><textarea name="note">${esc(customer?.note)}</textarea></div></div><br><div class="actions"><button class="btn">Kaydet</button><a class="btn light" href="/customers">İptal</a></div></form></div>`, title);
}
app.get('/customers', requireLogin, (req, res) => {
  const search = String(req.query.q || '').trim();
  let rows;
  if (search) rows = db.prepare('SELECT * FROM customers WHERE user_id=? AND (name LIKE ? OR phone LIKE ? OR email LIKE ?) ORDER BY name').all(req.session.userId, `%${search}%`, `%${search}%`, `%${search}%`);
  else rows = db.prepare('SELECT * FROM customers WHERE user_id=? ORDER BY name').all(req.session.userId);
  res.send(page(req, `<div class="hero"><h1>Müşteriler</h1><p>${rows.length} kayıt listeleniyor.</p><br><a class="btn" href="/customers/new">+ Yeni Müşteri</a></div><div class="card"><form method="get" class="actions"><input style="max-width:360px" name="q" placeholder="Ad, telefon veya e-posta ara" value="${esc(search)}"><button class="btn">Ara</button>${search ? '<a class="btn light" href="/customers">Temizle</a>' : ''}</form></div><div class="card">${rows.length ? `<div class="tablewrap"><table class="table"><tr><th>Ad Soyad</th><th>Telefon</th><th>E-posta</th><th>İşlem</th></tr>${rows.map(c => `<tr><td><b>${esc(c.name)}</b></td><td>${esc(c.phone)}</td><td>${esc(c.email || '-')}</td><td><div class="actions"><a class="btn light" href="/customers/${c.id}/edit">Düzenle</a><form method="post" action="/customers/${c.id}/delete">${csrfField(req)}<button class="btn danger" onclick="return confirm('Bu müşteri silinsin mi?')">Sil</button></form></div></td></tr>`).join('')}</table></div>` : '<div class="empty">Müşteri bulunamadı.</div>'}</div>`, 'Müşteriler'));
});
app.get('/customers/new', requireLogin, (req, res) => res.send(customerForm(req, {}, '/customers', 'Yeni Müşteri')));
app.post('/customers', requireLogin, (req, res) => {
  const name = String(req.body.name || '').trim(), phone = String(req.body.phone || '').trim();
  if (!name || !phone) return res.status(400).send(page(req, formError('Ad soyad ve telefon zorunludur.'), 'Hata'));
  db.prepare('INSERT INTO customers(user_id,name,phone,email,note) VALUES(?,?,?,?,?)').run(req.session.userId, name, phone, String(req.body.email || '').trim() || null, String(req.body.note || '').trim() || null);
  res.redirect('/customers');
});
app.get('/customers/:id/edit', requireLogin, (req, res) => {
  const customer = db.prepare('SELECT * FROM customers WHERE id=? AND user_id=?').get(req.params.id, req.session.userId);
  if (!customer) return res.status(404).send(page(req, '<div class="card"><h1>Müşteri bulunamadı</h1></div>', '404'));
  res.send(customerForm(req, customer, `/customers/${customer.id}/edit`, 'Müşteri Düzenle'));
});
app.post('/customers/:id/edit', requireLogin, (req, res) => {
  db.prepare('UPDATE customers SET name=?,phone=?,email=?,note=? WHERE id=? AND user_id=?').run(String(req.body.name || '').trim(), String(req.body.phone || '').trim(), String(req.body.email || '').trim() || null, String(req.body.note || '').trim() || null, req.params.id, req.session.userId);
  res.redirect('/customers');
});
app.post('/customers/:id/delete', requireLogin, (req, res) => {
  const used = db.prepare('SELECT COUNT(*) AS count FROM appointments WHERE customer_id=? AND user_id=?').get(req.params.id, req.session.userId).count;
  if (used) return redirectError(res, '/customers', 'Bu müşterinin randevuları var; müşteri silinemez.');
  db.prepare('DELETE FROM customers WHERE id=? AND user_id=?').run(req.params.id, req.session.userId);
  res.redirect('/customers');
});

function staffForm(req, staff, action, title) {
  return page(req, `<div class="hero"><h1>${title}</h1><p>Personel bilgilerini yönetin.</p></div><div class="card"><form method="post" action="${action}">${csrfField(req)}<div class="formgrid"><div class="field"><label>Ad Soyad</label><input name="name" required value="${esc(staff?.name)}"></div><div class="field"><label>Telefon</label><input name="phone" value="${esc(staff?.phone)}"></div><div class="field"><label>E-posta</label><input name="email" type="email" value="${esc(staff?.email)}"></div><div class="field"><label>Durum</label><select name="status"><option value="active" ${staff?.status !== 'inactive' ? 'selected' : ''}>Aktif</option><option value="inactive" ${staff?.status === 'inactive' ? 'selected' : ''}>Pasif</option></select></div></div><br><div class="actions"><button class="btn">Kaydet</button><a class="btn light" href="/staff">İptal</a></div></form></div>`, title);
}
app.get('/staff', requireLogin, (req, res) => {
  const rows = db.prepare('SELECT * FROM staff WHERE user_id=? ORDER BY name').all(req.session.userId);
  res.send(page(req, `<div class="hero"><h1>Personeller</h1><p>Ekibinizi yönetin.</p><br><a class="btn" href="/staff/new">+ Personel Ekle</a></div><div class="grid2">${rows.map(s => `<div class="card"><h2>${esc(s.name)}</h2><p class="muted">${esc(s.phone || 'Telefon yok')}</p><span class="badge ${s.status === 'active' ? '' : 'off'}">${s.status === 'active' ? 'Aktif' : 'Pasif'}</span><br><br><div class="actions"><a class="btn light" href="/staff/${s.id}/edit">Düzenle</a><form method="post" action="/staff/${s.id}/delete">${csrfField(req)}<button class="btn danger" onclick="return confirm('Personel silinsin mi?')">Sil</button></form></div></div>`).join('')}</div>`, 'Personeller'));
});
app.get('/staff/new', requireLogin, (req, res) => res.send(staffForm(req, {}, '/staff', 'Yeni Personel')));
app.post('/staff', requireLogin, (req, res) => { const name=String(req.body.name||'').trim(); if(!name)return res.status(400).send(page(req,formError('Personel adı zorunludur.'),'Hata')); db.prepare('INSERT INTO staff(user_id,name,phone,email,status) VALUES(?,?,?,?,?)').run(req.session.userId,name,String(req.body.phone||'').trim(),String(req.body.email||'').trim()||null,req.body.status==='inactive'?'inactive':'active'); res.redirect('/staff'); });
app.get('/staff/:id/edit', requireLogin, (req,res)=>{const s=db.prepare('SELECT * FROM staff WHERE id=? AND user_id=?').get(req.params.id,req.session.userId);if(!s)return res.status(404).send(page(req,'<div class="card"><h1>Personel bulunamadı</h1></div>','404'));res.send(staffForm(req,s,`/staff/${s.id}/edit`,'Personel Düzenle'))});
app.post('/staff/:id/edit', requireLogin, (req,res)=>{db.prepare('UPDATE staff SET name=?,phone=?,email=?,status=? WHERE id=? AND user_id=?').run(String(req.body.name||'').trim(),String(req.body.phone||'').trim(),String(req.body.email||'').trim()||null,req.body.status==='inactive'?'inactive':'active',req.params.id,req.session.userId);res.redirect('/staff')});
app.post('/staff/:id/delete', requireLogin, (req,res)=>{const used=db.prepare('SELECT COUNT(*) count FROM appointments WHERE staff_id=? AND user_id=?').get(req.params.id,req.session.userId).count;if(used)return redirectError(res,'/staff','Bu personelin randevuları var; önce randevuları düzenleyin.');db.prepare('DELETE FROM staff WHERE id=? AND user_id=?').run(req.params.id,req.session.userId);res.redirect('/staff')});

function serviceForm(req, service, action, title) { return page(req, `<div class="hero"><h1>${title}</h1><p>Hizmet adı, fiyat ve süreyi belirleyin.</p></div><div class="card"><form method="post" action="${action}">${csrfField(req)}<div class="formgrid"><div class="field"><label>Hizmet</label><input name="name" required value="${esc(service?.name)}"></div><div class="field"><label>Fiyat (TL)</label><input name="price" type="number" min="0" step="1" required value="${esc(service?.price ?? 0)}"></div><div class="field"><label>Süre (dakika)</label><input name="duration" type="number" min="5" max="480" step="5" required value="${esc(service?.duration ?? 30)}"></div><div class="field"><label>Durum</label><select name="status"><option value="active" ${service?.status !== 'inactive' ? 'selected':''}>Aktif</option><option value="inactive" ${service?.status === 'inactive' ? 'selected':''}>Pasif</option></select></div></div><br><div class="actions"><button class="btn">Kaydet</button><a class="btn light" href="/services">İptal</a></div></form></div>`, title); }
app.get('/services', requireLogin, (req,res)=>{const rows=db.prepare('SELECT * FROM services WHERE user_id=? ORDER BY status DESC,name').all(req.session.userId);res.send(page(req,`<div class="hero"><h1>Hizmetler</h1><p>Fiyat ve randevu sürelerinizi yönetin.</p><br><a class="btn" href="/services/new">+ Hizmet Ekle</a></div><div class="card"><div class="tablewrap"><table class="table"><tr><th>Hizmet</th><th>Fiyat</th><th>Süre</th><th>Durum</th><th></th></tr>${rows.map(s=>`<tr><td><b>${esc(s.name)}</b></td><td>${money(s.price)}</td><td>${s.duration} dk</td><td><span class="badge ${s.status==='active'?'':'off'}">${s.status==='active'?'Aktif':'Pasif'}</span></td><td><div class="actions"><a class="btn light" href="/services/${s.id}/edit">Düzenle</a><form method="post" action="/services/${s.id}/delete">${csrfField(req)}<button class="btn danger" onclick="return confirm('Hizmet silinsin mi?')">Sil</button></form></div></td></tr>`).join('')}</table></div></div>`,'Hizmetler'))});
app.get('/services/new',requireLogin,(req,res)=>res.send(serviceForm(req,{},'/services','Yeni Hizmet')));
app.post('/services',requireLogin,(req,res)=>{const name=String(req.body.name||'').trim(),price=Number(req.body.price),duration=Number(req.body.duration);if(!name||!Number.isFinite(price)||price<0||!Number.isFinite(duration)||duration<5)return res.status(400).send(page(req,formError('Hizmet bilgileri geçersiz.'),'Hata'));db.prepare('INSERT INTO services(user_id,name,price,duration,status) VALUES(?,?,?,?,?)').run(req.session.userId,name,Math.round(price),Math.round(duration),req.body.status==='inactive'?'inactive':'active');res.redirect('/services')});
app.get('/services/:id/edit',requireLogin,(req,res)=>{const s=db.prepare('SELECT * FROM services WHERE id=? AND user_id=?').get(req.params.id,req.session.userId);if(!s)return res.status(404).send(page(req,'<div class="card"><h1>Hizmet bulunamadı</h1></div>','404'));res.send(serviceForm(req,s,`/services/${s.id}/edit`,'Hizmet Düzenle'))});
app.post('/services/:id/edit',requireLogin,(req,res)=>{db.prepare('UPDATE services SET name=?,price=?,duration=?,status=? WHERE id=? AND user_id=?').run(String(req.body.name||'').trim(),Math.round(Number(req.body.price)||0),Math.round(Number(req.body.duration)||30),req.body.status==='inactive'?'inactive':'active',req.params.id,req.session.userId);res.redirect('/services')});
app.post('/services/:id/delete',requireLogin,(req,res)=>{const used=db.prepare('SELECT COUNT(*) count FROM appointments WHERE service_id=? AND user_id=?').get(req.params.id,req.session.userId).count;if(used)return redirectError(res,'/services','Bu hizmetin randevuları var; hizmet silinemez.');db.prepare('DELETE FROM services WHERE id=? AND user_id=?').run(req.params.id,req.session.userId);res.redirect('/services')});

function getAppointmentFormData(uid) {
  return { customers: db.prepare('SELECT id,name,phone FROM customers WHERE user_id=? ORDER BY name').all(uid), staff: db.prepare("SELECT id,name FROM staff WHERE user_id=? AND status='active' ORDER BY name").all(uid), services: db.prepare("SELECT id,name,price,duration FROM services WHERE user_id=? AND status='active' ORDER BY name").all(uid) };
}
function appointmentForm(req, data, action, title) {
  const d = data.appointment || {};
  const { customers, staff, services } = data;
  return page(req, `<div class="hero"><h1>${title}</h1><p>Çakışan randevu ve kapalı saatler otomatik kontrol edilir.</p></div><div class="card"><form method="post" action="${action}">${csrfField(req)}<div class="formgrid"><div class="field"><label>Müşteri</label><select name="customer_id" required><option value="">Seçin</option>${customers.map(c=>`<option value="${c.id}" ${String(d.customer_id)===String(c.id)?'selected':''}>${esc(c.name)} — ${esc(c.phone)}</option>`).join('')}</select></div><div class="field"><label>Personel</label><select name="staff_id" required><option value="">Seçin</option>${staff.map(s=>`<option value="${s.id}" ${String(d.staff_id)===String(s.id)?'selected':''}>${esc(s.name)}</option>`).join('')}</select></div><div class="field"><label>Hizmet</label><select name="service_id" required>${services.map(s=>`<option value="${s.id}" ${String(d.service_id)===String(s.id)?'selected':''}>${esc(s.name)} — ${money(s.price)} / ${s.duration} dk</option>`).join('')}</select></div><div class="field"><label>Tarih</label><input name="appointment_date" type="date" required value="${esc(d.appointment_date || today())}"></div><div class="field"><label>Saat</label><input name="appointment_time" type="time" required value="${esc(d.appointment_time || '09:00')}"></div><div class="field"><label>Durum</label><select name="status"><option value="active" ${d.status!=='cancelled'?'selected':''}>Aktif</option><option value="cancelled" ${d.status==='cancelled'?'selected':''}>İptal</option></select></div><div class="field full"><label>Not</label><textarea name="note">${esc(d.note)}</textarea></div></div><br><div class="actions"><button class="btn">Kaydet</button><a class="btn light" href="/appointments">İptal</a></div></form></div>`, title);
}
function validateAppointment(uid, body, ignoreId = null) {
  const customer = db.prepare('SELECT id FROM customers WHERE id=? AND user_id=?').get(body.customer_id, uid);
  const staff = db.prepare("SELECT id FROM staff WHERE id=? AND user_id=? AND status='active'").get(body.staff_id, uid);
  const service = db.prepare("SELECT id,name,price,duration FROM services WHERE id=? AND user_id=? AND status='active'").get(body.service_id, uid);
  if (!customer || !staff || !service) return { error: 'Müşteri, personel veya hizmet seçimi geçersiz.' };
  if (!validDate(body.appointment_date) || !validTime(body.appointment_time)) return { error: 'Tarih veya saat geçersiz.' };
  const end = toMinutes(body.appointment_time) + service.duration;
  if (toMinutes(body.appointment_time) < 0 || end > 24 * 60) return { error: 'Randevu gece yarısını aşamaz.' };
  const existing = db.prepare("SELECT id,appointment_time,duration FROM appointments WHERE user_id=? AND staff_id=? AND appointment_date=? AND status='active' AND id != COALESCE(?,0)").all(uid, body.staff_id, body.appointment_date, ignoreId);
  if (existing.some(a => overlap(body.appointment_time, service.duration, a.appointment_time, a.duration))) return { error: `Personelin bu saatte başka bir randevusu var (${existing.find(a=>overlap(body.appointment_time,service.duration,a.appointment_time,a.duration)).appointment_time}).` };
  const blocks = db.prepare('SELECT start_time,end_time FROM blocked_times WHERE user_id=? AND (staff_id IS NULL OR staff_id=?) AND block_date=?').all(uid, body.staff_id, body.appointment_date);
  if (blocks.some(b => overlap(body.appointment_time, service.duration, b.start_time, toMinutes(b.end_time)-toMinutes(b.start_time)))) return { error: 'Seçilen saat kapalı.' };
  return { service };
}
app.get('/appointments',requireLogin,(req,res)=>{const date=validDate(req.query.date)?req.query.date:'';const status=req.query.status||'active';let sql=`SELECT a.*,c.name customer_name,c.phone customer_phone,s.name staff_name,v.name service_name FROM appointments a JOIN customers c ON c.id=a.customer_id JOIN staff s ON s.id=a.staff_id JOIN services v ON v.id=a.service_id WHERE a.user_id=?`;const params=[req.session.userId];if(date){sql+=' AND a.appointment_date=?';params.push(date)}if(status!=='all'){sql+=' AND a.status=?';params.push(status==='cancelled'?'cancelled':'active')}sql+=' ORDER BY a.appointment_date,a.appointment_time';const rows=db.prepare(sql).all(...params);res.send(page(req,`<div class="hero"><h1>Randevular</h1><p>Randevularınızı görüntüleyin ve yönetin.</p><br><a class="btn" href="/appointments/new">+ Yeni Randevu</a></div><div class="card"><form method="get" class="actions"><input type="date" name="date" value="${esc(date)}"><select name="status"><option value="active" ${status==='active'?'selected':''}>Aktif</option><option value="cancelled" ${status==='cancelled'?'selected':''}>İptal</option><option value="all" ${status==='all'?'selected':''}>Tümü</option></select><button class="btn">Filtrele</button><a class="btn light" href="/appointments">Temizle</a></form></div><div class="card">${rows.length?`<div class="tablewrap"><table class="table"><tr><th>Tarih</th><th>Saat</th><th>Müşteri</th><th>Hizmet</th><th>Personel</th><th>Tutar</th><th>Durum</th><th></th></tr>${rows.map(a=>`<tr><td>${esc(a.appointment_date)}</td><td><b>${esc(a.appointment_time)}</b></td><td>${esc(a.customer_name)}<br><span class="mini">${esc(a.customer_phone)}</span></td><td>${esc(a.service_name)}<br><span class="mini">${a.duration} dk</span></td><td>${esc(a.staff_name)}</td><td>${money(a.price)}</td><td><span class="badge ${a.status==='active'?'':'off'}">${a.status==='active'?'Aktif':'İptal'}</span></td><td><div class="actions"><a class="btn light" href="/appointments/${a.id}/edit">Düzenle</a>${a.status==='active'?`<form method="post" action="/appointments/${a.id}/cancel">${csrfField(req)}<button class="btn danger">İptal</button></form>`:''}</div></td></tr>`).join('')}</table></div>`:'<div class="empty">Randevu bulunamadı.</div>'}</div>`,'Randevular'))});
app.get('/appointments/new',requireLogin,(req,res)=>{const data=getAppointmentFormData(req.session.userId);if(!data.customers.length||!data.staff.length||!data.services.length)return res.send(page(req,`<div class="card"><h1>Randevu için önce kurulum gerekli</h1><p class="muted">En az bir müşteri, aktif personel ve aktif hizmet olmalı.</p><div class="actions"><a class="btn" href="/customers/new">Müşteri ekle</a><a class="btn" href="/staff/new">Personel ekle</a><a class="btn" href="/services/new">Hizmet ekle</a></div></div>`,'Kurulum'));res.send(appointmentForm(req,data,'/appointments','Yeni Randevu'))});
app.post('/appointments',requireLogin,(req,res)=>{const check=validateAppointment(req.session.userId,req.body);if(check.error)return res.status(400).send(page(req,formError(check.error)+'<a class="btn light" href="/appointments/new">Geri dön</a>','Randevu Hatası'));db.prepare('INSERT INTO appointments(user_id,customer_id,staff_id,service_id,appointment_date,appointment_time,price,duration,status,note) VALUES(?,?,?,?,?,?,?,?,?,?)').run(req.session.userId,req.body.customer_id,req.body.staff_id,req.body.service_id,req.body.appointment_date,req.body.appointment_time,check.service.price,check.service.duration,req.body.status==='cancelled'?'cancelled':'active',String(req.body.note||'').trim()||null);res.redirect('/appointments')});
app.get('/appointments/:id/edit',requireLogin,(req,res)=>{const a=db.prepare('SELECT * FROM appointments WHERE id=? AND user_id=?').get(req.params.id,req.session.userId);if(!a)return res.status(404).send(page(req,'<div class="card"><h1>Randevu bulunamadı</h1></div>','404'));res.send(appointmentForm(req,{...getAppointmentFormData(req.session.userId),appointment:a},`/appointments/${a.id}/edit`,'Randevu Düzenle'))});
app.post('/appointments/:id/edit',requireLogin,(req,res)=>{const check=validateAppointment(req.session.userId,req.body,req.params.id);if(check.error)return res.status(400).send(page(req,formError(check.error)+`<a class="btn light" href="/appointments/${req.params.id}/edit">Geri dön</a>`,'Randevu Hatası'));db.prepare('UPDATE appointments SET customer_id=?,staff_id=?,service_id=?,appointment_date=?,appointment_time=?,price=?,duration=?,status=?,note=? WHERE id=? AND user_id=?').run(req.body.customer_id,req.body.staff_id,req.body.service_id,req.body.appointment_date,req.body.appointment_time,check.service.price,check.service.duration,req.body.status==='cancelled'?'cancelled':'active',String(req.body.note||'').trim()||null,req.params.id,req.session.userId);res.redirect('/appointments')});
app.post('/appointments/:id/cancel',requireLogin,(req,res)=>{db.prepare("UPDATE appointments SET status='cancelled' WHERE id=? AND user_id=?").run(req.params.id,req.session.userId);res.redirect('/appointments')});

app.get('/blocked-times',requireLogin,(req,res)=>{const rows=db.prepare(`SELECT b.*,s.name staff_name FROM blocked_times b LEFT JOIN staff s ON s.id=b.staff_id WHERE b.user_id=? ORDER BY b.block_date,b.start_time`).all(req.session.userId);res.send(page(req,`<div class="hero"><h1>Kapalı Saatler</h1><p>Personel veya tüm işletme için randevu alınamayacak zamanları belirleyin.</p><br><a class="btn" href="/blocked-times/new">+ Saat Kapat</a></div><div class="card">${rows.length?`<div class="tablewrap"><table class="table"><tr><th>Tarih</th><th>Saat</th><th>Personel</th><th>Sebep</th><th></th></tr>${rows.map(b=>`<tr><td>${esc(b.block_date)}</td><td>${esc(b.start_time)} - ${esc(b.end_time)}</td><td>${esc(b.staff_name||'Tüm personel')}</td><td>${esc(b.reason||'-')}</td><td><form method="post" action="/blocked-times/${b.id}/delete">${csrfField(req)}<button class="btn danger">Sil</button></form></td></tr>`).join('')}</table></div>`:'<div class="empty">Kapalı saat yok.</div>'}</div>`,'Kapalı Saatler'))});
app.get('/blocked-times/new',requireLogin,(req,res)=>{const staff=db.prepare("SELECT id,name FROM staff WHERE user_id=? AND status='active' ORDER BY name").all(req.session.userId);res.send(page(req,`<div class="hero"><h1>Saat Kapat</h1><p>Randevu alınmasını istemediğiniz zamanı belirleyin.</p></div><div class="card"><form method="post" action="/blocked-times">${csrfField(req)}<div class="formgrid"><div class="field"><label>Personel</label><select name="staff_id"><option value="">Tüm personel</option>${staff.map(s=>`<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div><div class="field"><label>Tarih</label><input name="block_date" type="date" required value="${today()}"></div><div class="field"><label>Başlangıç</label><input name="start_time" type="time" required value="13:00"></div><div class="field"><label>Bitiş</label><input name="end_time" type="time" required value="14:00"></div><div class="field full"><label>Sebep</label><input name="reason" placeholder="Öğle arası, izin, toplantı..."></div></div><br><button class="btn">Kaydet</button></form></div>`,'Saat Kapat'))});
app.post('/blocked-times',requireLogin,(req,res)=>{if(!validDate(req.body.block_date)||!validTime(req.body.start_time)||!validTime(req.body.end_time)||toMinutes(req.body.end_time)<=toMinutes(req.body.start_time))return res.status(400).send(page(req,formError('Tarih veya saat aralığı geçersiz.'),'Hata'));if(req.body.staff_id&&!db.prepare("SELECT 1 FROM staff WHERE id=? AND user_id=? AND status='active'").get(req.body.staff_id,req.session.userId))return res.status(400).send(page(req,formError('Personel seçimi geçersiz.'),'Hata'));db.prepare('INSERT INTO blocked_times(user_id,staff_id,block_date,start_time,end_time,reason) VALUES(?,?,?,?,?,?)').run(req.session.userId,req.body.staff_id||null,req.body.block_date,req.body.start_time,req.body.end_time,String(req.body.reason||'').trim()||null);res.redirect('/blocked-times')});
app.post('/blocked-times/:id/delete',requireLogin,(req,res)=>{db.prepare('DELETE FROM blocked_times WHERE id=? AND user_id=?').run(req.params.id,req.session.userId);res.redirect('/blocked-times')});

app.get('/staff-calendar',requireLogin,(req,res)=>{const date=validDate(req.query.date)?req.query.date:today();const staff=db.prepare("SELECT id,name FROM staff WHERE user_id=? AND status='active' ORDER BY name").all(req.session.userId);const rows=db.prepare(`SELECT a.*,c.name customer_name,s.name staff_name,v.name service_name FROM appointments a JOIN customers c ON c.id=a.customer_id JOIN staff s ON s.id=a.staff_id JOIN services v ON v.id=a.service_id WHERE a.user_id=? AND a.appointment_date=? ORDER BY a.appointment_time`).all(req.session.userId,date);res.send(page(req,`<div class="hero"><h1>Günlük Takvim</h1><p>${esc(date)} — ${rows.filter(a=>a.status==='active').length} aktif randevu</p><br><div class="actions"><form class="actions"><input type="date" name="date" value="${esc(date)}"><button class="btn">Günü Aç</button></form><a class="btn light" href="/appointments/new">+ Randevu</a></div></div><div class="card"><div class="tablewrap"><table class="table"><tr><th>Saat</th><th>Personel</th><th>Müşteri</th><th>Hizmet</th><th>Süre</th><th>Durum</th></tr>${rows.length?rows.map(a=>`<tr><td><b>${esc(a.appointment_time)}</b></td><td>${esc(a.staff_name)}</td><td>${esc(a.customer_name)}</td><td>${esc(a.service_name)}</td><td>${a.duration} dk</td><td>${a.status==='active'?'<span class="badge">Aktif</span>':'<span class="badge off">İptal</span>'}</td></tr>`).join(''):'<tr><td colspan="6" class="empty">Bu gün randevu yok.</td></tr>'}</table></div></div><div class="card"><h3>Aktif Personel</h3><div class="actions">${staff.map(s=>`<span class="badge">${esc(s.name)}</span>`).join(' ')||'<span class="muted">Personel yok</span>'}</div></div>`,'Takvim'))});

app.get('/change-password',requireLogin,(req,res)=>res.send(page(req,`<div class="hero"><h1>Şifre Değiştir</h1><p>Hesap güvenliğinizi koruyun.</p></div><div class="card"><form method="post" action="/change-password">${csrfField(req)}<div class="formgrid"><div class="field"><label>Mevcut şifre</label><input name="current_password" type="password" required></div><div class="field"><label>Yeni şifre</label><input name="new_password" type="password" minlength="8" required></div><div class="field"><label>Yeni şifre tekrar</label><input name="confirm_password" type="password" minlength="8" required></div></div><br><button class="btn">Şifreyi Değiştir</button></form></div>`,'Şifre Değiştir')));
app.post('/change-password',requireLogin,(req,res)=>{const u=db.prepare('SELECT * FROM users WHERE id=?').get(req.session.userId);if(!bcrypt.compareSync(String(req.body.current_password||''),u.password))return res.status(400).send(page(req,formError('Mevcut şifre hatalı.')+'<a class="btn light" href="/change-password">Geri dön</a>','Hata'));const next=String(req.body.new_password||'');if(next.length<8||next!==String(req.body.confirm_password||''))return res.status(400).send(page(req,formError('Yeni şifre en az 8 karakter olmalı ve iki alan eşleşmelidir.')+'<a class="btn light" href="/change-password">Geri dön</a>','Hata'));db.prepare('UPDATE users SET password=? WHERE id=?').run(bcrypt.hashSync(next,12),req.session.userId);res.redirect('/dashboard')});

app.use((req,res)=>res.status(404).send(page(req,'<div class="card"><h1>404</h1><p>Sayfa bulunamadı.</p><a class="btn" href="/">Ana sayfa</a></div>','404')));
app.use((err,req,res,next)=>{console.error(err);res.status(500).send(page(req,'<div class="card"><h1>Sunucu hatası</h1><p>Beklenmeyen bir hata oluştu. Sunucunun terminalindeki ilk hata satırı teknik ayrıntıyı gösterir.</p><a class="btn" href="/">Ana sayfa</a></div>','Sunucu Hatası'))});

app.listen(PORT,()=>console.log(`MVP-01 çalışıyor: http://localhost:${PORT}`));
