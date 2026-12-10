const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
let mongoose = null;
try { mongoose = require('mongoose'); } catch { /* اختياري: غير مطلوب بعد الاعتماد على نسخ المتصفحات */ }
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 5e7 });

const ADMIN_USERS = [process.env.ADMIN_USER, 'mi', '1212'].filter(Boolean);
const ADMIN_PASSES = [process.env.ADMIN_PASS, 'mi1234', '5555'].filter(Boolean);

/* ===== الجلسات (Stateless) + التواقيع + كلمات المرور المشفّرة ===== */
// مهم: ضع BACKUP_SECRET في متغيرات البيئة في الاستضافة حتى تبقى الجلسات والنسخ الاحتياطية صالحة بعد نوم السيرفر
const SECRET = process.env.BACKUP_SECRET || process.env.ADMIN_PASS || 'change-me-mi-secret';
if (!process.env.BACKUP_SECRET) console.warn('تنبيه: BACKUP_SECRET غير مضبوط، يُستخدم مفتاح افتراضي. اضبطه في متغيرات البيئة.');
const BOOT = crypto.randomBytes(6).toString('hex');
let dbVersion = 0;
const b64u = b => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString();
const hmac = s => b64u(crypto.createHmac('sha256', SECRET).update(s).digest());
const safeEq = (a, b) => {
  a = Buffer.from(String(a)); b = Buffer.from(String(b));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
function signToken(p, days) {
  const body = b64u(JSON.stringify({ ...p, exp: Date.now() + days * 864e5 }));
  return body + '.' + hmac('tok:' + body);
}
function verifyToken(t) {
  if (typeof t !== 'string') return null;
  const [body, sig] = t.split('.');
  if (!body || !sig || !safeEq(sig, hmac('tok:' + body))) return null;
  try {
    const p = JSON.parse(unb64u(body));
    return p.exp > Date.now() ? p : null;
  } catch { return null; }
}
const restoreUserFromReq = req => { const p = verifyToken(req.headers['x-token']); return p && (p.r === 'user' || p.r === 'restore') ? p.u : null; };
const userFromReq = req => { const p = verifyToken(req.headers['x-token']); return p && p.r === 'user' ? p.u : null; };
const hashPw = pw => {
  const salt = crypto.randomBytes(16).toString('hex');
  return 'scrypt$' + salt + '$' + crypto.scryptSync(pw, salt, 32).toString('hex');
};
const checkPw = (stored, pw) => {
  if (!stored) return false;
  if (stored.startsWith('scrypt$')) {
    const [, salt, h] = stored.split('$');
    return safeEq(h, crypto.scryptSync(pw, salt, 32).toString('hex'));
  }
  return safeEq(stored, pw); // حسابات قديمة بكلمة مرور عادية، تتحول لمشفّرة عند أول دخول
};

// النسخة الاحتياطية قد تكون كبيرة (صور/فيديو)، لذلك لها حد أعلى. يجب أن يسبق المعالج العام.
app.use('/api/restore', express.json({ limit: '300mb' }));
app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// epoch: معرّف يُحفظ مع البيانات؛ إذا تغيّر يعني أن بيانات السيرفر ضاعت (مسح القرص) فتبدأ الاستعادة من المتصفحات
const emptyDB = () => ({ epoch: crypto.randomBytes(6).toString('hex'), users: [], posts: [], reels: [], stories: [], messages: [], notifications: [], chatThemes: [], chatSettings: {} });
let cacheDB = emptyDB();
let useMongo = false;

let StateModel = null;
if (mongoose) {
  const stateSchema = new mongoose.Schema({
    key: { type: String, unique: true },
    data: mongoose.Schema.Types.Mixed
  });
  StateModel = mongoose.model('MiState', stateSchema);
}

const DB_FILE = path.join(__dirname, 'database.json');
const loadLocal = () => {
  if (!fs.existsSync(DB_FILE)) return emptyDB();
  try { return { ...emptyDB(), ...JSON.parse(fs.readFileSync(DB_FILE, 'utf8')) }; }
  catch { return emptyDB(); }
};
const saveLocal = d => {
  try { fs.writeFileSync(DB_FILE, JSON.stringify(d, null, 2)); } catch {}
};

const loadDB = () => cacheDB;
const saveDB = d => {
  cacheDB = d;
  dbVersion++;
  saveLocal(d);
  if (useMongo) {
    StateModel.findOneAndUpdate(
      { key: 'main' },
      { $set: { data: d } },
      { upsert: true }
    ).catch(err => console.error('Mongo save error:', err.message));
  }
};

async function initStorage() {
  cacheDB = loadLocal();
  if (!process.env.MONGODB_URI || !mongoose) {
    console.warn('بدون قاعدة سحابية: التخزين المحلي + نسخ المتصفحات.');
    return;
  }
  await mongoose.connect(process.env.MONGODB_URI);
  useMongo = true;
  const doc = await StateModel.findOne({ key: 'main' });
  if (doc && doc.data) {
    cacheDB = { ...emptyDB(), ...doc.data };
  } else {
    await StateModel.findOneAndUpdate({ key: 'main' }, { $set: { data: cacheDB } }, { upsert: true });
  }
  console.log('تم الربط بـ MongoDB Atlas بنجاح');
}

const onlineUsers = new Map();
const now = () => new Date().toLocaleString('ar-EG', { hour12: true });
const norm = u => String(u || '').trim().toLowerCase();
const uid = () => Date.now().toString() + Math.floor(Math.random() * 900 + 100);
const USER_RE = /^[a-z0-9_.]{3,20}$/;
const URL_RE = /^https?:\/\/[^\s]{3,300}$/i;
const isReserved = u => u === 'mi' || u.startsWith('guest_') || ADMIN_USERS.map(norm).includes(u);
const viewerOf = req => { const p = verifyToken(req.headers['x-token']); return p && p.r === 'user' ? p.u : null; };
// المستخدم العام: بدون كلمة المرور، والمنشورات المحفوظة تظهر لصاحبها فقط
const pubUser = (u, viewer) => {
  const { password, savedPosts, closeFriends, ...x } = u;
  return u.username === viewer ? { ...x, savedPosts: savedPosts || [], closeFriends: closeFriends || [] } : x;
};
// المحتوى الخاص: منشورات وريلز وقصص الحسابات الخاصة تظهر لصاحبها ولمن يتابعه فقط
function visibleFilter(db, viewer) {
  const priv = new Set(db.users.filter(u => u.isPrivate).map(u => u.username));
  if (!priv.size) return () => true;
  const vu = viewer ? db.users.find(x => x.username === viewer) : null;
  const fol = new Set((vu && vu.following) || []);
  return it => !priv.has(it.username) || it.username === viewer || fol.has(it.username);
}
function purgeUser(db, t) {
  db.users = db.users.filter(x => x.username !== t);
  db.posts = db.posts.filter(x => x.username !== t);
  db.reels = db.reels.filter(x => x.username !== t);
  db.stories = db.stories.filter(x => x.username !== t);
  db.messages = db.messages.filter(m => m.from !== t && m.to !== t);
  db.notifications = db.notifications.filter(n => n.to !== t && n.from !== t);
  const rm = a => (Array.isArray(a) ? a.filter(x => x !== t) : a);
  db.users.forEach(x => { x.followers = rm(x.followers); x.following = rm(x.following); x.followRequests = rm(x.followRequests); x.blocked = rm(x.blocked); x.closeFriends = rm(x.closeFriends); });
  [...db.posts, ...db.reels].forEach(it => { it.likes = rm(it.likes); it.comments = (it.comments || []).filter(c => c.username !== t); });
}

    function requireAdmin(req, res, next) {
  const p = verifyToken(req.headers['x-admin-token']);
  if (!p || p.r !== 'admin') return res.status(403).json({ error: 'غير مصرح' });
  next();
}

app.post('/api/register', (req, res) => {
  const { name, password, avatar } = req.body;
  const username = norm(req.body.username);
  if (!name || !username || !password) return res.status(400).json({ error: 'جميع الحقول مطلوبة' });
  if (username === 'mi' || username.startsWith('guest_') || ADMIN_USERS.map(norm).includes(username))
    return res.status(400).json({ error: 'اسم المستخدم محجوز' });

  const db = loadDB();
  if (db.users.find(u => u.username === username)) return res.status(400).json({ error: 'اسم المستخدم مستخدم بالفعل' });

  const newUser = {
    name: String(name).trim(), username, password: hashPw(String(password)), avatar: avatar || '', bio: '', createdTs: Date.now(),
    isPrivate: false, frozen: false, links: [], savedPosts: [], closeFriends: [], followers: [], following: [], followRequests: [], blocked: [],
    createdAt: now(), lastSeen: now()
  };
  db.users.push(newUser);
  saveDB(db);
  io.emit('admin:refresh');
  const { password: _, ...safe } = newUser;
  res.json({ user: safe });
});

app.post('/api/login', (req, res) => {
  const rawUser = String(req.body.username || '').trim();
  const username = norm(rawUser);
  const password = String(req.body.password || '');

  if (ADMIN_USERS.includes(rawUser) && ADMIN_PASSES.includes(password)) {
    return res.json({ isAdmin: true, adminToken: signToken({ r: 'admin' }, 30) });
  }

  const db = loadDB();
  const user = db.users.find(u => u.username === username && checkPw(u.password, password));
  if (!user) return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
  if (user.frozen) return res.status(403).json({ error: 'تم تجميد هذا الحساب من قبل الإدارة' });

  if (!user.password.startsWith('scrypt$')) user.password = hashPw(password);
  user.lastSeen = now();
  saveDB(db);
  io.emit('admin:refresh');
  const { password: _, ...safe } = user;
  res.json({ user: safe, token: signToken({ r: 'user', u: user.username }, 365), rtoken: signToken({ r: 'restore', u: user.username }, 365) });
});

/* ===== الاستعادة التلقائية من متصفحات المستخدمين ===== */
app.get('/api/boot', (req, res) => res.json({ boot: BOOT, epoch: loadDB().epoch }));

app.post('/api/session', (req, res) => {
  const p = verifyToken(req.body.token);
  if (!p || p.r !== 'user') return res.status(401).json({ error: 'انتهت الجلسة، سجّل الدخول من جديد' });
  const db = loadDB();
  const user = db.users.find(x => x.username === p.u);
  if (!user || !user.password) return res.status(404).json({ error: 'هذا الحساب غير موجود' });
  if (user.frozen) return res.status(403).json({ error: 'تم تجميد هذا الحساب من قبل الإدارة' });
  user.lastSeen = now();
  saveDB(db);
  const { password, ...safe } = user;
  res.json({ user: safe, rtoken: signToken({ r: 'restore', u: user.username }, 365) });
});

// نسخة موقّعة من السيرفر: حسابك الكامل + العام (منشورات/ريلز/قصص/مستخدمون) + محادثاتك وإشعاراتك فقط
app.get('/api/backup', (req, res) => {
  const u = userFromReq(req);
  if (!u) return res.status(401).json({ error: 'غير مصرح' });
  const db = loadDB();
  const v = BOOT + ':' + dbVersion;
  const owner = db.users.find(x => x.username === u);
  if (!owner || !owner.password) return res.json({ epoch: db.epoch, missing: true });
  if (req.query.v === v) return res.json({ epoch: db.epoch, unchanged: true });
  const vis = visibleFilter(db, u);
  const data = {
    epoch: db.epoch, ts: Date.now(), owner: u, user: owner,
    users: db.users.filter(x => x.username !== u).map(x => pubUser(x, u)),
    posts: db.posts.filter(vis), reels: db.reels.filter(vis), stories: [], chatThemes: db.chatThemes || [],
    chatSettings: Object.fromEntries(Object.entries(db.chatSettings || {}).filter(([k]) => k.split('|').includes(u))),
    messages: db.messages.filter(m => (m.from === u || m.to === u) && !(m.expiresAt && m.expiresAt <= Date.now())).map(m => cleanMsg(m)),
    notifications: db.notifications.filter(n => n.to === u || n.to === 'ALL')
  };
  const payload = JSON.stringify(data);
  res.json({ epoch: db.epoch, v, payload, sig: hmac('bk:' + payload) });
});

// دمج فقط (لا يستبدل ولا يحذف). يعمل فقط إذا كانت النسخة من "جيل" بيانات مختلف عن الحالي (يعني السيرفر فقد بياناته)
app.post('/api/restore', (req, res) => {
  const u = restoreUserFromReq(req);
  if (!u) return res.status(401).json({ error: 'غير مصرح' });
  const { payload, sig } = req.body || {};
  if (typeof payload !== 'string' || !safeEq(sig || '', hmac('bk:' + payload))) return res.status(400).json({ error: 'نسخة غير صالحة' });
  let s;
  try { s = JSON.parse(payload); } catch { return res.status(400).json({ error: 'نسخة تالفة' }); }
  if (s.owner !== u) return res.status(403).json({ error: 'غير مصرح' });
  const db = loadDB();
  if (s.epoch === db.epoch) return res.json({ ok: true, skipped: true });

  const add = { users: 0, posts: 0, reels: 0, stories: 0, messages: 0, notifications: 0, chatThemes: 0 };
  db.chatThemes = db.chatThemes || [];

  // حساب صاحب النسخة (بكلمة مروره المشفّرة): يُستعاد إذا غاب، أو كان مجرد هيكل، أو سبقه مُنتحل سجّل نفس الاسم لاحقاً
  const rec = s.user;
  if (rec && rec.username === u && rec.password) {
    const i = db.users.findIndex(x => x.username === u);
    if (i === -1) { db.users.push(rec); add.users++; }
    else if (!db.users[i].password || (db.users[i].createdTs || 0) > (rec.createdTs || 0)) { db.users[i] = rec; add.users++; }
  }
  // بقية المستخدمين: هياكل بلا كلمة مرور، تكتمل عندما يفتح كل مستخدم موقعه
  (Array.isArray(s.users) ? s.users : []).forEach(st => {
    if (!st || !st.username || db.users.some(x => x.username === st.username)) return;
    db.users.push({ ...st, password: '' }); add.users++;
  });

        const dayMs = 24 * 60 * 60 * 1000;
  const mergeItems = (key, ok) => {
    const idx = new Map(db[key].map(x => [x.id, x]));
    (Array.isArray(s[key]) ? s[key] : []).forEach(it => {
      if (!it || !it.id || !ok(it)) return;
      const ex = idx.get(it.id);
      if (!ex) { const n = { ...it, _r: BOOT }; db[key].push(n); idx.set(it.id, n); add[key]++; return; }
      // عنصر استُعيد في هذه الجلسة من متصفح آخر: ندمج الإعجابات والتعليقات
      if (ex._r !== BOOT || (key !== 'posts' && key !== 'reels')) return;
      ex.likes = [...new Set([...(ex.likes || []), ...(it.likes || [])])];
      const k = c => `${c.username}|${c.time}|${c.text}`;
      const seen = new Set((ex.comments || []).map(k));
      (it.comments || []).forEach(c => { if (!seen.has(k(c))) { (ex.comments = ex.comments || []).push(c); seen.add(k(c)); } });
    });
  };
  mergeItems('posts', () => true);
  mergeItems('reels', () => true);
  mergeItems('stories', x => Date.now() - (x.timestamp || 0) < dayMs);
  mergeItems('messages', m => (m.from === u || m.to === u) && !(m.expiresAt && m.expiresAt <= Date.now()));
  db.chatSettings = db.chatSettings || {};
  Object.entries(s.chatSettings || {}).forEach(([k, v]) => { if (k.split('|').includes(u) && !db.chatSettings[k]) db.chatSettings[k] = v; });
  mergeItems('notifications', n => n.to === u || n.to === 'ALL');
  mergeItems('chatThemes', () => true);

  const desc = (a, b) => Number(b.id) - Number(a.id);
  db.posts.sort(desc); db.reels.sort(desc); db.stories.sort(desc); db.notifications.sort(desc);
  db.messages.sort((a, b) => Number(a.id) - Number(b.id));

  saveDB(db);
  io.emit('admin:refresh');
  res.json({ ok: true, added: add });
});

app.get('/api/users', (req, res) => {
  const viewer = viewerOf(req);
  res.json(loadDB().users.map(u => pubUser(u, viewer)));
});

// تعديل الملف الشخصي (الاسم، النبذة، الصورة، الحساب الخاص، الروابط) لصاحب الحساب فقط
app.put('/api/users/:username', (req, res) => {
  const target = norm(req.params.username);
  if (userFromReq(req) !== target) return res.status(403).json({ error: 'غير مصرح' });
  const db = loadDB();
  const u = db.users.find(x => x.username === target);
  if (!u) return res.status(404).json({ error: 'غير موجود' });
  const b = req.body || {};
  if (b.name !== undefined) {
    const n = String(b.name).trim().slice(0, 40);
    if (!n) return res.status(400).json({ error: 'الاسم مطلوب' });
    u.name = n;
  }
  if (b.bio !== undefined) u.bio = String(b.bio).slice(0, 200);
  if (b.avatar !== undefined) u.avatar = String(b.avatar);
  if (b.isPrivate !== undefined) u.isPrivate = !!b.isPrivate;
  if (b.closeFriends !== undefined) {
    if (!Array.isArray(b.closeFriends) || b.closeFriends.length > 300) return res.status(400).json({ error: 'قائمة غير صالحة' });
    const valid = new Set(db.users.map(x => x.username));
    u.closeFriends = [...new Set(b.closeFriends.map(norm))].filter(x => valid.has(x) && x !== target);
  }
  if (b.links !== undefined) {
    if (!Array.isArray(b.links) || b.links.length > 5) return res.status(400).json({ error: 'الحد الأقصى 5 روابط' });
    const links = [];
    for (const l of b.links) {
      const title = String((l && l.title) || '').trim().slice(0, 30);
      let url = String((l && l.url) || '').trim();
      if (!/^https?:\/\//i.test(url) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(url) && !/^(javascript|data|vbscript|file|blob):/i.test(url)) url = 'https://' + url;
      if (!title || !URL_RE.test(url)) return res.status(400).json({ error: 'رابط غير صالح' });
      links.push({ title, url });
    }
    u.links = links;
  }
  if (b.name !== undefined || b.avatar !== undefined) {
    [...db.posts, ...db.reels, ...db.stories].forEach(it => { if (it.username === target) { it.name = u.name; it.avatar = u.avatar; } });
  }
  saveDB(db);
  io.emit('admin:refresh');
  res.json(pubUser(u, target));
});

// تغيير اسم المستخدم: يحدّث كل المراجع (منشورات، ريلز، قصص، رسائل، متابعات...) ويعيد مفتاح دخول جديداً
app.post('/api/users/:username/rename', (req, res) => {
  const old = norm(req.params.username), nu = norm(req.body.newUsername);
  if (userFromReq(req) !== old) return res.status(403).json({ error: 'غير مصرح' });
  if (!USER_RE.test(nu)) return res.status(400).json({ error: 'اسم المستخدم: 3-20 حرفاً إنجليزياً أو أرقاماً أو _ أو .' });
  if (isReserved(nu)) return res.status(400).json({ error: 'اسم المستخدم محجوز' });
  const db = loadDB();
  const u = db.users.find(x => x.username === old);
  if (!u) return res.status(404).json({ error: 'غير موجود' });
  if (nu !== old) {
    if (db.users.some(x => x.username === nu)) return res.status(400).json({ error: 'اسم المستخدم مستخدم بالفعل' });
    const sw = x => (x === old ? nu : x);
    const swArr = a => (Array.isArray(a) ? a.map(sw) : a);
    db.users.forEach(x => {
      ['followers', 'following', 'followRequests', 'blocked', 'closeFriends'].forEach(k => { if (Array.isArray(x[k])) x[k] = swArr(x[k]); });
    });
    u.username = nu;
    [...db.posts, ...db.reels].forEach(it => {
      if (it.username === old) it.username = nu;
      if (Array.isArray(it.likes)) it.likes = swArr(it.likes);
      (it.comments || []).forEach(c => { if (c.username === old) c.username = nu; });
    });
    db.stories.forEach(st => { if (st.username === old) st.username = nu; if (Array.isArray(st.viewers)) st.viewers = swArr(st.viewers); });
    db.messages.forEach(m => {
      m.from = sw(m.from); m.to = sw(m.to);
      if (m.sharedPost && m.sharedPost.username === old) m.sharedPost.username = nu;
    });
    db.notifications.forEach(n => { n.to = sw(n.to); n.from = sw(n.from); });
    if (onlineUsers.has(old)) { onlineUsers.set(nu, onlineUsers.get(old)); onlineUsers.delete(old); }
    saveDB(db);
    io.emit('admin:refresh');
  }
  res.json({ user: pubUser(u, nu), token: signToken({ r: 'user', u: nu }, 365), rtoken: signToken({ r: 'restore', u: nu }, 365) });
});

                            app.post('/api/password', (req, res) => {
  const me = userFromReq(req);
  if (!me) return res.status(401).json({ error: 'غير مصرح' });
  const { oldPassword, newPassword } = req.body || {};
  if (!newPassword || String(newPassword).length < 4) return res.status(400).json({ error: 'كلمة المرور الجديدة قصيرة جداً' });
  const db = loadDB();
  const u = db.users.find(x => x.username === me);
  if (!u || !checkPw(u.password, String(oldPassword || ''))) return res.status(400).json({ error: 'كلمة المرور الحالية غير صحيحة' });
  u.password = hashPw(String(newPassword));
  saveDB(db);
  res.json({ ok: true });
});

app.post('/api/account/delete', (req, res) => {
  const me = userFromReq(req);
  if (!me) return res.status(401).json({ error: 'غير مصرح' });
  const db = loadDB();
  const u = db.users.find(x => x.username === me);
  if (!u || !checkPw(u.password, String((req.body || {}).password || ''))) return res.status(400).json({ error: 'كلمة المرور غير صحيحة' });
  purgeUser(db, me);
  saveDB(db);
  io.emit('admin:refresh');
  res.json({ ok: true });
});

// مفتاح "حفظ بيانات الدخول" عند تسجيل الخروج
app.post('/api/quick-token', (req, res) => {
  const me = userFromReq(req);
  if (!me) return res.status(401).json({ error: 'غير مصرح' });
  res.json({ quickToken: signToken({ r: 'user', u: me }, 365) });
});

app.post('/api/follow', (req, res) => {
  const from = norm(req.body.from), to = norm(req.body.to);
  if (userFromReq(req) !== from) return res.status(403).json({ error: 'غير مصرح' });
  const db = loadDB();
  const s = db.users.find(u => u.username === from), t = db.users.find(u => u.username === to);
  if (!s || !t) return res.status(404).json({ error: 'غير موجود' });

  if (s.following.includes(to)) {
    s.following = s.following.filter(x => x !== to);
    t.followers = t.followers.filter(x => x !== from);
  } else if (t.isPrivate) {
    if (t.followRequests.includes(from)) {
      t.followRequests = t.followRequests.filter(x => x !== from);
    } else {
      t.followRequests.push(from);
      db.notifications.unshift({ id: Date.now().toString(), to, from, text: 'أرسل لك طلب متابعة', time: now(), read: false });
      io.emit('notification:new', { to });
    }
  } else {
    s.following.push(to);
    t.followers.push(from);
    db.notifications.unshift({ id: Date.now().toString(), to, from, text: 'بدأ بمتابعتك', time: now(), read: false });
    io.emit('notification:new', { to });
  }
  saveDB(db);
  res.json({ ok: true });
});

app.post('/api/follow/respond', (req, res) => {
  const to = userFromReq(req);
  if (!to) return res.status(401).json({ error: 'غير مصرح' });
  const from = norm(req.body.from);
  const db = loadDB();
  const t = db.users.find(u => u.username === to), s = db.users.find(u => u.username === from);
  if (!t || !s) return res.status(404).json({ error: 'غير موجود' });
  t.followRequests = (t.followRequests || []).filter(x => x !== from);
  if (req.body.accept && !s.following.includes(to)) {
    s.following.push(to);
    t.followers.push(from);
    db.notifications.unshift({ id: Date.now().toString(), to: from, from: to, text: 'قبل طلب متابعتك', time: now(), read: false });
    io.emit('notification:new', { to: from });
  }
  saveDB(db);
  res.json({ ok: true });
});

app.post('/api/block', (req, res) => {
  const username = norm(req.body.username), target = norm(req.body.target);
  const db = loadDB();
  const u = db.users.find(x => x.username === username);
  if (u && !u.blocked.includes(target)) { u.blocked.push(target); saveDB(db); }
  res.json({ ok: true });
});

app.post('/api/unblock', (req, res) => {
  const username = norm(req.body.username), target = norm(req.body.target);
  const db = loadDB();
  const u = db.users.find(x => x.username === username);
  if (u) { u.blocked = u.blocked.filter(x => x !== target); saveDB(db); }
  res.json({ ok: true });
});

const storyView = (s, viewer) => {
  const o = { ...s };
  const st = s.sticker;
  if (st && st.type === 'poll') {
    const votes = st.votes || {};
    const counts = [0, 0];
    Object.values(votes).forEach(v => { if (counts[v] !== undefined) counts[v]++; });
    o.sticker = { type: 'poll', q: st.q, options: st.options, counts, myVote: viewer && votes[viewer] !== undefined ? votes[viewer] : null };
    if (viewer === s.username) o.sticker.votes = votes;
  } else if (st && st.type === 'question') {
    const answers = st.answers || [];
    o.sticker = { type: 'question', q: st.q, answersCount: answers.length, answered: !!(viewer && answers.some(a => a.username === viewer)) };
    if (viewer === s.username) o.sticker.answers = answers;
  }
  return o;
};
const storyVisible = (db, viewer) => {
  const base = visibleFilter(db, viewer);
  return s => {
    if (!base(s)) return false;
    if (!s.closeOnly || s.username === viewer) return true;
    const owner = db.users.find(x => x.username === s.username);
    return !!(viewer && owner && (owner.closeFriends || []).includes(viewer));
  };
};

app.get('/api/stories', (req, res) => {
  const db = loadDB();
  const dayMs = 24 * 60 * 60 * 1000;
  const before = db.stories.length;
  db.stories = db.stories.filter(x => Date.now() - (x.timestamp || 0) < dayMs);
  if (db.stories.length !== before) saveDB(db);
  const viewer = viewerOf(req);
  res.json(db.stories.filter(storyVisible(db, viewer)).map(x => storyView(x, viewer)));
});

        app.post('/api/stories', (req, res) => {
  const me = userFromReq(req);
  if (!me) return res.status(401).json({ error: 'سجّل الدخول لنشر قصة' });
  const db = loadDB();
  const u = db.users.find(x => x.username === me);
  if (!u) return res.status(404).json({ error: 'الحساب غير موجود' });
  const b = req.body || {};
  if (typeof b.image !== 'string' || !b.image.startsWith('data:image/')) return res.status(400).json({ error: 'اختر صورة للقصة' });
  let sticker = null;
  const bs = b.sticker;
  if (bs && bs.type === 'poll') {
    const q = String(bs.q || '').trim().slice(0, 80);
    const o = (Array.isArray(bs.options) ? bs.options : []).slice(0, 2).map(x => String(x || '').trim().slice(0, 30));
    if (!q || o.length < 2 || o.some(x => !x)) return res.status(400).json({ error: 'اكتب سؤال الاستطلاع وخيارين' });
    sticker = { type: 'poll', q, options: o, votes: {} };
  } else if (bs && bs.type === 'question') {
    const q = String(bs.q || '').trim().slice(0, 80);
    if (!q) return res.status(400).json({ error: 'اكتب نص السؤال' });
    sticker = { type: 'question', q, answers: [] };
  }
  const story = { id: uid(), username: me, name: u.name, avatar: u.avatar, image: b.image, viewers: [], timestamp: Date.now(), closeOnly: !!b.closeOnly, sticker };
  db.stories.unshift(story);
  saveDB(db);
  io.emit('stories:updated');
  res.json(storyView(story, me));
});

app.post('/api/stories/:id/view', (req, res) => {
  const viewer = userFromReq(req);
  const db = loadDB();
  const st = db.stories.find(x => x.id === req.params.id);
  if (st && viewer && viewer !== st.username && !st.viewers.includes(viewer)) { st.viewers.push(viewer); saveDB(db); }
  res.json({ ok: true });
});

app.post('/api/stories/:id/vote', (req, res) => {
  const me = userFromReq(req);
  if (!me) return res.status(401).json({ error: 'سجّل الدخول للتصويت' });
  const db = loadDB();
  const st = db.stories.find(x => x.id === req.params.id);
  if (!st || !st.sticker || st.sticker.type !== 'poll') return res.status(404).json({ error: 'الاستطلاع غير موجود' });
  if (!storyVisible(db, me)(st)) return res.status(403).json({ error: 'غير مصرح' });
  if (st.username === me) return res.status(400).json({ error: 'لا يمكنك التصويت في استطلاعك' });
  const opt = Number(req.body.option);
  if (![0, 1].includes(opt)) return res.status(400).json({ error: 'خيار غير صالح' });
  st.sticker.votes = st.sticker.votes || {};
  if (st.sticker.votes[me] === undefined) st.sticker.votes[me] = opt;
  saveDB(db);
  res.json(storyView(st, me));
});

app.post('/api/stories/:id/answer', (req, res) => {
  const me = userFromReq(req);
  if (!me) return res.status(401).json({ error: 'سجّل الدخول للإجابة' });
  const db = loadDB();
  const st = db.stories.find(x => x.id === req.params.id);
  if (!st || !st.sticker || st.sticker.type !== 'question') return res.status(404).json({ error: 'السؤال غير موجود' });
  if (!storyVisible(db, me)(st)) return res.status(403).json({ error: 'غير مصرح' });
  if (st.username === me) return res.status(400).json({ error: 'لا يمكنك الإجابة على سؤالك' });
  const text = String(req.body.text || '').trim().slice(0, 200);
  if (!text) return res.status(400).json({ error: 'اكتب إجابتك' });
  st.sticker.answers = st.sticker.answers || [];
  if (st.sticker.answers.some(a => a.username === me)) return res.status(400).json({ error: 'أجبت على هذا السؤال من قبل' });
  st.sticker.answers.push({ username: me, text, time: now() });
  db.notifications.unshift({ id: uid(), to: st.username, from: me, text: 'أجاب على سؤالك في القصة', time: now(), read: false });
  saveDB(db);
  io.emit('notification:new', { to: st.username });
  res.json(storyView(st, me));
});

app.get('/api/posts', (req, res) => { const db = loadDB(); res.json(db.posts.filter(visibleFilter(db, viewerOf(req)))); });
app.post('/api/posts', (req, res) => {
  const db = loadDB();
  const p = { id: Date.now().toString(), ...req.body, username: norm(req.body.username), likes: [], comments: [], createdAt: now() };
  db.posts.unshift(p);
  saveDB(db);
  res.json(p);
});
app.delete('/api/posts/:id', (req, res) => {
  const db = loadDB();
  db.posts = db.posts.filter(x => !(x.id === req.params.id && x.username === norm(req.body.username)));
  saveDB(db);
  res.json({ ok: true });
});
app.post('/api/posts/:id/like', (req, res) => {
  const db = loadDB();
  const p = db.posts.find(x => x.id === req.params.id);
  const u = norm(req.body.username);
  if (p && u) {
    p.likes = p.likes || [];
    if (p.likes.includes(u)) p.likes = p.likes.filter(x => x !== u);
    else {
      p.likes.push(u);
      if (p.username !== u) {
        db.notifications.unshift({ id: Date.now().toString(), to: p.username, from: u, text: 'أعجب بمنشورك', time: now(), read: false });
        io.emit('notification:new', { to: p.username });
      }
    }
    saveDB(db);
  }
  res.json({ ok: true, likes: p ? p.likes : [] });
});
app.post('/api/posts/:id/save', (req, res) => {
  const me = userFromReq(req);
  if (!me) return res.status(401).json({ error: 'غير مصرح' });
  const db = loadDB();
  const u = db.users.find(x => x.username === me);
  if (!u) return res.status(404).json({ error: 'غير موجود' });
  const id = req.params.id;
  u.savedPosts = Array.isArray(u.savedPosts) ? u.savedPosts : [];
  u.savedPosts = u.savedPosts.includes(id) ? u.savedPosts.filter(x => x !== id) : [...u.savedPosts, id];
  saveDB(db);
  res.json({ ok: true, savedPosts: u.savedPosts });
});
app.post('/api/posts/:id/comment', (req, res) => {
  const db = loadDB();
  const p = db.posts.find(x => x.id === req.params.id);
  const u = norm(req.body.username);
  if (p && u) {
    p.comments = p.comments || [];
    p.comments.push({ username: u, text: req.body.text, time: now() });
    if (p.username !== u) {
      db.notifications.unshift({ id: Date.now().toString(), to: p.username, from: u, text: `علق على منشورك: ${req.body.text}`, time: now(), read: false });
      io.emit('notification:new', { to: p.username });
    }
    saveDB(db);
  }
  res.json({ ok: true });
});

    app.get('/api/reels', (req, res) => { const db = loadDB(); res.json(db.reels.filter(visibleFilter(db, viewerOf(req)))); });
app.delete('/api/reels/:id', (req, res) => {
  const db = loadDB();
  db.reels = db.reels.filter(x => !(x.id === req.params.id && x.username === norm(req.body.username)));
  saveDB(db);
  res.json({ ok: true });
});
app.post('/api/reels', (req, res) => {
  const db = loadDB();
  const r = { id: Date.now().toString(), ...req.body, username: norm(req.body.username), likes: [], comments: [], createdAt: now() };
  db.reels.unshift(r);
  saveDB(db);
  res.json(r);
});
app.post('/api/reels/:id/like', (req, res) => {
  const db = loadDB();
  const r = db.reels.find(x => x.id === req.params.id);
  const u = norm(req.body.username);
  if (r && u) {
    r.likes = r.likes || [];
    r.likes = r.likes.includes(u) ? r.likes.filter(x => x !== u) : [...r.likes, u];
    saveDB(db);
  }
  res.json({ ok: true, likes: r ? r.likes : [] });
});
app.post('/api/reels/:id/comment', (req, res) => {
  const db = loadDB();
  const r = db.reels.find(x => x.id === req.params.id);
  if (r) {
    r.comments = r.comments || [];
    r.comments.push({ username: norm(req.body.username), text: req.body.text, time: now() });
    saveDB(db);
  }
  res.json({ ok: true });
});

const pairKey = (a, b) => [a, b].sort().join('|');
// الرسائل التي تُعرض مرة واحدة لا تخرج وسائطها إلا عبر /open لمرة واحدة
function cleanMsg(m) {
  if (!m.viewOnce) return m;
  const { imageUrl, audioUrl, ...rest } = m;
  return { ...rest, hasMedia: !!(imageUrl || audioUrl) };
}
function purgeExpired(db) {
  const t = Date.now(), n = db.messages.length;
  db.messages = db.messages.filter(m => !(m.expiresAt && m.expiresAt <= t));
  return db.messages.length !== n;
}
const emitTo = (u, ev, payload) => {
  const sid = onlineUsers.get(norm(u));
  if (sid) io.to(sid).emit(ev, payload);
  return !!sid;
};

app.get('/api/conversations/:username', (req, res) => {
  const me = norm(req.params.username);
  if (userFromReq(req) !== me) return res.status(403).json({ error: 'غير مصرح' });
  const db = loadDB();
  if (purgeExpired(db)) saveDB(db);
  const set = new Set();
  db.messages.forEach(m => { if (m.from === me) set.add(m.to); if (m.to === me) set.add(m.from); });
  const list = Array.from(set).map(p => {
    const msgs = db.messages.filter(m => (m.from === me && m.to === p) || (m.from === p && m.to === me));
    const last = msgs[msgs.length - 1];
    const preview = !last ? '' : last.deleted ? 'رسالة محذوفة'
      : last.viewOnce ? (last.mediaType === 'audio' ? 'صوتية لمرة واحدة' : 'صورة لمرة واحدة')
      : last.audioUrl ? 'رسالة صوتية' : last.sharedPost ? 'منشور مشارك' : (last.text || 'صورة');
    if (p === 'mi') return { username: 'mi', name: 'Mi (الإدارة)', avatar: '', online: true, lastMessage: preview };
    const u = db.users.find(x => x.username === p);
    if (!u) return null;
    return { username: u.username, name: u.name, avatar: u.avatar, online: onlineUsers.has(u.username), lastSeen: u.lastSeen, lastMessage: preview };
  }).filter(Boolean);
  res.json(list);
});

app.get('/api/messages/:u1/:u2', (req, res) => {
  const u1 = norm(req.params.u1), u2 = norm(req.params.u2);
  if (userFromReq(req) !== u1) return res.status(403).json({ error: 'غير مصرح' });
  const db = loadDB();
  if (purgeExpired(db)) saveDB(db);
  const messages = db.messages.filter(m => (m.from === u1 && m.to === u2) || (m.from === u2 && m.to === u1)).map(cleanMsg);
  const peer = db.users.find(u => u.username === u2);
  const ttl = ((db.chatSettings || {})[pairKey(u1, u2)] || {}).ttl || 0;
  res.json({ messages, ttl, peerOnline: u2 === 'mi' ? true : onlineUsers.has(u2), peerLastSeen: peer ? peer.lastSeen : 'متاح' });
});

app.post('/api/messages', (req, res) => {
  const from = norm(req.body.from), to = norm(req.body.to);
  if (userFromReq(req) !== from) return res.status(403).json({ error: 'سجّل الدخول لإرسال الرسائل' });
  const db = loadDB();
  const target = db.users.find(x => x.username === to);
  if (to !== 'mi' && (!target || !target.password)) return res.status(404).json({ error: 'المستخدم غير موجود' });
  if (target && (target.blocked || []).includes(from)) return res.status(403).json({ error: 'لا يمكنك مراسلة هذا الحساب' });
  const imageUrl = typeof req.body.imageUrl === 'string' && req.body.imageUrl.startsWith('data:image/') ? req.body.imageUrl : '';
  const audioUrl = typeof req.body.audioUrl === 'string' && req.body.audioUrl.startsWith('data:audio/') ? req.body.audioUrl : '';
  const sp = req.body.sharedPost;
  const sharedPost = sp && typeof sp === 'object'
    ? { id: String(sp.id || ''), username: String(sp.username || ''), caption: String(sp.caption || '').slice(0, 500), image: typeof sp.image === 'string' ? sp.image : '' } : null;
  const ttl = ((db.chatSettings || {})[pairKey(from, to)] || {}).ttl || 0;
  const msg = {
    id: uid(), from, to,
    text: String(req.body.text || '').slice(0, 2000),
    imageUrl, audioUrl, sharedPost,
    viewOnce: !!req.body.viewOnce && !!(imageUrl || audioUrl),
    viewed: false,
    mediaType: audioUrl ? 'audio' : imageUrl ? 'image' : '',
    edited: false, deleted: false, time: now(),
    expiresAt: ttl ? Date.now() + ttl * 1000 : 0
  };
  db.messages.push(msg);
  saveDB(db);
  const pub = cleanMsg(msg);
  emitTo(to, 'message:new', pub);
  emitTo(from, 'message:new', pub);
  res.json(pub);
});

app.post('/api/messages/:id/open', (req, res) => {
  const me = userFromReq(req);
  if (!me) return res.status(401).json({ error: 'غير مصرح' });
  const db = loadDB();
  const msg = db.messages.find(m => m.id === req.params.id);
  if (!msg || !msg.viewOnce || msg.to !== me) return res.status(404).json({ error: 'الرسالة غير موجودة' });
  if (msg.viewed || (!msg.imageUrl && !msg.audioUrl)) return res.status(410).json({ error: 'تم فتح هذه الرسالة من قبل' });
  const media = { imageUrl: msg.imageUrl, audioUrl: msg.audioUrl };
  msg.viewed = true; msg.viewedAt = now(); msg.imageUrl = ''; msg.audioUrl = '';
  saveDB(db);
  emitTo(msg.from, 'message:updated', {});
  res.json(media);
});

    app.post('/api/chat-ttl', (req, res) => {
  const me = userFromReq(req);
  if (!me) return res.status(401).json({ error: 'غير مصرح' });
  const peer = norm(req.body.peer), ttl = Number(req.body.ttl) || 0;
  if (![0, 3600, 86400].includes(ttl)) return res.status(400).json({ error: 'مدة غير صالحة' });
  const db = loadDB();
  db.chatSettings = db.chatSettings || {};
  if (ttl) db.chatSettings[pairKey(me, peer)] = { ttl, by: me }; else delete db.chatSettings[pairKey(me, peer)];
  saveDB(db);
  emitTo(peer, 'message:updated', {});
  res.json({ ok: true, ttl });
});

app.put('/api/messages/:id', (req, res) => {
  const me = userFromReq(req);
  const db = loadDB();
  const msg = db.messages.find(m => m.id === req.params.id);
  if (!msg || msg.from !== me) return res.status(403).json({ error: 'غير مصرح' });
  if (msg.deleted || msg.viewOnce) return res.status(400).json({ error: 'لا يمكن تعديل هذه الرسالة' });
  msg.text = String(req.body.text || '').slice(0, 2000); msg.edited = true;
  saveDB(db);
  emitTo(msg.to, 'message:updated', {});
  res.json({ ok: true });
});

app.delete('/api/messages/:id', (req, res) => {
  const me = userFromReq(req);
  const db = loadDB();
  const msg = db.messages.find(m => m.id === req.params.id);
  if (!msg || msg.from !== me) return res.status(403).json({ error: 'غير مصرح' });
  msg.deleted = true; msg.text = ''; msg.imageUrl = ''; msg.audioUrl = ''; msg.sharedPost = null;
  saveDB(db);
  emitTo(msg.to, 'message:updated', {});
  res.json({ ok: true });
});

app.get('/api/notifications/:username', (req, res) => {
  const u = norm(req.params.username);
  if (userFromReq(req) !== u) return res.status(403).json({ error: 'غير مصرح' });
  const db = loadDB();
  const list = db.notifications.filter(n => n.to === u || n.to === 'ALL');
  list.forEach(n => { if (n.to === u) n.read = true; });
  saveDB(db);
  res.json(list);
});

app.get('/api/admin/overview', requireAdmin, (req, res) => {
  const db = loadDB();
  res.json({
    onlineCount: onlineUsers.size,
    users: db.users.map(({ password, ...u }) => u),
    postsCount: db.posts.length,
    reelsCount: db.reels.length
  });
});
app.post('/api/admin/freeze', requireAdmin, (req, res) => {
  const db = loadDB();
  const u = db.users.find(x => x.username === norm(req.body.username));
  if (u) { u.frozen = !!req.body.freeze; saveDB(db); }
  res.json({ ok: true });
});
app.delete('/api/admin/users/:username', requireAdmin, (req, res) => {
  const db = loadDB();
  purgeUser(db, norm(req.params.username));
  saveDB(db);
  res.json({ ok: true });
});
app.get('/api/chat-themes', (req, res) => res.json(loadDB().chatThemes || []));
app.post('/api/admin/chat-themes', requireAdmin, (req, res) => {
  const db = loadDB();
  const b = req.body || {};
  const col = c => (/^#[0-9a-f]{6}$/i.test(String(c)) ? String(c) : '');
  const t = {
    id: 't' + Date.now().toString(36),
    name: String(b.name || 'ثيم').slice(0, 30),
    bgImage: typeof b.bgImage === 'string' && b.bgImage.startsWith('data:image/') ? b.bgImage : '',
    meColor: col(b.meColor) || '#0095f6', meText: col(b.meText) || '#ffffff',
    thColor: col(b.thColor), thText: col(b.thText)
  };
  db.chatThemes = db.chatThemes || [];
  db.chatThemes.unshift(t);
  saveDB(db);
  io.emit('chatThemes:updated', db.chatThemes);
  res.json(t);
});
app.delete('/api/admin/chat-themes/:id', requireAdmin, (req, res) => {
  const db = loadDB();
  db.chatThemes = (db.chatThemes || []).filter(x => x.id !== req.params.id);
  saveDB(db);
  io.emit('chatThemes:updated', db.chatThemes);
  res.json({ ok: true });
});
app.post('/api/admin/broadcast', requireAdmin, (req, res) => {
  const db = loadDB();
  const notif = { id: Date.now().toString(), to: 'ALL', from: 'mi', text: req.body.text, time: now(), read: false };
  db.notifications.unshift(notif);
  saveDB(db);
  io.emit('notification:new', notif);
  res.json({ ok: true });
});

io.on('connection', socket => {
  socket.on('user:online', u => {
    socket.username = norm(u);
    if (socket.username) { onlineUsers.set(socket.username, socket.id); io.emit('admin:refresh'); }
  });
  const sendTo = (to, ev, payload) => {
    const sid = onlineUsers.get(norm(to));
    if (sid) io.to(sid).emit(ev, payload);
    return !!sid;
  };
  socket.on('typing:start', d => { if (socket.username && d) sendTo(d.to, 'typing:status', { from: socket.username, to: norm(d.to), typing: true }); });
  socket.on('typing:stop', d => { if (socket.username && d) sendTo(d.to, 'typing:status', { from: socket.username, to: norm(d.to), typing: false }); });
  socket.on('call:offer', d => {
    if (!socket.username || !d) return;
    if (!sendTo(d.to, 'call:offer', { from: socket.username, fromName: d.fromName, offer: d.offer, isVideo: !!d.isVideo })) socket.emit('call:unavailable');
  });
  socket.on('call:answer', d => { if (socket.username && d) sendTo(d.to, 'call:answer', { from: socket.username, answer: d.answer }); });
  socket.on('call:ice', d => { if (socket.username && d) sendTo(d.to, 'call:ice', { from: socket.username, candidate: d.candidate }); });
  socket.on('call:end', d => { if (socket.username && d) sendTo(d.to, 'call:end', { from: socket.username }); });
  socket.on('disconnect', () => {
    if (socket.username) {
      onlineUsers.delete(socket.username);
      const db = loadDB();
      const u = db.users.find(x => x.username === socket.username);
      if (u) { u.lastSeen = now(); saveDB(db); }
      io.emit('admin:refresh');
    }
  });
});

setInterval(() => { const d = loadDB(); if (purgeExpired(d)) saveDB(d); }, 60000);

const PORT = process.env.PORT || 3000;
initStorage()
  .catch(err => console.error('Mongo connection error:', err.message))
  .finally(() => { saveDB(cacheDB); server.listen(PORT, () => console.log(`Mi Server running on port ${PORT}`)); });
// END-OF-FILE-MI
