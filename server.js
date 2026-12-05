const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
let mongoose = null;
try { mongoose = require('mongoose'); } catch { /* اختياري */ }
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 5e7 });

const DEFAULT_ADMIN_USERS = [process.env.ADMIN_USER, 'mi', '1212'].filter(Boolean);
const DEFAULT_ADMIN_PASSES = [process.env.ADMIN_PASS, 'mi1234', '5555'].filter(Boolean);

const SECRET = process.env.BACKUP_SECRET || process.env.ADMIN_PASS || 'change-me-mi-secret';
if (!process.env.BACKUP_SECRET) console.warn('تنبيه: BACKUP_SECRET غير مضبوط، يُستخدم مفتاح افتراضي.');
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
  return safeEq(stored, pw);
};

app.use('/api/restore', express.json({ limit: '300mb' }));
app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const emptyDB = () => ({
  epoch: crypto.randomBytes(6).toString('hex'),
  users: [],
  posts: [],
  reels: [],
  stories: [],
  messages: [],
  notifications: [],
  chatThemes: [],
  adminCreds: null
});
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

function requireAdmin(req, res, next) {
  const p = verifyToken(req.headers['x-admin-token']);
  if (!p || p.r !== 'admin') return res.status(403).json({ error: 'غير مصرح' });
  next();
}

function isAdminLogin(rawUser, password, db) {
  const custom = db && db.adminCreds;
  if (custom && custom.username && custom.passwordHash) {
    const matchUser = String(rawUser).trim() === custom.username || norm(rawUser) === norm(custom.username);
    if (matchUser && checkPw(custom.passwordHash, password)) return true;
  }
  return DEFAULT_ADMIN_USERS.includes(rawUser) && DEFAULT_ADMIN_PASSES.includes(password);
                               }
                       app.post('/api/register', (req, res) => {
  const { name, password, avatar } = req.body;
  const username = norm(req.body.username);
  if (!name || !username || !password) return res.status(400).json({ error: 'جميع الحقول مطلوبة' });
  if (!/^[a-z0-9_.]{3,20}$/.test(username)) return res.status(400).json({ error: 'اسم المستخدم غير صالح' });
  if (username === 'mi' || username.startsWith('guest_') || DEFAULT_ADMIN_USERS.map(norm).includes(username))
    return res.status(400).json({ error: 'اسم المستخدم محجوز' });

  const db = loadDB();
  const existing = db.users.find(u => u.username === username);
  if (existing && existing.password) return res.status(400).json({ error: 'اسم المستخدم مستخدم بالفعل' });

  const newUser = {
    name: String(name).trim(),
    username,
    password: hashPw(String(password)),
    avatar: avatar || '',
    bio: '',
    links: [],
    savedPosts: [],
    settings: { showOnline: true, showReadReceipts: true, notifyLikes: true, notifyComments: true },
    createdTs: Date.now(),
    isPrivate: false,
    frozen: false,
    followers: existing ? (existing.followers || []) : [],
    following: existing ? (existing.following || []) : [],
    followRequests: existing ? (existing.followRequests || []) : [],
    blocked: existing ? (existing.blocked || []) : [],
    createdAt: now(),
    lastSeen: now()
  };
  if (existing) {
    const idx = db.users.findIndex(u => u.username === username);
    db.users[idx] = newUser;
  } else {
    db.users.push(newUser);
  }
  saveDB(db);
  io.emit('admin:refresh');
  const { password: _, ...safe } = newUser;
  res.json({ user: safe });
});

app.post('/api/login', (req, res) => {
  const rawUser = String(req.body.username || '').trim();
  const username = norm(rawUser);
  const password = String(req.body.password || '');
  const db = loadDB();

  if (isAdminLogin(rawUser, password, db)) {
    return res.json({ isAdmin: true, adminToken: signToken({ r: 'admin' }, 30) });
  }

  const user = db.users.find(u => u.username === username);
  if (!user) return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة' });

  if (!user.password) {
    return res.status(401).json({ error: 'هذا الحساب بحاجة لإعادة التسجيل أو تسجيله من جهازه الأصلي' });
  }
  if (!checkPw(user.password, password)) {
    return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
  }
  if (user.frozen) return res.status(403).json({ error: 'تم تجميد هذا الحساب من قبل الإدارة' });

  if (!user.password.startsWith('scrypt$')) user.password = hashPw(password);
  user.links = user.links || [];
  user.savedPosts = user.savedPosts || [];
  user.settings = user.settings || { showOnline: true, showReadReceipts: true, notifyLikes: true, notifyComments: true };
  user.lastSeen = now();
  saveDB(db);
  io.emit('admin:refresh');
  const { password: _, ...safe } = user;
  res.json({ user: safe, token: signToken({ r: 'user', u: user.username }, 365) });
});

app.post('/api/quick-login', (req, res) => {
  const p = verifyToken(req.body.quickToken);
  if (!p || p.r !== 'quick') return res.status(401).json({ error: 'يرجى إدخال كلمة المرور' });
  const db = loadDB();
  const user = db.users.find(u => u.username === p.u);
  if (!user) return res.status(404).json({ error: 'الحساب غير موجود' });
  if (user.frozen) return res.status(403).json({ error: 'تم تجميد هذا الحساب من قبل الإدارة' });
  user.lastSeen = now();
  saveDB(db);
  const { password: _, ...safe } = user;
  res.json({ user: safe, token: signToken({ r: 'user', u: user.username }, 365) });
});

app.post('/api/quick-token', (req, res) => {
  const u = userFromReq(req);
  if (!u) return res.status(401).json({ error: 'غير مصرح' });
  res.json({ quickToken: signToken({ r: 'quick', u }, 365) });
});

app.get('/api/boot', (req, res) => {
  const db = loadDB();
  res.json({ boot: BOOT, epoch: db.epoch, chatThemes: db.chatThemes || [] });
});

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
  res.json({ user: safe });
});

app.get('/api/backup', (req, res) => {
  const u = userFromReq(req);
  if (!u) return res.status(401).json({ error: 'غير مصرح' });
  const db = loadDB();
  const v = BOOT + ':' + dbVersion;
  const owner = db.users.find(x => x.username === u);
  if (!owner || !owner.password) return res.json({ epoch: db.epoch, missing: true });
  if (req.query.v === v) return res.json({ epoch: db.epoch, unchanged: true });
  const data = {
    epoch: db.epoch, ts: Date.now(), owner: u, user: owner,
    users: db.users.filter(x => x.username !== u).map(({ password, ...x }) => x),
    posts: db.posts, reels: db.reels, stories: db.stories,
    messages: db.messages.filter(m => m.from === u || m.to === u),
    notifications: db.notifications.filter(n => n.to === u || n.to === 'ALL'),
    chatThemes: db.chatThemes || []
  };
  const payload = JSON.stringify(data);
  res.json({ epoch: db.epoch, v, payload, sig: hmac('bk:' + payload) });
});

app.post('/api/restore', (req, res) => {
  const u = userFromReq(req);
  if (!u) return res.status(401).json({ error: 'غير مصرح' });
  const { payload, sig } = req.body || {};
  if (typeof payload !== 'string' || !safeEq(sig || '', hmac('bk:' + payload))) return res.status(400).json({ error: 'نسخة غير صالحة' });
  let s;
  try { s = JSON.parse(payload); } catch { return res.status(400).json({ error: 'نسخة تالفة' }); }
  if (s.owner !== u) return res.status(403).json({ error: 'غير مصرح' });
  const db = loadDB();
  if (s.epoch === db.epoch) return res.json({ ok: true, skipped: true });

  const add = { users: 0, posts: 0, reels: 0, stories: 0, messages: 0, notifications: 0 };
  const rec = s.user;
  if (rec && rec.username === u && rec.password) {
    const i = db.users.findIndex(x => x.username === u);
    if (i === -1) { db.users.push(rec); add.users++; }
    else if (!db.users[i].password || (db.users[i].createdTs || 0) > (rec.createdTs || 0)) { db.users[i] = rec; add.users++; }
  }
  (Array.isArray(s.users) ? s.users : []).forEach(st => {
    if (!st || !st.username || db.users.some(x => x.username === st.username)) return;
    db.users.push({ ...st, password: '' }); add.users++;
  });

  if (Array.isArray(s.chatThemes)) {
    db.chatThemes = db.chatThemes || [];
    const seenT = new Set(db.chatThemes.map(t => t.id));
    s.chatThemes.forEach(t => { if (t && t.id && !seenT.has(t.id)) { db.chatThemes.push(t); seenT.add(t.id); } });
  }

  const dayMs = 24 * 60 * 60 * 1000;
  const mergeItems = (key, ok) => {
    const idx = new Map(db[key].map(x => [x.id, x]));
    (Array.isArray(s[key]) ? s[key] : []).forEach(it => {
      if (!it || !it.id || !ok(it)) return;
      const ex = idx.get(it.id);
      if (!ex) { const n = { ...it, _r: BOOT }; db[key].push(n); idx.set(it.id, n); add[key]++; return; }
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
  mergeItems('messages', m => m.from === u || m.to === u);
  mergeItems('notifications', n => n.to === u || n.to === 'ALL');

  const desc = (a, b) => Number(b.id) - Number(a.id);
  db.posts.sort(desc); db.reels.sort(desc); db.stories.sort(desc); db.notifications.sort(desc);
  db.messages.sort((a, b) => Number(a.id) - Number(b.id));

  saveDB(db);
  io.emit('admin:refresh');
  res.json({ ok: true, added: add });
});

app.get('/api/users', (req, res) => {
  const db = loadDB();
  res.json(db.users.map(({ password, ...u }) => u));
});

app.get('/api/chat-themes', (req, res) => {
  res.json(loadDB().chatThemes || []);
});

app.put('/api/users/:username', (req, res) => {
  const db = loadDB();
  const oldUsername = norm(req.params.username);
  const u = db.users.find(x => x.username === oldUsername);
  if (!u) return res.status(404).json({ error: 'غير موجود' });

  let newUsername = oldUsername;
  if (req.body.newUsername !== undefined) {
    const candidate = norm(req.body.newUsername);
    if (candidate !== oldUsername) {
      if (!/^[a-z0-9_.]{3,20}$/.test(candidate))
        return res.status(400).json({ error: 'اسم المستخدم: 3-20 حرفاً إنجليزياً أو أرقاماً أو _ أو .' });
      if (candidate === 'mi' || candidate.startsWith('guest_') || DEFAULT_ADMIN_USERS.map(norm).includes(candidate))
        return res.status(400).json({ error: 'اسم المستخدم محجوز' });
      if (db.users.some(x => x.username === candidate))
        return res.status(400).json({ error: 'اسم المستخدم مستخدم بالفعل' });

      newUsername = candidate;
      u.username = newUsername;

      db.users.forEach(other => {
        other.followers = (other.followers || []).map(x => x === oldUsername ? newUsername : x);
        other.following = (other.following || []).map(x => x === oldUsername ? newUsername : x);
        other.followRequests = (other.followRequests || []).map(x => x === oldUsername ? newUsername : x);
        other.blocked = (other.blocked || []).map(x => x === oldUsername ? newUsername : x);
      });
      db.posts.forEach(p => {
        if (p.username === oldUsername) p.username = newUsername;
        p.likes = (p.likes || []).map(x => x === oldUsername ? newUsername : x);
        (p.comments || []).forEach(c => { if (c.username === oldUsername) c.username = newUsername; });
      });
      db.reels.forEach(r => {
        if (r.username === oldUsername) r.username = newUsername;
        r.likes = (r.likes || []).map(x => x === oldUsername ? newUsername : x);
        (r.comments || []).forEach(c => { if (c.username === oldUsername) c.username = newUsername; });
      });
      db.stories.forEach(s => {
        if (s.username === oldUsername) s.username = newUsername;
        s.viewers = (s.viewers || []).map(x => x === oldUsername ? newUsername : x);
      });
      db.messages.forEach(m => {
        if (m.from === oldUsername) m.from = newUsername;
        if (m.to === oldUsername) m.to = newUsername;
      });
      db.notifications.forEach(n => {
        if (n.from === oldUsername) n.from = newUsername;
        if (n.to === oldUsername) n.to = newUsername;
      });
    }
  }

  ['name', 'bio', 'avatar', 'isPrivate'].forEach(k => { if (req.body[k] !== undefined) u[k] = req.body[k]; });
  if (Array.isArray(req.body.links)) {
    u.links = req.body.links
      .filter(l => l && l.title && l.url)
      .map(l => ({ title: String(l.title).trim().slice(0, 40), url: String(l.url).trim().slice(0, 300) }));
  }
  if (req.body.settings && typeof req.body.settings === 'object') {
    u.settings = { ...(u.settings || {}), ...req.body.settings };
  }

  db.posts.forEach(p => { if (p.username === newUsername) { p.name = u.name; p.avatar = u.avatar; } });
  db.reels.forEach(r => { if (r.username === newUsername) { r.name = u.name; r.avatar = u.avatar; } });
  db.stories.forEach(s => { if (s.username === newUsername) { s.name = u.name; s.avatar = u.avatar; } });

  saveDB(db);
  const { password, ...safe } = u;
  const resp = { user: safe };
  if (newUsername !== oldUsername) resp.token = signToken({ r: 'user', u: newUsername }, 365);
  res.json(resp);
});
  
