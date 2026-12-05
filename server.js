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
  app.post('/api/users/:username/password', (req, res) => {
  const db = loadDB();
  const u = db.users.find(x => x.username === norm(req.params.username));
  if (!u) return res.status(404).json({ error: 'غير موجود' });
  const { oldPassword, newPassword } = req.body || {};
  if (!checkPw(u.password, String(oldPassword || ''))) return res.status(400).json({ error: 'كلمة المرور الحالية غير صحيحة' });
  if (!newPassword || String(newPassword).length < 4) return res.status(400).json({ error: 'كلمة المرور الجديدة قصيرة جداً' });
  u.password = hashPw(String(newPassword));
  saveDB(db);
  res.json({ ok: true });
});

app.post('/api/posts/:id/save', (req, res) => {
  const db = loadDB();
  const u = db.users.find(x => x.username === norm(req.body.username));
  if (!u) return res.status(404).json({ error: 'غير موجود' });
  u.savedPosts = u.savedPosts || [];
  const pid = req.params.id;
  if (u.savedPosts.includes(pid)) u.savedPosts = u.savedPosts.filter(x => x !== pid);
  else u.savedPosts.unshift(pid);
  saveDB(db);
  res.json({ ok: true, savedPosts: u.savedPosts });
});

app.post('/api/follow', (req, res) => {
  const from = norm(req.body.from), to = norm(req.body.to);
  if (from === to) return res.status(400).json({ error: 'لا يمكنك متابعة نفسك' });
  const db = loadDB();
  const s = db.users.find(u => u.username === from), t = db.users.find(u => u.username === to);
  if (!s || !t) return res.status(404).json({ error: 'غير موجود' });

  if (s.following.includes(to)) {
    s.following = s.following.filter(x => x !== to);
    t.followers = t.followers.filter(x => x !== from);
  } else if (t.isPrivate) {
    if (!t.followRequests.includes(from)) {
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

app.get('/api/stories', (req, res) => {
  const db = loadDB();
  const dayMs = 24 * 60 * 60 * 1000;
  const before = db.stories.length;
  db.stories = db.stories.filter(s => Date.now() - (s.timestamp || 0) < dayMs);
  if (db.stories.length !== before) saveDB(db);
  res.json(db.stories);
});

app.post('/api/stories', (req, res) => {
  const db = loadDB();
  const story = { id: Date.now().toString(), ...req.body, username: norm(req.body.username), viewers: [], timestamp: Date.now() };
  db.stories.unshift(story);
  saveDB(db);
  io.emit('stories:updated');
  res.json(story);
});

app.post('/api/stories/:id/view', (req, res) => {
  const db = loadDB();
  const s = db.stories.find(x => x.id === req.params.id);
  const viewer = norm(req.body.viewer);
  if (s && viewer && !s.viewers.includes(viewer)) { s.viewers.push(viewer); saveDB(db); }
  res.json({ ok: true });
});

app.get('/api/posts', (req, res) => res.json(loadDB().posts));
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

app.get('/api/reels', (req, res) => res.json(loadDB().reels));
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

app.get('/api/conversations/:username', (req, res) => {
  const me = norm(req.params.username);
  const db = loadDB();
  const set = new Set();
  db.messages.forEach(m => { if (m.from === me) set.add(m.to); if (m.to === me) set.add(m.from); });
  const list = Array.from(set).map(p => {
    const msgs = db.messages.filter(m => (m.from === me && m.to === p) || (m.from === p && m.to === me));
    const last = msgs[msgs.length - 1];
    const preview = !last ? '' : last.deleted ? 'رسالة محذوفة' : last.audioUrl ? 'رسالة صوتية' : last.sharedPost ? 'منشور مشارك' : (last.text || 'صورة');
    if (p === 'mi') return { username: 'mi', name: 'Mi (الإدارة)', avatar: '', online: true, lastMessage: preview };
    const u = db.users.find(x => x.username === p);
    if (!u) return null;
    const hideStatus = u.settings && u.settings.showOnline === false;
    return { username: u.username, name: u.name, avatar: u.avatar, online: !hideStatus && onlineUsers.has(u.username), lastSeen: hideStatus ? 'مخفي' : u.lastSeen, lastMessage: preview };
  }).filter(Boolean);
  res.json(list);
});

app.get('/api/messages/:u1/:u2', (req, res) => {
  const u1 = norm(req.params.u1), u2 = norm(req.params.u2);
  const db = loadDB();
  const messages = db.messages.filter(m => (m.from === u1 && m.to === u2) || (m.from === u2 && m.to === u1));
  const peer = db.users.find(u => u.username === u2);
  const hideStatus = peer && peer.settings && peer.settings.showOnline === false;
  res.json({
    messages,
    peerOnline: u2 === 'mi' ? true : (!hideStatus && onlineUsers.has(u2)),
    peerLastSeen: hideStatus ? 'مخفي' : (peer ? peer.lastSeen : 'متاح')
  });
});

app.post('/api/messages', (req, res) => {
  const db = loadDB();
  const msg = {
    id: Date.now().toString(),
    from: norm(req.body.from),
    to: norm(req.body.to),
    text: req.body.text || '',
    imageUrl: req.body.imageUrl || '',
    audioUrl: req.body.audioUrl || '',
    sharedPost: req.body.sharedPost || null,
    edited: false,
    deleted: false,
    time: now()
  };
  db.messages.push(msg);
  saveDB(db);
  io.emit('message:new', msg);
  res.json(msg);
});

app.put('/api/messages/:id', (req, res) => {
  const db = loadDB();
  const msg = db.messages.find(m => m.id === req.params.id);
  if (msg) { msg.text = req.body.text; msg.edited = true; saveDB(db); io.emit('message:updated'); }
  res.json({ ok: true });
});

app.delete('/api/messages/:id', (req, res) => {
  const db = loadDB();
  const msg = db.messages.find(m => m.id === req.params.id);
  if (msg) { msg.deleted = true; msg.text = ''; msg.imageUrl = ''; msg.audioUrl = ''; msg.sharedPost = null; saveDB(db); io.emit('message:updated'); }
  res.json({ ok: true });
});

app.get('/api/notifications/:username', (req, res) => {
  const db = loadDB();
  const u = norm(req.params.username);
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
    reelsCount: db.reels.length,
    chatThemes: db.chatThemes || []
  });
});

// نشر ثيم دردشة جديد وإرساله لكل مستخدمي التطبيق
app.post('/api/admin/chat-theme', requireAdmin, (req, res) => {
  const db = loadDB();
  db.chatThemes = db.chatThemes || [];
  const themeObj = {
    id: 'th_' + Date.now(),
    name: String(req.body.name || 'ثيم مخصص').trim().slice(0, 40),
    bgImage: req.body.bgImage || '',
    meColor: req.body.meColor || '#0095f6',
    meText: req.body.meText || '#ffffff',
    thColor: req.body.thColor || '#efefef',
    thText: req.body.thText || '#262626'
  };
  db.chatThemes.unshift(themeObj);
  saveDB(db);
  io.emit('chatThemes:updated', db.chatThemes);
  res.json({ ok: true, theme: themeObj, themes: db.chatThemes });
});

// تعديل بيانات دخول المدير (اسم المستخدم وكلمة المرور)
app.put('/api/admin/credentials', requireAdmin, (req, res) => {
  const { username, password } = req.body || {};
  const cleanUser = String(username || '').trim();
  if (!cleanUser || cleanUser.length < 2) return res.status(400).json({ error: 'أدخل اسم مستخدم صحيح للمدير' });
  if (!password || String(password).length < 4) return res.status(400).json({ error: 'كلمة المرور يجب أن تكون 4 أحرف على الأقل' });
  const db = loadDB();
  db.adminCreds = {
    username: cleanUser,
    passwordHash: hashPw(String(password))
  };
  saveDB(db);
  res.json({ ok: true, username: cleanUser });
});

app.post('/api/admin/freeze', requireAdmin, (req, res) => {
  const db = loadDB();
  const u = db.users.find(x => x.username === norm(req.body.username));
  if (u) { u.frozen = !!req.body.freeze; saveDB(db); }
  res.json({ ok: true });
});
app.delete('/api/admin/users/:username', requireAdmin, (req, res) => {
  const db = loadDB();
  const t = norm(req.params.username);
  db.users = db.users.filter(x => x.username !== t);
  db.posts = db.posts.filter(x => x.username !== t);
  db.reels = db.reels.filter(x => x.username !== t);
  db.stories = db.stories.filter(x => x.username !== t);
  saveDB(db);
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

  // مؤشر الكتابة المباشر في الدردشة
  socket.on('typing:start', ({ from, to }) => {
    const f = norm(from), t = norm(to);
    const targetSock = onlineUsers.get(t);
    if (targetSock) io.to(targetSock).emit('typing:status', { from: f, to: t, typing: true });
  });
  socket.on('typing:stop', ({ from, to }) => {
    const f = norm(from), t = norm(to);
    const targetSock = onlineUsers.get(t);
    if (targetSock) io.to(targetSock).emit('typing:status', { from: f, to: t, typing: false });
  });

  // إشارات المكالمات الصوتية والمرئية (WebRTC)
  socket.on('call:offer', ({ to, from, fromName, offer, isVideo }) => {
    const targetSock = onlineUsers.get(norm(to));
    if (targetSock) io.to(targetSock).emit('call:offer', { from: norm(from), fromName, offer, isVideo });
  });
  socket.on('call:answer', ({ to, from, answer }) => {
    const targetSock = onlineUsers.get(norm(to));
    if (targetSock) io.to(targetSock).emit('call:answer', { from: norm(from), answer });
  });
  socket.on('call:ice', ({ to, from, candidate }) => {
    const targetSock = onlineUsers.get(norm(to));
    if (targetSock) io.to(targetSock).emit('call:ice', { from: norm(from), candidate });
  });
  socket.on('call:end', ({ to, from }) => {
    const targetSock = onlineUsers.get(norm(to));
    if (targetSock) io.to(targetSock).emit('call:end', { from: norm(from) });
  });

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

const PORT = process.env.PORT || 3000;
initStorage()
  .catch(err => console.error('Mongo connection error:', err.message))
  .finally(() => { saveDB(cacheDB); server.listen(PORT, () => console.log(`Mi Server running on port ${PORT}`)); });
// END-OF-FILE-MI
    
