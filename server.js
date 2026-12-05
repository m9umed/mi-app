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

const ADMIN_USERS = [process.env.ADMIN_USER, 'mi', '1212'].filter(Boolean);
const ADMIN_PASSES = [process.env.ADMIN_PASS, 'mi1234', '5555'].filter(Boolean);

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

const emptyDB = () => ({ epoch: crypto.randomBytes(6).toString('hex'), users: [], posts: [], reels: [], stories: [], messages: [], notifications: [] });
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

app.post('/api/register', (req, res) => {
  const { name, password, avatar } = req.body;
  const username = norm(req.body.username);
  if (!name || !username || !password) return res.status(400).json({ error: 'جميع الحقول مطلوبة' });
  if (!/^[a-z0-9_.]{3,20}$/.test(username)) return res.status(400).json({ error: 'اسم المستخدم غير صالح' });
  if (username === 'mi' || username.startsWith('guest_') || ADMIN_USERS.map(norm).includes(username))
    return res.status(400).json({ error: 'اسم المستخدم محجوز' });

  const db = loadDB();
  if (db.users.find(u => u.username === username)) return res.status(400).json({ error: 'اسم المستخدم مستخدم بالفعل' });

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
    followers: [],
    following: [],
    followRequests: [],
    blocked: [],
    createdAt: now(),
    lastSeen: now()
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
  user.links = user.links || [];
  user.savedPosts = user.savedPosts || [];
  user.settings = user.settings || { showOnline: true, showReadReceipts: true, notifyLikes: true, notifyComments: true };
  user.lastSeen = now();
  saveDB(db);
  io.emit('admin:refresh');
  const { password: _, ...safe } = user;
  res.json({ user: safe, token: signToken({ r: 'user', u: user.username }, 365) });
});

// دخول سريع لحساب محفوظ في المتصفح (بالتوكن السريع بدون كلمة مرور)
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
  res.json({ user: safe });
});
