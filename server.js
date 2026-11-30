const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 5e7 });

const ADMIN_USER = process.env.ADMIN_USER || '1212';
const ADMIN_PASS = process.env.ADMIN_PASS || '5555';
let activeAdminToken = null;

app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const DB_FILE = path.join(__dirname, 'database.json');
const loadDB = () => {
  if (!fs.existsSync(DB_FILE)) {
    const init = { users: [], posts: [], reels: [], stories: [], messages: [], notifications: [] };
    fs.writeFileSync(DB_FILE, JSON.stringify(init, null, 2));
    return init;
  }
  return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
};
const saveDB = d => fs.writeFileSync(DB_FILE, JSON.stringify(d, null, 2));
const onlineUsers = new Map();
const now = () => new Date().toLocaleString('ar-EG', { hour12: true });
const norm = u => String(u || '').trim().toLowerCase();

function requireAdmin(req, res, next) {
  const t = req.headers['x-admin-token'];
  if (!t || t !== activeAdminToken) return res.status(403).json({ error: 'غير مصرح' });
  next();
}

app.post('/api/register', (req, res) => {
  const { name, password, avatar } = req.body;
  const username = norm(req.body.username);
  if (!name || !username || !password) return res.status(400).json({ error: 'جميع الحقول مطلوبة' });
  if (username === 'mi' || username.startsWith('guest_') || username === norm(ADMIN_USER))
    return res.status(400).json({ error: 'اسم المستخدم محجوز' });

  const db = loadDB();
  if (db.users.find(u => u.username === username)) return res.status(400).json({ error: 'اسم المستخدم مستخدم بالفعل' });

  const newUser = {
    name: String(name).trim(), username, password, avatar: avatar || '', bio: '',
    isPrivate: false, frozen: false, followers: [], following: [], followRequests: [], blocked: [],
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
  const { password } = req.body;
  if (rawUser === ADMIN_USER && password === ADMIN_PASS) {
    activeAdminToken = crypto.randomBytes(24).toString('hex');
    return res.json({ isAdmin: true, adminToken: activeAdminToken });
  }
  const db = loadDB();
  const user = db.users.find(u => u.username === username && u.password === password);
  if (!user) return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
  if (user.frozen) return res.status(403).json({ error: 'تم تجميد هذا الحساب من قبل الإدارة' });

  user.lastSeen = now();
  saveDB(db);
  io.emit('admin:refresh');
  const { password: _, ...safe } = user;
  res.json({ user: safe });
});

app.get('/api/users', (req, res) => {
  const db = loadDB();
  res.json(db.users.map(({ password, ...u }) => u));
});

app.put('/api/users/:username', (req, res) => {
  const db = loadDB();
  const u = db.users.find(x => x.username === norm(req.params.username));
  if (!u) return res.status(404).json({ error: 'غير موجود' });
  ['name', 'bio', 'avatar', 'isPrivate'].forEach(k => { if (req.body[k] !== undefined) u[k] = req.body[k]; });
  saveDB(db);
  const { password, ...safe } = u;
  res.json(safe);
});

app.post('/api/follow', (req, res) => {
  const from = norm(req.body.from), to = norm(req.body.to);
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

app.post('/api/follow/accept', (req, res) => {
  const username = norm(req.body.username), requester = norm(req.body.requester);
  const db = loadDB();
  const u = db.users.find(x => x.username === username), r = db.users.find(x => x.username === requester);
  if (u && r) {
    u.followRequests = u.followRequests.filter(x => x !== requester);
    if (!u.followers.includes(requester)) u.followers.push(requester);
    if (!r.following.includes(username)) r.following.push(username);
    saveDB(db);
  }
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
  db.stories = db.stories.filter(s => Date.now() - s.timestamp < dayMs);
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
app.put('/api/posts/:id', (req, res) => {
  const db = loadDB();
  const p = db.posts.find(x => x.id === req.params.id && x.username === norm(req.body.username));
  if (p) { p.caption = req.body.caption; saveDB(db); }
  res.json({ ok: true });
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
  res.json({ ok: true });
});
app.post('/api/posts/:id/comment', (req, res) => {
  const db = loadDB();
  const p = db.posts.find(x => x.id === req.params.id);
  const u = norm(req.body.username);
  if (p && u) {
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
    r.likes = r.likes.includes(u) ? r.likes.filter(x => x !== u) : [...r.likes, u];
    saveDB(db);
  }
  res.json({ ok: true });
});
app.post('/api/reels/:id/comment', (req, res) => {
  const db = loadDB();
  const r = db.reels.find(x => x.id === req.params.id);
  if (r) { r.comments.push({ username: norm(req.body.username), text: req.body.text, time: now() }); saveDB(db); }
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
    if (p === 'mi') return { username: 'mi', name: 'Mi (الإدارة)', avatar: '', online: true, lastMessage: last ? (last.deleted ? 'رسالة محذوفة' : last.text) : '' };
    const u = db.users.find(x => x.username === p);
    if (!u) return null;
    return { username: u.username, name: u.name, avatar: u.avatar, online: onlineUsers.has(u.username), lastSeen: u.lastSeen, lastMessage: last ? (last.deleted ? 'رسالة محذوفة' : (last.text || 'صورة')) : '' };
  }).filter(Boolean);
  res.json(list);
});

app.get('/api/messages/:u1/:u2', (req, res) => {
  const u1 = norm(req.params.u1), u2 = norm(req.params.u2);
  const db = loadDB();
  const messages = db.messages.filter(m => (m.from === u1 && m.to === u2) || (m.from === u2 && m.to === u1));
  const peer = db.users.find(u => u.username === u2);
  res.json({ messages, peerOnline: u2 === 'mi' ? true : onlineUsers.has(u2), peerLastSeen: peer ? peer.lastSeen : 'متاح' });
});

app.post('/api/messages', (req, res) => {
  const db = loadDB();
  const msg = {
    id: Date.now().toString(), from: norm(req.body.from), to: norm(req.body.to),
    text: req.body.text || '', imageUrl: req.body.imageUrl || '', edited: false, deleted: false, time: now()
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
  if (msg) { msg.deleted = true; msg.text = ''; msg.imageUrl = ''; saveDB(db); io.emit('message:updated'); }
  res.json({ ok: true });
});

app.delete('/api/conversations/:u1/:u2', (req, res) => {
  const u1 = norm(req.params.u1), u2 = norm(req.params.u2);
  const db = loadDB();
  db.messages = db.messages.filter(m => !((m.from === u1 && m.to === u2) || (m.from === u2 && m.to === u1)));
  saveDB(db);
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
    adminMessages: db.messages.filter(m => m.from === 'mi' || m.to === 'mi')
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
  const t = norm(req.params.username);
  db.users = db.users.filter(x => x.username !== t);
  db.posts = db.posts.filter(x => x.username !== t);
  db.reels = db.reels.filter(x => x.username !== t);
  db.stories = db.stories.filter(x => x.username !== t);
  saveDB(db);
  res.json({ ok: true });
});
app.post('/api/admin/message', requireAdmin, (req, res) => {
  const db = loadDB();
  const msg = { id: Date.now().toString(), from: 'mi', to: norm(req.body.to), text: req.body.text, edited: false, deleted: false, time: now() };
  db.messages.push(msg);
  saveDB(db);
  io.emit('message:new', msg);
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
  socket.on('chat:typing', d => io.emit('chat:typing', d));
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
server.listen(PORT, () => console.log(`Mi Server running on port ${PORT}`));
    
