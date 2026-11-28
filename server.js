const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 5e7 });

// بيانات دخول المطور تُقرأ من إعدادات الاستضافة (Environment Variables) ومخفية تماماً عن الواجهة
const ADMIN_USER = process.env.ADMIN_USER;
const ADMIN_PASS = process.env.ADMIN_PASS;
let activeAdminToken = null;

app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const DB_FILE = path.join(__dirname, 'database.json');

function loadDB() {
    if (!fs.existsSync(DB_FILE)) {
        const initial = { users: [], posts: [], reels: [], stories: [], messages: [], notifications: [] };
        fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2));
        return initial;
    }
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}

function saveDB(data) {
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
}

const onlineUsers = new Map(); // username -> socket.id

function nowFormatted() {
    return new Date().toLocaleString('ar-EG', { hour12: true });
}

// التحقق من صلاحية المطور
function requireAdmin(req, res, next) {
    const token = req.headers['x-admin-token'];
    if (!token || token !== activeAdminToken) {
        return res.status(403).json({ error: 'غير مصرح' });
    }
    next();
}

// إنشاء حساب جديد
app.post('/api/register', (req, res) => {
    const { name, username, password, avatar } = req.body;
    if (!name || !username || !password) return res.status(400).json({ error: 'جميع الحقول مطلوبة' });
    if (username.toLowerCase() === 'mi' || (ADMIN_USER && username === ADMIN_USER)) {
        return res.status(400).json({ error: 'اسم المستخدم محجوز' });
    }

    const db = loadDB();
    if (db.users.find(u => u.username === username)) {
        return res.status(400).json({ error: 'اسم المستخدم مستخدم بالفعل' });
    }

    const newUser = {
        name,
        username,
        password,
        avatar: avatar || '',
        bio: '',
        isPrivate: false,
        frozen: false,
        followers: [],
        following: [],
        followRequests: [],
        blocked: [],
        createdAt: nowFormatted(),
        lastSeen: nowFormatted()
    };

    db.users.push(newUser);
    saveDB(db);
    io.emit('admin:refresh');

    const { password: _, ...safeUser } = newUser;
    res.json({ user: safeUser });
});

// تسجيل الدخول (تحقق المطور + المستخدمين)
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;

    if (ADMIN_USER && ADMIN_PASS && username === ADMIN_USER && password === ADMIN_PASS) {
        activeAdminToken = crypto.randomBytes(24).toString('hex');
        return res.json({ isAdmin: true, adminToken: activeAdminToken });
    }

    const db = loadDB();
    const user = db.users.find(u => u.username === username.toLowerCase() && u.password === password);
    if (!user) return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
    if (user.frozen) return res.status(403).json({ error: 'تم تجميد هذا الحساب من قبل الإدارة' });

    user.lastSeen = nowFormatted();
    saveDB(db);
    io.emit('admin:refresh');

    const { password: _, ...safeUser } = user;
    res.json({ user: safeUser });
});

// المستخدمون
app.get('/api/users', (req, res) => {
    const db = loadDB();
    res.json(db.users.map(({ password, ...u }) => u));
});

app.put('/api/users/:username', (req, res) => {
    const db = loadDB();
    const user = db.users.find(u => u.username === req.params.username);
    if (!user) return res.status(404).json({ error: 'غير موجود' });

    const { name, bio, avatar, isPrivate } = req.body;
    if (name !== undefined) user.name = name;
    if (bio !== undefined) user.bio = bio;
    if (avatar !== undefined) user.avatar = avatar;
    if (isPrivate !== undefined) user.isPrivate = isPrivate;

    saveDB(db);
    const { password, ...safeUser } = user;
    res.json(safeUser);
});

// المتابعة والحسابات الخاصة
app.post('/api/follow', (req, res) => {
    const { from, to } = req.body;
    const db = loadDB();
    const sender = db.users.find(u => u.username === from);
    const target = db.users.find(u => u.username === to);
    if (!sender || !target) return res.status(404).json({ error: 'غير موجود' });

    if (sender.following.includes(to)) {
        sender.following = sender.following.filter(x => x !== to);
        target.followers = target.followers.filter(x => x !== from);
    } else if (target.isPrivate) {
        if (!target.followRequests.includes(from)) {
            target.followRequests.push(from);
            db.notifications.unshift({ id: Date.now().toString(), to, from, text: 'أرسل لك طلب متابعة', time: nowFormatted(), read: false });
            io.emit('notification:new', { to });
        }
    } else {
        sender.following.push(to);
        target.followers.push(from);
        db.notifications.unshift({ id: Date.now().toString(), to, from, text: 'بدأ بمتابعتك', time: nowFormatted(), read: false });
        io.emit('notification:new', { to });
    }
    saveDB(db);
    res.json({ ok: true });
});

app.post('/api/follow/accept', (req, res) => {
    const { username, requester } = req.body;
    const db = loadDB();
    const user = db.users.find(u => u.username === username);
    const reqUser = db.users.find(u => u.username === requester);
    if (user && reqUser) {
        user.followRequests = user.followRequests.filter(x => x !== requester);
        if (!user.followers.includes(requester)) user.followers.push(requester);
        if (!reqUser.following.includes(username)) reqUser.following.push(username);
        saveDB(db);
    }
    res.json({ ok: true });
});

// الحظر وفك الحظر
app.post('/api/block', (req, res) => {
    const { username, target } = req.body;
    const db = loadDB();
    const user = db.users.find(u => u.username === username);
    if (user && !user.blocked.includes(target)) {
        user.blocked.push(target);
        saveDB(db);
    }
    res.json({ ok: true });
});

app.post('/api/unblock', (req, res) => {
    const { username, target } = req.body;
    const db = loadDB();
    const user = db.users.find(u => u.username === username);
    if (user) {
        user.blocked = user.blocked.filter(x => x !== target);
        saveDB(db);
    }
    res.json({ ok: true });
});

// القصص
app.get('/api/stories', (req, res) => {
    const db = loadDB();
    const dayMs = 24 * 60 * 60 * 1000;
    db.stories = db.stories.filter(s => Date.now() - s.timestamp < dayMs);
    saveDB(db);
    res.json(db.stories);
});

app.post('/api/stories', (req, res) => {
    const db = loadDB();
    const story = { id: Date.now().toString(), ...req.body, viewers: [], timestamp: Date.now() };
    db.stories.unshift(story);
    saveDB(db);
    res.json(story);
});

app.post('/api/stories/:id/view', (req, res) => {
    const db = loadDB();
    const story = db.stories.find(s => s.id === req.params.id);
    if (story && !story.viewers.includes(req.body.viewer)) {
        story.viewers.push(req.body.viewer);
        saveDB(db);
    }
    res.json({ ok: true });
});

// المنشورات
app.get('/api/posts', (req, res) => {
    res.json(loadDB().posts);
});

app.post('/api/posts', (req, res) => {
    const db = loadDB();
    const post = { id: Date.now().toString(), ...req.body, likes: [], comments: [], createdAt: nowFormatted() };
    db.posts.unshift(post);
    saveDB(db);
    res.json(post);
});

app.put('/api/posts/:id', (req, res) => {
    const db = loadDB();
    const post = db.posts.find(p => p.id === req.params.id && p.username === req.body.username);
    if (post) {
        post.caption = req.body.caption;
        saveDB(db);
    }
    res.json({ ok: true });
});

app.delete('/api/posts/:id', (req, res) => {
    const db = loadDB();
    db.posts = db.posts.filter(p => !(p.id === req.params.id && p.username === req.body.username));
    saveDB(db);
    res.json({ ok: true });
});

app.post('/api/posts/:id/like', (req, res) => {
    const db = loadDB();
    const post = db.posts.find(p => p.id === req.params.id);
    if (post) {
        const u = req.body.username;
        if (post.likes.includes(u)) post.likes = post.likes.filter(x => x !== u);
        else {
            post.likes.push(u);
            if (post.username !== u) {
                db.notifications.unshift({ id: Date.now().toString(), to: post.username, from: u, text: 'أعجب بمنشورك', time: nowFormatted(), read: false });
                io.emit('notification:new', { to: post.username });
            }
        }
        saveDB(db);
    }
    res.json({ ok: true });
});

app.post('/api/posts/:id/comment', (req, res) => {
    const db = loadDB();
    const post = db.posts.find(p => p.id === req.params.id);
    if (post) {
        post.comments.push({ username: req.body.username, text: req.body.text, time: nowFormatted() });
        if (post.username !== req.body.username) {
            db.notifications.unshift({ id: Date.now().toString(), to: post.username, from: req.body.username, text: `علق على منشورك: ${req.body.text}`, time: nowFormatted(), read: false });
            io.emit('notification:new', { to: post.username });
        }
        saveDB(db);
    }
    res.json({ ok: true });
});

// الريلز
app.get('/api/reels', (req, res) => {
    res.json(loadDB().reels);
});

app.post('/api/reels', (req, res) => {
    const db = loadDB();
    const reel = { id: Date.now().toString(), ...req.body, likes: [], comments: [] };
    db.reels.unshift(reel);
    saveDB(db);
    res.json(reel);
});

app.post('/api/reels/:id/like', (req, res) => {
    const db = loadDB();
    const reel = db.reels.find(r => r.id === req.params.id);
    if (reel) {
        const u = req.body.username;
        if (reel.likes.includes(u)) reel.likes = reel.likes.filter(x => x !== u);
        else reel.likes.push(u);
        saveDB(db);
    }
    res.json({ ok: true });
});

app.post('/api/reels/:id/comment', (req, res) => {
    const db = loadDB();
    const reel = db.reels.find(r => r.id === req.params.id);
    if (reel) {
        reel.comments.push({ username: req.body.username, text: req.body.text });
        saveDB(db);
    }
    res.json({ ok: true });
});

// الدردشات والرسائل
app.get('/api/conversations/:username', (req, res) => {
    const me = req.params.username;
    const db = loadDB();
    const peerSet = new Set();
    db.messages.forEach(m => {
        if (m.from === me) peerSet.add(m.to);
        if (m.to === me) peerSet.add(m.from);
    });

    const result = Array.from(peerSet).map(peerUsername => {
        const msgs = db.messages.filter(m => (m.from === me && m.to === peerUsername) || (m.from === peerUsername && m.to === me));
        const last = msgs[msgs.length - 1];
        if (peerUsername === 'Mi') {
            return { username: 'Mi', name: 'Mi (الإدارة)', avatar: '', online: true, lastMessage: last ? (last.deleted ? 'رسالة محذوفة' : last.text) : '' };
        }
        const u = db.users.find(x => x.username === peerUsername);
        if (!u) return null;
        return {
            username: u.username,
            name: u.name,
            avatar: u.avatar,
            online: onlineUsers.has(u.username),
            lastSeen: u.lastSeen,
            lastMessage: last ? (last.deleted ? 'رسالة محذوفة' : (last.text || 'صورة')) : ''
        };
    }).filter(Boolean);

    res.json(result);
});

app.get('/api/messages/:u1/:u2', (req, res) => {
    const { u1, u2 } = req.params;
    const db = loadDB();
    const messages = db.messages.filter(m => (m.from === u1 && m.to === u2) || (m.from === u2 && m.to === u1));
    const peer = db.users.find(u => u.username === u2);
    res.json({
        messages,
        peerOnline: u2 === 'Mi' ? true : onlineUsers.has(u2),
        peerLastSeen: peer ? peer.lastSeen : 'متاح'
    });
});

app.post('/api/messages', (req, res) => {
    const db = loadDB();
    const msg = {
        id: Date.now().toString(),
        from: req.body.from,
        to: req.body.to,
        text: req.body.text || '',
        imageUrl: req.body.imageUrl || '',
        edited: false,
        deleted: false,
        time: nowFormatted()
    };
    db.messages.push(msg);
    saveDB(db);
    io.emit('message:new', msg);
    res.json(msg);
});

app.put('/api/messages/:id', (req, res) => {
    const db = loadDB();
    const msg = db.messages.find(m => m.id === req.params.id);
    if (msg) {
        msg.text = req.body.text;
        msg.edited = true;
        saveDB(db);
        io.emit('message:updated');
    }
    res.json({ ok: true });
});

app.delete('/api/messages/:id', (req, res) => {
    const db = loadDB();
    const msg = db.messages.find(m => m.id === req.params.id);
    if (msg) {
        msg.deleted = true;
        msg.text = '';
        msg.imageUrl = '';
        saveDB(db);
        io.emit('message:updated');
    }
    res.json({ ok: true });
});

app.delete('/api/conversations/:u1/:u2', (req, res) => {
    const { u1, u2 } = req.params;
    const db = loadDB();
    db.messages = db.messages.filter(m => !((m.from === u1 && m.to === u2) || (m.from === u2 && m.to === u1)));
    saveDB(db);
    res.json({ ok: true });
});

// الإشعارات
app.get('/api/notifications/:username', (req, res) => {
    const db = loadDB();
    const u = req.params.username;
    const list = db.notifications.filter(n => n.to === u || n.to === 'ALL');
    list.forEach(n => { if (n.to === u) n.read = true; });
    saveDB(db);
    res.json(list);
});

// ================= مسارات لوحة تحكم المطور المحمية =================
app.get('/api/admin/overview', requireAdmin, (req, res) => {
    const db = loadDB();
    const adminMessages = db.messages.filter(m => m.from === 'Mi' || m.to === 'Mi');
    res.json({
        onlineCount: onlineUsers.size,
        users: db.users.map(({ password, ...u }) => u),
        adminMessages
    });
});

app.post('/api/admin/freeze', requireAdmin, (req, res) => {
    const db = loadDB();
    const user = db.users.find(u => u.username === req.body.username);
    if (user) {
        user.frozen = !!req.body.freeze;
        saveDB(db);
    }
    res.json({ ok: true });
});

app.delete('/api/admin/users/:username', requireAdmin, (req, res) => {
    const db = loadDB();
    const target = req.params.username;
    db.users = db.users.filter(u => u.username !== target);
    db.posts = db.posts.filter(p => p.username !== target);
    db.reels = db.reels.filter(r => r.username !== target);
    db.stories = db.stories.filter(s => s.username !== target);
    saveDB(db);
    res.json({ ok: true });
});

app.post('/api/admin/message', requireAdmin, (req, res) => {
    const db = loadDB();
    const msg = {
        id: Date.now().toString(),
        from: 'Mi',
        to: req.body.to,
        text: req.body.text,
        edited: false,
        deleted: false,
        time: nowFormatted()
    };
    db.messages.push(msg);
    saveDB(db);
    io.emit('message:new', msg);
    res.json({ ok: true });
});

app.post('/api/admin/broadcast', requireAdmin, (req, res) => {
    const db = loadDB();
    const notif = {
        id: Date.now().toString(),
        to: 'ALL',
        from: 'Mi',
        text: req.body.text,
        time: nowFormatted(),
        read: false
    };
    db.notifications.unshift(notif);
    saveDB(db);
    io.emit('notification:new', notif);
    res.json({ ok: true });
});

// Socket.io للحالة المباشرة
io.on('connection', (socket) => {
    socket.on('user:online', (username) => {
        socket.username = username;
        onlineUsers.set(username, socket.id);
        io.emit('admin:refresh');
    });

    socket.on('chat:typing', (data) => {
        io.emit('chat:typing', data);
    });

    socket.on('disconnect', () => {
        if (socket.username) {
            onlineUsers.delete(socket.username);
            const db = loadDB();
            const u = db.users.find(x => x.username === socket.username);
            if (u) {
                u.lastSeen = nowFormatted();
                saveDB(db);
            }
            io.emit('admin:refresh');
        }
    });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Mi Server running on port ${PORT}`));
