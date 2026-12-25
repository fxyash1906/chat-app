const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const db = new DatabaseSync('chat.db');
db.exec(`
CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender TEXT NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL);
`);

// Add the picture column to databases created by the older version
if (!db.prepare('PRAGMA table_info(users)').all().some(c => c.name === 'avatar'))
  db.exec('ALTER TABLE users ADD COLUMN avatar TEXT');

const app = express();
app.use(express.json());
app.use(express.static('public'));
const server = http.createServer(app);
const io = new Server(server);

const sessions = new Map(); // token -> username (cleared on restart)
const online = new Map();   // username -> number of open tabs

function startSession(res, username) {
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, username);
  res.json({ token, username });
}

function readLogin(req) {
  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  return { username, password };
}

app.post('/register', (req, res) => {
  const { username, password } = readLogin(req);
  if (!username || username.length > 20 || password.length < 6)
    return res.status(400).json({ error: 'Enter a name (up to 20 letters) and a password of 6+ characters.' });
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username))
    return res.status(409).json({ error: 'That name is taken. Try logging in.' });
  if (db.prepare('SELECT COUNT(*) AS n FROM users').get().n >= 2)
    return res.status(403).json({ error: 'This chat already has 2 people.' });
  db.prepare('INSERT INTO users (username, password) VALUES (?, ?)').run(username, bcrypt.hashSync(password, 10));
  startSession(res, username);
});

app.post('/login', (req, res) => {
  const { username, password } = readLogin(req);
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user || !bcrypt.compareSync(password, user.password))
    return res.status(401).json({ error: 'Wrong name or password.' });
  startSession(res, username);
});

// Only logged-in users may open a WebSocket
io.use((socket, next) => {
  const username = sessions.get(socket.handshake.auth.token);
  if (!username) return next(new Error('unauthorized'));
  socket.data.username = username;
  next();
});

function sendPresence() {
  const users = db.prepare('SELECT username, avatar FROM users').all();
  io.emit('presence', users.map(u => ({ username: u.username, avatar: u.avatar, online: online.has(u.username) })));
}

io.on('connection', socket => {
  const me = socket.data.username;
  online.set(me, (online.get(me) || 0) + 1);
  sendPresence();

  const history = db.prepare('SELECT * FROM messages ORDER BY id DESC LIMIT 100').all().reverse();
  socket.emit('history', history);

  socket.on('message', text => {
    const body = String(text || '').trim().slice(0, 1000);
    if (!body) return;
    const created_at = Date.now();
    const { lastInsertRowid } = db.prepare(
      'INSERT INTO messages (sender, body, created_at) VALUES (?, ?, ?)').run(me, body, created_at);
    io.emit('message', { id: Number(lastInsertRowid), sender: me, body, created_at });
  });

  socket.on('avatar', data => {
    // accept only a small JPEG made by the page
    if (typeof data !== 'string' || data.length > 100000) return;
    if (!/^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(data)) return;
    db.prepare('UPDATE users SET avatar = ? WHERE username = ?').run(data, me);
    sendPresence();
  });

  socket.on('typing', isTyping => socket.broadcast.emit('typing', { username: me, isTyping: !!isTyping }));

  socket.on('disconnect', () => {
    socket.broadcast.emit('typing', { username: me, isTyping: false });
    const left = online.get(me) - 1;
    left ? online.set(me, left) : online.delete(me);
    sendPresence();
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Chat running at http://localhost:${PORT}`));
