// Hala Chat - free server (signalling only)
// Rooms, mic seats, text chat and gifts are shared in memory.
// Voice itself is peer-to-peer WebRTC: this server only exchanges
// offers/answers/ICE candidates between users in the same room.
const express = require('express');
const http = require('http');
const cors = require('cors');
const crypto = require('crypto');
const { Server } = require('socket.io');

const app = express();
app.use(cors());
app.use(express.json({ limit: '2mb' }));
const PORT = process.env.PORT || 3000;

const rooms = {}; // roomId -> { users: Map<socketId, {name, seat, meta}>, seats: Array(8) }
const MAX_SEATS = 8;
const adminTokens = new Set();
const accounts = {}; // id -> {coins, name, updatedAt} (in-memory; survives app exit/re-entry while server runs)
let loginAttempts = [];

function sanitizeMeta(meta) {
  if (!meta || typeof meta !== 'object') return null;
  const out = {};
  for (const [k, v] of Object.entries(meta).slice(0, 12)) {
    if (typeof v === 'string') out[String(k).slice(0, 30)] = v.slice(0, k === 'flag' ? 8 : 80);
    else if (typeof v === 'number' || typeof v === 'boolean') out[String(k).slice(0, 30)] = v;
  }
  return Object.keys(out).length ? out : null;
}

app.get('/', (req, res) => res.json({ ok: true, app: 'hala-chat-server', rooms: Object.keys(rooms) }));
app.get('/health', (req, res) => res.json({ ok: true }));

app.post('/admin-login', (req, res) => {
  const now = Date.now();
  loginAttempts = loginAttempts.filter(t => now - t < 60000);
  if (loginAttempts.length >= 10) return res.status(429).json({ ok: false, error: 'too many attempts' });
  loginAttempts.push(now);
  const expected = process.env.ADMIN_PASSWORD;
  if (!expected) return res.status(503).json({ ok: false, error: 'admin login not configured' });
  const given = String((req.body && req.body.password) || '').trim().replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d));
  const a = Buffer.from(given), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ ok: false, error: 'wrong password' });
  }
  const token = crypto.randomBytes(24).toString('hex');
  adminTokens.add(token);
  res.json({ ok: true, token });
});

app.get('/admin/users', (req, res) => {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!adminTokens.has(token)) return res.status(401).json({ ok: false, error: 'unauthorized' });
  const users = [];
  for (const [roomId, room] of Object.entries(rooms)) {
    for (const [id, u] of room.users.entries()) users.push({ id, roomId, ...u });
  }
  res.json({ ok: true, users });
});


app.get('/account/state', (req, res) => {
  const id = String(req.query.id || '').slice(0, 30);
  if (!id) return res.status(400).json({ ok: false, error: 'id required' });
  const a = accounts[id];
  res.json({ ok: true, id, coins: a ? a.coins : null, name: a ? a.name : null, photo: a ? (a.photo || null) : null, updatedAt: a ? (a.updatedAt || null) : null });
});

app.post('/account/state', (req, res) => {
  const id = String((req.body && req.body.id) || '').slice(0, 30);
  if (!id) return res.status(400).json({ ok: false, error: 'id required' });
  const coins = Number(req.body.coins);
  if (!Number.isFinite(coins) || coins < 0 || coins > 1e12) return res.status(400).json({ ok: false, error: 'invalid coins' });
  let photo = accounts[id] ? (accounts[id].photo || null) : null;
  if ('photo' in req.body) {
    const ph = req.body.photo;
    if (ph === null) photo = null;
    else if (typeof ph === 'string' && /^data:image\/(jpeg|png|webp|gif);base64,/.test(ph) && ph.length < 900000) photo = ph;
    else return res.status(400).json({ ok: false, error: 'invalid photo' });
  }
  accounts[id] = { coins: Math.floor(coins), name: String(req.body.name || '').slice(0, 30) || null, photo, updatedAt: Number(req.body.updatedAt) || Date.now() };
  res.json({ ok: true, id, coins: accounts[id].coins, name: accounts[id].name, photo: accounts[id].photo, updatedAt: accounts[id].updatedAt });
});

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*', methods: ['GET', 'POST'] }, maxHttpBufferSize: 1e6 });

function getRoom(roomId) {
  if (!rooms[roomId]) rooms[roomId] = { users: new Map(), seats: Array(MAX_SEATS).fill(null) };
  return rooms[roomId];
}

io.on('connection', (socket) => {
  let currentRoom = null;
  let userName = 'ضيف';

  socket.on('join-room', (payload = {}) => {
    const { roomId, name, meta } = payload;
    if (!roomId) return;
    userName = String(name || 'ضيف').slice(0, 30);
    currentRoom = String(roomId).slice(0, 80);
    socket.join(currentRoom);
    const room = getRoom(currentRoom);
    const cleanMeta = sanitizeMeta(meta);
    room.users.set(socket.id, { name: userName, seat: null, meta: cleanMeta });
    socket.to(currentRoom).emit('user-joined', { id: socket.id, name: userName, meta: cleanMeta });
    socket.emit('room-state', {
      users: [...room.users.entries()].map(([id, u]) => ({ id, ...u })),
      seats: room.seats
    });
  });

  socket.on('user-meta', (meta) => {
    if (!currentRoom) return;
    const room = getRoom(currentRoom);
    const user = room.users.get(socket.id);
    if (!user) return;
    user.meta = sanitizeMeta(meta);
    io.to(currentRoom).emit('user-meta', { id: socket.id, name: userName, meta: user.meta });
  });

  socket.on('take-mic', ({ seat } = {}) => {
    if (!currentRoom || seat < 0 || seat >= MAX_SEATS) return;
    const room = getRoom(currentRoom);
    if (room.seats[seat]) return socket.emit('error', { message: 'المقعد مشغول' });
    const user = room.users.get(socket.id);
    if (!user) return;
    if (user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
    room.seats[seat] = socket.id;
    user.seat = seat;
    io.to(currentRoom).emit('seats', room.seats);
  });

  socket.on('leave-mic', () => {
    if (!currentRoom) return;
    const room = getRoom(currentRoom);
    const user = room.users.get(socket.id);
    if (!user) return;
    if (user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
    user.seat = null;
    io.to(currentRoom).emit('seats', room.seats);
  });

  socket.on('signal', ({ to, data } = {}) => {
    if (to) io.to(to).emit('signal', { from: socket.id, data });
  });

  socket.on('chat', (payload = {}) => {
    if (!currentRoom) return;
    const msg = { id: socket.id, name: userName, text: String(payload.text || '').slice(0, 500), at: Date.now() };
    if (typeof payload.image === 'string' && payload.image.startsWith('data:image/') && payload.image.length < 800000) {
      msg.image = payload.image;
    }
    io.to(currentRoom).emit('chat', msg);
  });

  socket.on('gift', ({ to, gift, price } = {}) => {
    if (!currentRoom) return;
    io.to(currentRoom).emit('gift', { from: socket.id, fromName: userName, to, gift, price, at: Date.now() });
  });

  socket.on('disconnect', () => {
    if (!currentRoom) return;
    const room = rooms[currentRoom];
    if (!room) return;
    const user = room.users.get(socket.id);
    if (user && user.seat !== null && user.seat !== undefined) room.seats[user.seat] = null;
    room.users.delete(socket.id);
    socket.to(currentRoom).emit('user-left', { id: socket.id, name: userName });
    if (room.users.size === 0) delete rooms[currentRoom];
  });
});

server.listen(PORT, () => console.log('Hala Chat server on port ' + PORT));
