// Hala Chat - free server (signalling only)
// Rooms, mic seats, text chat and gifts are shared in memory.
// Voice itself is peer-to-peer WebRTC: this server only exchanges
// offers/answers/ICE candidates between users in the same room.
// Deploy free on Render (see README.md). Needs HTTPS in production
// for microphone access.
const express = require('express');
const http = require('http');
const cors = require('cors');
const { Server } = require('socket.io');

const app = express();
app.use(cors());
app.use(express.json());
const PORT = process.env.PORT || 3000;

app.get('/', (req, res) => res.json({ ok: true, app: 'hala-chat-server', rooms: Object.keys(rooms) }));
app.get('/health', (req, res) => res.json({ ok: true }));

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*', methods: ['GET', 'POST'] } });

const rooms = {}; // roomId -> { users: Map<socketId, {name, seat}>, seats: Array(8) }
const MAX_SEATS = 8;

function getRoom(roomId) {
  if (!rooms[roomId]) rooms[roomId] = { users: new Map(), seats: Array(MAX_SEATS).fill(null) };
  return rooms[roomId];
}

io.on('connection', (socket) => {
  console.log('connected', socket.id);
  let currentRoom = null;
  let userName = 'ضيف';

  socket.on('join-room', ({ roomId, name }) => {
    userName = (name || 'ضيف').slice(0, 30);
    currentRoom = roomId;
    socket.join(roomId);
    const room = getRoom(roomId);
    room.users.set(socket.id, { name: userName, seat: null });
    socket.to(roomId).emit('user-joined', { id: socket.id, name: userName });
    socket.emit('room-state', {
      users: [...room.users.entries()].map(([id, u]) => ({ id, ...u })),
      seats: room.seats
    });
  });

  socket.on('take-mic', ({ seat }) => {
    if (!currentRoom || seat < 0 || seat >= MAX_SEATS) return;
    const room = getRoom(currentRoom);
    if (room.seats[seat]) return socket.emit('error', { message: 'المقعد مشغول' });
    const old = room.users.get(socket.id)?.seat;
    if (old !== null && old !== undefined) room.seats[old] = null;
    room.seats[seat] = socket.id;
    room.users.get(socket.id).seat = seat;
    io.to(currentRoom).emit('seats', room.seats);
  });

  socket.on('leave-mic', () => {
    if (!currentRoom) return;
    const room = getRoom(currentRoom);
    const seat = room.users.get(socket.id)?.seat;
    if (seat !== null && seat !== undefined) room.seats[seat] = null;
    room.users.get(socket.id).seat = null;
    io.to(currentRoom).emit('seats', room.seats);
  });

  // WebRTC signalling
  socket.on('signal', ({ to, data }) => {
    io.to(to).emit('signal', { from: socket.id, data });
  });

  socket.on('chat', ({ text }) => {
    if (!currentRoom) return;
    io.to(currentRoom).emit('chat', { id: socket.id, name: userName, text: String(text).slice(0, 500), at: Date.now() });
  });

  socket.on('gift', ({ to, gift, price }) => {
    if (!currentRoom) return;
    io.to(currentRoom).emit('gift', { from: socket.id, fromName: userName, to, gift, price, at: Date.now() });
  });

  socket.on('disconnect', () => {
    if (!currentRoom) return;
    const room = rooms[currentRoom];
    if (!room) return;
    const seat = room.users.get(socket.id)?.seat;
    if (seat !== null && seat !== undefined) room.seats[seat] = null;
    room.users.delete(socket.id);
    socket.to(currentRoom).emit('user-left', { id: socket.id, name: userName });
    if (room.users.size === 0) delete rooms[currentRoom];
  });
});

server.listen(PORT, () => console.log('Hala Chat server on port ' + PORT));
