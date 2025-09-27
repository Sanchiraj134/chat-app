const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const mysql = require("mysql2");
const bcrypt = require("bcryptjs"); // use bcryptjs for Windows
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });

const SECRET_KEY = "your_secret_key"; // change this to a long random string

app.use(cors());
app.use(express.json());
app.use(express.static("public"));

// MySQL pool (stable for multiple users)
const db = mysql.createPool({
  host: "localhost",
  user: "root",
  password: "Sanchi@2930",
  database: "chatdb",
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});



// Signup
app.post("/signup", async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.json({ message: "All fields required" });

  const hashed = await bcrypt.hash(password, 10);
  db.query("INSERT INTO users (username, password) VALUES (?, ?)", [username, hashed], (err) => {
    if (err) return res.json({ message: "Username already exists" });
    res.json({ message: "Signup successful! Please login." });
  });
});

// Login
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  db.query("SELECT * FROM users WHERE username = ?", [username], async (err, results) => {
    if (err || results.length === 0) return res.json({ message: "Invalid credentials" });

    const valid = await bcrypt.compare(password, results[0].password);
    if (!valid) return res.json({ message: "Invalid credentials" });

    const token = jwt.sign({ username }, SECRET_KEY, { expiresIn: "1h" });
    res.json({ token });
  });
});

// Fetch messages
app.get("/messages/:room", (req, res) => {
  const room = req.params.room;
  db.query("SELECT * FROM messages WHERE room = ? ORDER BY timestamp ASC", [room], (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(results);
  });
});

// Socket.IO with JWT + Anonymous support
io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  const anonUser = socket.handshake.auth?.user || socket.handshake.query?.user;

  if (token) {
    try {
      const user = jwt.verify(token, SECRET_KEY);
      socket.user = user;
      return next();
    } catch {
      return next(new Error("Authentication error"));
    }
  }

  if (anonUser) {
    socket.user = { username: anonUser };
    return next();
  }

  return next(new Error("Authentication required"));
});

io.on("connection", (socket) => {
  console.log("User connected:", socket.user.username);

  socket.on("join room", ({ room }) => {
    socket.join(room);
    console.log(`${socket.user.username} joined room: ${room}`);
    socket.to(room).emit("chat message", { user: "System", msg: `${socket.user.username} joined the chat` });
  });

  socket.on("chat message", ({ room, msg }) => {
    db.query("INSERT INTO messages (room, user, message) VALUES (?, ?, ?)", [room, socket.user.username, msg]);
    io.to(room).emit("chat message", { user: socket.user.username, msg });
  });

  socket.on("disconnect", () => {
    console.log("User disconnected:", socket.user.username);
  });
});

const PORT = 3000;
server.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
