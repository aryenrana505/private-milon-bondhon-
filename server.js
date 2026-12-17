const express = require("express");
const session = require("express-session");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const path = require("path");

const app = express();
app.set("trust proxy", 1);

const db = new Database(process.env.DB_FILE || "data.sqlite");
const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY;

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  phone TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  adult_confirmed INTEGER NOT NULL DEFAULT 1,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id INTEGER NOT NULL,
  recipient_id INTEGER NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

app.use(express.json({ limit: "20kb" }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 100 }));
app.use(session({
  secret: process.env.SESSION_SECRET || "change-this-before-deploying",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));
app.use(express.static(path.join(__dirname, "public")));

const requireLogin = (req, res, next) =>
  req.session.userId ? next() : res.status(401).json({ error: "আগে লগইন করো।" });

function cleanPhone(value) {
  return String(value || "").replace(/[\s()-]/g, "");
}

app.post("/api/register", async (req, res) => {
  const name = String(req.body?.name || "").trim();
  const phone = cleanPhone(req.body?.phone);
  const password = String(req.body?.password || "");

  if (!name || !phone || !password) {
    return res.status(400).json({ error: "নাম, মোবাইল নম্বর ও পাসওয়ার্ড দাও।" });
  }
  if (name.length > 60) {
    return res.status(400).json({ error: "নাম ৬০ অক্ষরের মধ্যে রাখো।" });
  }
  if (!/^[0-9+]{8,16}$/.test(phone)) {
    return res.status(400).json({ error: "সঠিক মোবাইল নম্বর দাও।" });
  }
  if (!/^[0-9]{6}$/.test(password)) {
    return res.status(400).json({ error: "পাসওয়ার্ড ঠিক ৬ সংখ্যার হতে হবে।" });
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    const info = db.prepare(
      "INSERT INTO users(name, phone, password_hash, adult_confirmed) VALUES(?,?,?,1)"
    ).run(name, phone, hash);
    req.session.userId = Number(info.lastInsertRowid);
    res.json({ ok: true, name });
  } catch (err) {
    if (String(err.code || "").includes("SQLITE_CONSTRAINT")) {
      return res.status(409).json({ error: "এই নম্বর দিয়ে আগে অ্যাকাউন্ট খোলা হয়েছে। লগইন করো।" });
    }
    res.status(500).json({ error: "এখন অ্যাকাউন্ট তৈরি হচ্ছে না। একটু পরে চেষ্টা করো।" });
  }
});

app.post("/api/login", async (req, res) => {
  const phone = cleanPhone(req.body?.phone);
  const password = String(req.body?.password || "");
  const user = db.prepare("SELECT * FROM users WHERE phone=?").get(phone);

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "মোবাইল নম্বর বা পাসওয়ার্ড সঠিক নয়।" });
  }
  req.session.userId = user.id;
  res.json({ ok: true, name: user.name });
});

app.post("/api/logout", (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/me", requireLogin, (req, res) => {
  const user = db.prepare("SELECT id,name,phone FROM users WHERE id=?").get(req.session.userId);
  res.json(user);
});

app.get("/api/users", requireLogin, (req, res) => {
  const users = db.prepare("SELECT id,name FROM users WHERE id<>? ORDER BY name").all(req.session.userId);
  res.json(users);
});

app.get("/api/messages/:id", requireLogin, (req, res) => {
  const other = Number(req.params.id);
  const rows = db.prepare(`
    SELECT m.id,m.sender_id,m.recipient_id,m.body,m.created_at,u.name AS sender_name
    FROM messages m JOIN users u ON u.id=m.sender_id
    WHERE (m.sender_id=? AND m.recipient_id=?) OR (m.sender_id=? AND m.recipient_id=?)
    ORDER BY m.id LIMIT 200
  `).all(req.session.userId, other, other, req.session.userId);
  res.json(rows);
});

app.post("/api/messages", requireLogin, (req, res) => {
  const recipientId = Number(req.body?.recipientId);
  const body = String(req.body?.body || "").trim();
  if (!Number.isInteger(recipientId) || recipientId < 1 || !body || body.length > 1000) {
    return res.status(400).json({ error: "মেসেজটি ঠিক করো।" });
  }
  const target = db.prepare("SELECT id FROM users WHERE id=?").get(recipientId);
  if (!target || recipientId === req.session.userId) {
    return res.status(404).json({ error: "ব্যবহারকারী পাওয়া যায়নি।" });
  }
  db.prepare("INSERT INTO messages(sender_id,recipient_id,body) VALUES(?,?,?)")
    .run(req.session.userId, recipientId, body);
  res.json({ ok: true });
});

app.get("/api/admin/users", (req, res) => {
  if (!ADMIN_KEY || req.get("x-admin-key") !== ADMIN_KEY) {
    return res.status(403).json({ error: "অনুমতি নেই।" });
  }
  res.json(db.prepare("SELECT id,name,phone,created_at FROM users ORDER BY id DESC").all());
});

app.listen(PORT, () => console.log(`প্রাইভেট মিলন বন্ধন চলছে: ${PORT}`));
