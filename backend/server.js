import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcrypt';
import sqlite3 from 'sqlite3';
import { open } from 'sqlite';

dotenv.config();
const app = express();
app.use(express.json());
app.use(cors({ origin: true, credentials: true }));

const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret';
const PORT = process.env.PORT || 8080;

// ---- DB ----
let db;
(async () => {
  db = await open({ filename: './data.sqlite', driver: sqlite3.Database });
  await db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      pass_hash TEXT NOT NULL,
      credits INTEGER NOT NULL DEFAULT 0,
      is_admin INTEGER NOT NULL DEFAULT 0,
      game_mode TEXT
    );
    CREATE TABLE IF NOT EXISTS tickets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      subject TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS ticket_messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ticket_id INTEGER NOT NULL,
      user_id INTEGER,
      message TEXT NOT NULL,
      is_staff INTEGER NOT NULL DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (ticket_id) REFERENCES tickets(id) ON DELETE CASCADE,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );
  `);
  const admin = await db.get('SELECT * FROM users WHERE username=?', ['admin']);
  if (!admin) {
    const hash = await bcrypt.hash('admin123', 10);
    await db.run('INSERT INTO users (username, pass_hash, is_admin, credits) VALUES (?,?,1,0)', ['admin', hash]);
    console.log('Admin created -> username: admin, password: admin123');
  }
})();

function auth(req, res, next){
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Yetki yok' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch(err){ return res.status(401).json({ error: 'Geçersiz oturum' }); }
}

// -------- Auth --------
app.post('/api/auth/register', async (req,res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Zorunlu alanlar eksik' });
  const exists = await db.get('SELECT id FROM users WHERE username=?', [username]);
  if (exists) return res.status(400).json({ error: 'Kullanıcı adı kullanımda' });
  const hash = await bcrypt.hash(password, 10);
  await db.run('INSERT INTO users (username, pass_hash) VALUES (?,?)', [username, hash]);
  res.json({ ok:true });
});

app.post('/api/auth/login', async (req,res) => {
  const { username, password } = req.body;
  const u = await db.get('SELECT * FROM users WHERE username=?', [username]);
  if (!u) return res.status(400).json({ error: 'Kullanıcı bulunamadı' });
  const ok = await bcrypt.compare(password, u.pass_hash);
  if (!ok) return res.status(400).json({ error: 'Şifre hatalı' });
  const token = jwt.sign({ id: u.id, username: u.username, is_admin: !!u.is_admin }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token });
});

// Oyun doğrulaması (tek şifre)
app.post('/api/auth/verify', async (req,res) => {
  const { username, password } = req.body;
  const u = await db.get('SELECT * FROM users WHERE username=?', [username]);
  if (!u) return res.json({ ok:false });
  const ok = await bcrypt.compare(password, u.pass_hash);
  res.json({ ok });
});

// -------- User --------
app.get('/api/user/me', auth, async (req,res) => {
  const u = await db.get('SELECT id, username, credits, is_admin, game_mode FROM users WHERE id=?', [req.user.id]);
  res.json(u);
});

app.post('/api/user/update', auth, async (req,res) => {
  const { game_mode } = req.body;
  await db.run('UPDATE users SET game_mode=? WHERE id=?', [game_mode, req.user.id]);
  res.json({ ok:true });
});

// -------- Tickets --------
app.get('/api/tickets', auth, async (req,res) => {
  const all = req.query.all === '1' && req.user.is_admin;
  const rows = await db.all(all ?
    `SELECT t.*, u.username FROM tickets t JOIN users u ON u.id=t.user_id ORDER BY t.created_at DESC`
    : `SELECT t.*, ? AS username FROM tickets t WHERE t.user_id=? ORDER BY t.created_at DESC`,
    all ? [] : [req.user.username, req.user.id]
  );
  const out = [];
  for (const t of rows){
    const messages = await db.all('SELECT id,message,is_staff,created_at FROM ticket_messages WHERE ticket_id=? ORDER BY id', [t.id]);
    out.push({ id:t.id, subject:t.subject, status:t.status, username:t.username, messages });
  }
  res.json(out);
});

app.post('/api/tickets', auth, async (req,res) => {
  const { subject, message } = req.body;
  if (!subject || !message) return res.status(400).json({ error: 'Konu ve mesaj zorunlu' });
  const r = await db.run('INSERT INTO tickets (user_id, subject) VALUES (?,?)', [req.user.id, subject]);
  await db.run('INSERT INTO ticket_messages (ticket_id, user_id, message, is_staff) VALUES (?,?,?,0)', [r.lastID, req.user.id, message]);
  res.json({ ok:true, id:r.lastID });
});

app.post('/api/tickets/:id/reply', auth, async (req,res) => {
  const id = Number(req.params.id);
  const { message, staff } = req.body;
  if (!message) return res.status(400).json({ error: 'Mesaj zorunlu' });
  const t = await db.get('SELECT * FROM tickets WHERE id=?', [id]);
  if (!t) return res.status(404).json({ error: 'Bulunamadı' });
  if (t.user_id !== req.user.id && !req.user.is_admin) return res.status(403).json({ error: 'Yetki yok' });
  await db.run('INSERT INTO ticket_messages (ticket_id, user_id, message, is_staff) VALUES (?,?,?,?)', [id, req.user.id, message, staff ? 1 : 0]);
  res.json({ ok:true });
});

// -------- Admin --------
app.post('/api/admin/credits', auth, async (req,res) => {
  if (!req.user.is_admin) return res.status(403).json({ error: 'Admin gerekli' });
  const { username, amount } = req.body;
  if (!username || !amount) return res.status(400).json({ error: 'Parametreler eksik' });
  const u = await db.get('SELECT * FROM users WHERE username=?', [username]);
  if (!u) return res.status(404).json({ error: 'Kullanıcı yok' });
  const newCredits = (u.credits || 0) + Number(amount);
  await db.run('UPDATE users SET credits=? WHERE id=?', [newCredits, u.id]);
  res.json({ ok:true, username: u.username, credits: newCredits });
});

// -------- Shopier Callback (opsiyonel) --------
app.post('/api/shopier/callback', async (req,res) => {
  const { username, amount } = req.body || {};
  if (!username || !amount) return res.status(400).json({ error: 'Eksik veri' });
  const u = await db.get('SELECT * FROM users WHERE username=?', [username]);
  if (!u) return res.status(404).json({ error: 'Kullanıcı yok' });
  const newCredits = (u.credits || 0) + Number(amount);
  await db.run('UPDATE users SET credits=? WHERE id=?', [newCredits, u.id]);
  res.json({ ok:true });
});

app.listen(PORT, () => console.log('LostPlace API running on :' + PORT));
