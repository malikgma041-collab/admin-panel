const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'change-this-secret-please';
const COOKIE = 'mira_admin';
const DATA_FILE = path.join(__dirname, 'data.json');

let store;

async function initStore() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    const pool = new Pool({ connectionString: process.env.DATABASE_URL });
    await pool.query(`CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, fullname TEXT, phone TEXT, email TEXT UNIQUE,
      password TEXT, role TEXT DEFAULT 'customer', status TEXT DEFAULT 'active',
      createdat TIMESTAMPTZ DEFAULT NOW())`);
    store = {
      list: async () => (await pool.query('SELECT id,fullname,phone,email,role,status,createdat FROM users ORDER BY createdat DESC')).rows,
      get: async id => (await pool.query('SELECT * FROM users WHERE id=$1', [id])).rows[0] || null,
      getByEmail: async em => (await pool.query('SELECT * FROM users WHERE email=$1', [em.toLowerCase()])).rows[0] || null,
      insert: async u => { await pool.query('INSERT INTO users(id,fullname,phone,email,password,role,status) VALUES($1,$2,$3,$4,$5,$6,$7)', [u.id, u.fullname, u.phone, u.email, u.password, u.role, u.status]); },
      update: async (id, f) => { await pool.query('UPDATE users SET fullname=$2,phone=$3,email=$4,role=$5,status=$6 WHERE id=$1', [id, f.fullname, f.phone, f.email, f.role, f.status]); },
      remove: async id => { await pool.query('DELETE FROM users WHERE id=$1', [id]); },
      count: async () => (await pool.query('SELECT COUNT(*)::int c FROM users')).rows[0].c
    };
    console.log('DB: Postgres');
  } else {
    const read = () => fs.existsSync(DATA_FILE) ? JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) : { users: [] };
    const write = d => fs.writeFileSync(DATA_FILE, JSON.stringify(d, null, 2));
    store = {
      list: async () => read().users,
      get: async id => read().users.find(u => u.id === id) || null,
      getByEmail: async em => read().users.find(u => u.email === em.toLowerCase()) || null,
      insert: async u => { const d = read(); d.users.push(u); write(d); },
      update: async (id, f) => { const d = read(); const i = d.users.findIndex(u => u.id === id); if (i > -1) { d.users[i] = { ...d.users[i], ...f }; write(d); } },
      remove: async id => { const d = read(); d.users = d.users.filter(u => u.id !== id); write(d); },
      count: async () => read().users.length
    };
    console.log('DB: local JSON file');
  }
}

function auth(req, res, next) {
  const t = req.cookies[COOKIE];
  if (!t) return res.status(401).json({ error: 'login required' });
  try { req.user = jwt.verify(t, SECRET); next(); }
  catch (e) { res.status(401).json({ error: 'session expired, dobara login karein' }); }
}

async function requireAdmin(req, res, next) {
  const u = await store.get(req.user.uid);
  if (!u || u.role !== 'admin' || u.status === 'blocked') return res.status(403).json({ error: 'sirf admin' });
  next();
}

const clean = u => { const { password, ...rest } = u; return rest; };

app.get('/api/state', async (req, res) => res.json({ hasUsers: (await store.count()) > 0 }));

app.post('/api/setup', async (req, res) => {
  if ((await store.count()) > 0) return res.status(400).json({ error: 'pehle se set up hai' });
  const { email, password, fullname, phone } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'email aur password zaroori hain' });
  await store.insert({
    id: crypto.randomUUID(),
    fullname: fullname || 'Admin', phone: phone || '',
    email: email.toLowerCase(),
    password: await bcrypt.hash(password, 10),
    role: 'admin', status: 'active'
  });
  res.json({ ok: true });
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body || {};
  const u = await store.getByEmail((email || '').trim());
  if (!u || !(await bcrypt.compare(password || '', u.password))) return res.status(401).json({ error: 'email ya password ghalat hai' });
  if (u.status === 'blocked') return res.status(403).json({ error: 'yeh account block hai' });
  res.cookie(COOKIE, jwt.sign({ uid: u.id, role: u.role }, SECRET, { expiresIn: '7d' }), { httpOnly: true, sameSite: 'lax', maxAge: 7 * 24 * 3600 * 1000 });
  res.json({ ok: true, user: clean(u) });
});

app.post('/api/logout', (req, res) => { res.clearCookie(COOKIE); res.json({ ok: true }); });

app.get('/api/me', auth, async (req, res) => {
  const u = await store.get(req.user.uid);
  if (!u) return res.status(401).json({ error: 'user nahi mila' });
  res.json(clean(u));
});

app.get('/api/users', auth, requireAdmin, async (req, res) => {
  const rows = await store.list();
  res.json(rows.map(clean));
});

app.post('/api/users', auth, requireAdmin, async (req, res) => {
  const { fullname, phone, email, password, role } = req.body || {};
  if (!fullname || !email || !password) return res.status(400).json({ error: 'naam, email aur password zaroori hain' });
  if (await store.getByEmail(email.trim())) return res.status(400).json({ error: 'yeh email pehle se mojood hai' });
  await store.insert({
    id: crypto.randomUUID(), fullname, phone: phone || '', email: email.toLowerCase(),
    password: await bcrypt.hash(password, 10), role: role || 'customer', status: 'active'
  });
  res.json({ ok: true });
});

app.patch('/api/users/:id', auth, requireAdmin, async (req, res) => {
  const u = await store.get(req.params.id);
  if (!u) return res.status(404).json({ error: 'user nahi mila' });
  const { role, status, fullname, phone } = req.body || {};
  await store.update(req.params.id, {
    fullname: fullname ?? u.fullname, phone: phone ?? u.phone, email: u.email,
    role: role ?? u.role, status: status ?? u.status
  });
  res.json({ ok: true });
});

app.delete('/api/users/:id', auth, requireAdmin, async (req, res) => {
  if (req.params.id === req.user.uid) return res.status(400).json({ error: 'khud ko delete nahi kar sakte' });
  await store.remove(req.params.id);
  res.json({ ok: true });
});

initStore().then(() => app.listen(PORT, () => console.log('Listening on ' + PORT)));
