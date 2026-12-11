const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const app = express();
const PORT = process.env.PORT || 3000;
const TOKEN_SECRET = process.env.TOKEN_SECRET || 'skillbridge-capstone-secret-key-2026';

// Database path (supports Render disk or local file)
const dbPath = process.env.DB_PATH || path.join(__dirname, 'capstone.db');
const db = new DatabaseSync(dbPath);
db.exec('PRAGMA foreign_keys = ON;');

// Schema: users + user-scoped tasks
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL CHECK(length(trim(title)) > 0),
    category TEXT NOT NULL DEFAULT 'General',
    priority TEXT NOT NULL CHECK(priority IN ('Low', 'Medium', 'High')) DEFAULT 'Medium',
    completed INTEGER NOT NULL CHECK(completed IN (0, 1)) DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Password Hashing (salted scrypt)
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = stored.split(':');
  const hashBuffer = crypto.scryptSync(password, salt, 64);
  const keyBuffer = Buffer.from(key, 'hex');
  return crypto.timingSafeEqual(hashBuffer, keyBuffer);
}

// Signed Session Token Helpers
function createToken(user) {
  const payload = Buffer.from(JSON.stringify({ id: user.id, username: user.username })).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('base64url');
  if (sig !== expectedSig) return null;
  try {
    return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

// Auth Middleware
function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  const user = verifyToken(token);
  if (!user) return res.status(401).json({ error: 'Unauthorized. Please sign in.' });
  req.user = user;
  next();
}

// --- AUTH ROUTES ---
app.post('/api/register', (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || username.trim().length < 3 || username.trim().length > 30) {
    return res.status(400).json({ error: 'Username must be 3–30 characters.' });
  }
  if (typeof password !== 'string' || password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  }

  const cleanUsername = username.trim();
  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(cleanUsername);
  if (existing) return res.status(409).json({ error: 'Username already taken.' });

  const passwordHash = hashPassword(password);
  const result = db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)').run(cleanUsername, passwordHash);

  const user = { id: Number(result.lastInsertRowid), username: cleanUsername };
  res.status(201).json({ token: createToken(user), user });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Username and password are required.' });
  }

  const userRow = db.prepare('SELECT * FROM users WHERE username = ?').get(username.trim());
  if (!userRow || !verifyPassword(password, userRow.password_hash)) {
    return res.status(401).json({ error: 'Invalid username or password.' });
  }

  const user = { id: userRow.id, username: userRow.username };
  res.status(200).json({ token: createToken(user), user });
});

// --- USER-SCOPED TASK ROUTES ---
const ALLOWED_PRIORITIES = ['Low', 'Medium', 'High'];

app.get('/api/tasks', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM tasks WHERE user_id = ? ORDER BY id DESC').all(req.user.id);
  res.status(200).json(rows.map(r => ({ ...r, completed: Boolean(r.completed) })));
});

app.post('/api/tasks', requireAuth, (req, res) => {
  const { title, category = 'General', priority = 'Medium' } = req.body;
  if (typeof title !== 'string' || title.trim().length < 2 || title.trim().length > 100) {
    return res.status(400).json({ error: 'Title must be 2–100 characters.' });
  }
  if (!ALLOWED_PRIORITIES.includes(priority)) {
    return res.status(400).json({ error: 'Invalid priority.' });
  }

  const result = db.prepare(
    'INSERT INTO tasks (user_id, title, category, priority) VALUES (?, ?, ?, ?)'
  ).run(req.user.id, title.trim(), String(category).trim().slice(0, 40) || 'General', priority);

  const created = db.prepare('SELECT * FROM tasks WHERE id = ?').get(result.lastInsertRowid);
  res.status(201).json({ ...created, completed: Boolean(created.completed) });
});

app.put('/api/tasks/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare('SELECT * FROM tasks WHERE id = ? AND user_id = ?').get(id, req.user.id);
  if (!existing) return res.status(404).json({ error: 'Task not found.' });

  const completed = req.body.completed !== undefined ? (req.body.completed ? 1 : 0) : existing.completed;
  db.prepare('UPDATE tasks SET completed = ? WHERE id = ? AND user_id = ?').run(completed, id, req.user.id);

  const updated = db.prepare('SELECT * FROM tasks WHERE id = ?').get(id);
  res.status(200).json({ ...updated, completed: Boolean(updated.completed) });
});

app.delete('/api/tasks/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const result = db.prepare('DELETE FROM tasks WHERE id = ? AND user_id = ?').run(id, req.user.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Task not found.' });
  res.status(200).json({ message: 'Task deleted', id });
});

app.listen(PORT, () => {
  console.log(`Capstone Auth App running on port ${PORT}`);
});