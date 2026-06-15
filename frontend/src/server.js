require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const cors = require('cors');
const morgan = require('morgan');
const { Pool } = require('pg');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// ── Conexión PostgreSQL ───────────────────────────────────────
const pool = new Pool({
  host:     process.env.DB_HOST,
  port:     process.env.DB_PORT || 5432,
  database: process.env.DB_NAME,
  user:     process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  ssl:{rejectUnauthorized: false},
});

pool.on('connect', () => console.log('[DB] Conectado a PostgreSQL'));
pool.on('error',   (err) => console.error('[DB] Error:', err.message));

// ── Middlewares ───────────────────────────────────────────────
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json());
app.use(morgan('dev'));
app.use(express.static(path.join(__dirname, '../public')));

// Rate limiting en login
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { error: 'Demasiados intentos. Espere 15 minutos.' }
});

// ── Middleware JWT ────────────────────────────────────────────
function authMiddleware(req, res, next) {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token requerido.' });
  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Token inválido.' });
    req.user = user;
    next();
  });
}

// ── LOGIN ─────────────────────────────────────────────────────
app.post('/api/auth/login', loginLimiter, async (req, res) => {
  const { username, password, mfa_token } = req.body;
  if (!username || !password)
    return res.status(400).json({ error: 'Faltan credenciales.' });

  try {
    const result = await pool.query(
      'SELECT * FROM users WHERE username = $1', [username]
    );
    if (result.rows.length === 0)
      return res.status(401).json({ error: 'Credenciales inválidas.' });

    const user = result.rows[0];
    const passOk = await bcrypt.compare(password, user.password_hash);
    if (!passOk) {
      await pool.query(
        'INSERT INTO audit_log (username, action, ip) VALUES ($1, $2, $3)',
        [username, 'LOGIN_FALLIDO', req.ip]
      );
      return res.status(401).json({ error: 'Credenciales inválidas.' });
    }

    // Verificar MFA si está activado
    if (user.mfa_enabled) {
      if (!mfa_token)
        return res.status(206).json({ mfa_required: true });
      const ok = speakeasy.totp.verify({
        secret: user.mfa_secret,
        encoding: 'base32',
        token: mfa_token,
        window: 1
      });
      if (!ok) return res.status(401).json({ error: 'Código MFA inválido.' });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '8h' }
    );

    await pool.query(
      'INSERT INTO audit_log (username, action, ip) VALUES ($1, $2, $3)',
      [username, 'LOGIN_OK', req.ip]
    );

    res.json({ token, user: { username: user.username, role: user.role } });
  } catch (err) {
    console.error('[Login]', err.message);
    res.status(500).json({ error: 'Error interno.' });
  }
});

// ── CONFIGURAR MFA ────────────────────────────────────────────
app.post('/api/auth/mfa/setup', authMiddleware, async (req, res) => {
  try {
    const secret = speakeasy.generateSecret({ name: `ACME-ERP (${req.user.username})` });
    await pool.query(
      'UPDATE users SET mfa_secret = $1 WHERE id = $2',
      [secret.base32, req.user.id]
    );
    const qr = await QRCode.toDataURL(secret.otpauth_url);
    res.json({ qr, secret: secret.base32 });
  } catch (err) {
    res.status(500).json({ error: 'Error generando MFA.' });
  }
});

app.post('/api/auth/mfa/enable', authMiddleware, async (req, res) => {
  const { mfa_token } = req.body;
  try {
    const result = await pool.query('SELECT mfa_secret FROM users WHERE id = $1', [req.user.id]);
    const ok = speakeasy.totp.verify({
      secret: result.rows[0].mfa_secret,
      encoding: 'base32',
      token: mfa_token,
      window: 1
    });
    if (!ok) return res.status(400).json({ error: 'Código MFA incorrecto.' });
    await pool.query('UPDATE users SET mfa_enabled = true WHERE id = $1', [req.user.id]);
    res.json({ message: 'MFA activado correctamente.' });
  } catch (err) {
    res.status(500).json({ error: 'Error activando MFA.' });
  }
});

// ── PRODUCTOS ─────────────────────────────────────────────────
app.get('/api/productos', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM products ORDER BY id');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Error obteniendo productos.' });
  }
});

app.post('/api/productos', authMiddleware, async (req, res) => {
  const { nombre, descripcion, precio, stock } = req.body;
  if (!nombre || !precio)
    return res.status(400).json({ error: 'Nombre y precio son obligatorios.' });
  try {
    const result = await pool.query(
      'INSERT INTO products (nombre, descripcion, precio, stock) VALUES ($1,$2,$3,$4) RETURNING *',
      [nombre, descripcion || '', precio, stock || 0]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Error creando producto.' });
  }
});

// ── HEALTH CHECK ──────────────────────────────────────────────
app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', db: 'conectado', timestamp: new Date().toISOString() });
  } catch {
    res.status(503).json({ status: 'error', db: 'desconectado' });
  }
});

// ── SPA fallback ──────────────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '../public/index.html'));
});

app.listen(PORT, () => {
  console.log(`[ACME ERP] Servidor en puerto ${PORT}`);
});
