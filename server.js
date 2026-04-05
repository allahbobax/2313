import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import pg from 'pg';

const { Pool } = pg;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || "zALzLAHBOBAX228";
const DATABASE_URL = process.env.DATABASE_URL || "postgresql://bruno_7rj0_user:KNVWcMt1UXgLiAHTnOF3uBL0ZY04E20u@dpg-d7909cmdqaus73d9lq00-a.oregon-postgres.render.com/bruno_7rj0";

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// PostgreSQL connection
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: {
    rejectUnauthorized: false
  }
});

// Initialize database
async function initDatabase() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS licenses (
        key VARCHAR(15) PRIMARY KEY,
        expires_at TIMESTAMP NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        hwid VARCHAR(255)
      )
    `);
    console.log('Database initialized');
  } catch (err) {
    console.error('Database init error:', err);
  } finally {
    client.release();
  }
}

initDatabase();

app.get('/api/verify', async (req, res) => {
  const apiKey = req.headers['x-api-key'];
  const hwid = req.headers['x-hwid'];
  
  if (!apiKey) {
    return res.status(401).json({ valid: false });
  }

  try {
    const result = await pool.query(
      'SELECT * FROM licenses WHERE key = $1',
      [apiKey]
    );

    if (result.rows.length === 0) {
      return res.status(403).json({ valid: false });
    }

    const license = result.rows[0];

    // Проверка срока действия
    const now = new Date();
    const expiresAt = new Date(license.expires_at);
    
    if (now > expiresAt) {
      return res.status(403).json({ valid: false, expired: true });
    }

    // Проверка HWID только если он передан (из клиента)
    if (hwid) {
      // Если HWID уже привязан
      if (license.hwid) {
        if (license.hwid !== hwid) {
          return res.status(403).json({ valid: false });
        }
      } else {
        // Первое использование - привязываем к устройству
        await pool.query(
          'UPDATE licenses SET hwid = $1 WHERE key = $2',
          [hwid, apiKey]
        );
        license.hwid = hwid;
      }
    }

    res.json({
      valid: true,
      expires_at: license.expires_at,
      hwid: license.hwid
    });
  } catch (err) {
    console.error('Verify error:', err);
    res.status(500).json({ valid: false });
  }
});

app.post('/api/admin/generate', async (req, res) => {
  const adminKey = req.headers['x-admin-key'];
  
  if (adminKey !== ADMIN_KEY) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const { days = 30 } = req.body;
  
  const key = generateKey();
  const expiresAt = new Date();
  expiresAt.setDate(expiresAt.getDate() + days);

  try {
    await pool.query(
      'INSERT INTO licenses (key, expires_at, hwid) VALUES ($1, $2, $3)',
      [key, expiresAt, null]
    );

    res.json({
      key,
      expires_at: expiresAt.toISOString()
    });
  } catch (err) {
    console.error('Generate error:', err);
    res.status(500).json({ error: 'Failed to generate key' });
  }
});

app.get('/api/admin/list', async (req, res) => {
  const adminKey = req.headers['x-admin-key'];
  
  if (adminKey !== ADMIN_KEY) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  try {
    const result = await pool.query(
      'SELECT * FROM licenses ORDER BY created_at DESC'
    );

    const licenses = result.rows.map(row => ({
      key: row.key,
      expires_at: row.expires_at,
      created_at: row.created_at,
      hwid: row.hwid
    }));

    res.json({ licenses });
  } catch (err) {
    console.error('List error:', err);
    res.status(500).json({ error: 'Failed to list licenses' });
  }
});

function generateKey() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let key = '';
  for (let i = 0; i < 15; i++) {
    key += chars[Math.floor(Math.random() * chars.length)];
  }
  return key;
}

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  console.log(`Web interface: http://localhost:${PORT}`);
});
