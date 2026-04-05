import express from 'express';

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || "zALzLAHBOBAX228";

app.use(express.json());

const licenses = new Map();

app.get('/api/verify', (req, res) => {
  const apiKey = req.headers['x-api-key'];
  const hwid = req.headers['x-hwid'];
  
  if (!apiKey) {
    return res.status(401).json({ valid: false });
  }

  const license = licenses.get(apiKey);
  
  if (!license) {
    return res.status(403).json({ valid: false });
  }

  // Проверка HWID - привязка к устройству
  if (license.hwid) {
    if (license.hwid !== hwid) {
      return res.status(403).json({ valid: false });
    }
  } else if (hwid) {
    // Первое использование - привязываем к устройству
    license.hwid = hwid;
    licenses.set(apiKey, license);
  }

  const now = new Date();
  const expiresAt = new Date(license.expires_at);
  
  if (now > expiresAt) {
    return res.status(403).json({ valid: false });
  }

  res.json({
    valid: true,
    expires_at: license.expires_at,
    hwid: license.hwid
  });
});

app.post('/api/admin/generate', (req, res) => {
  const adminKey = req.headers['x-admin-key'];
  
  if (adminKey !== ADMIN_KEY) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const { days = 30 } = req.body;
  
  const key = generateKey();
  const expiresAt = new Date();
  expiresAt.setDate(expiresAt.getDate() + days);
  
  licenses.set(key, {
    expires_at: expiresAt.toISOString(),
    created_at: new Date().toISOString(),
    hwid: null
  });

  res.json({
    key,
    expires_at: expiresAt.toISOString()
  });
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
});
