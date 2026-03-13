require('dotenv').config();
const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
app.use(cors({ origin: '*' }));
app.use(express.json());

// ==================== DATABASE POOL (Robust) ====================
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : undefined   // Required for TiDB Cloud
}).promise();

// Test DB connection on startup
pool.getConnection()
  .then(conn => {
    console.log('✅ MySQL Database Connected Successfully');
    conn.release();
  })
  .catch(err => {
    console.error('❌ DATABASE CONNECTION FAILED:', err.message);
    process.exit(1); // Stop server if DB is dead
  });

// Global error handler
const handleError = (res, err, status = 500) => {
  console.error('Server Error:', err.message);
  res.status(status).json({
    success: false,
    error: err.message || 'Internal server error'
  });
};

// ==================== AUTH MIDDLEWARE ====================
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ success: false, error: 'Access token required' });

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ success: false, error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
};

// ==================== HEALTH CHECK ====================
app.get('/health', (req, res) => {
  res.json({ status: 'ok', message: 'MidriftCashier Backend is running' });
});

// ==================== REGISTER ====================
app.post('/register', async (req, res) => {
  try {
    const { username, password, full_name, role = 'cashier' } = req.body;
    if (!username || !password || !full_name) {
      return res.status(400).json({ success: false, error: 'Username, password and full name required' });
    }
    if (password.length < 6) {
      return res.status(400).json({ success: false, error: 'Password must be at least 6 characters' });
    }

    const hash = await bcrypt.hash(password, 10);
    await pool.execute(
      'INSERT INTO users (username, password_hash, full_name, role) VALUES (?, ?, ?, ?)',
      [username, hash, full_name, role]
    );
    res.status(201).json({ success: true, message: 'User registered successfully' });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ success: false, error: 'Username already exists' });
    }
    handleError(res, err, 400);
  }
});

// ==================== LOGIN ====================
app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ success: false, error: 'Username and password required' });
    }

    const [rows] = await pool.execute('SELECT * FROM users WHERE username = ?', [username]);
    if (rows.length === 0) {
      return res.status(401).json({ success: false, error: 'User not found' });
    }

    const user = rows[0];
    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      return res.status(401).json({ success: false, error: 'Incorrect password' });
    }

    const token = jwt.sign(
      { id: user.id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      success: true,
      token,
      full_name: user.full_name,
      role: user.role
    });
  } catch (err) {
    handleError(res, err);
  }
});

// ==================== RECORD SALES (with validation) ====================
app.post('/sales', authenticateToken, async (req, res) => {
  try {
    const {
      sale_date,
      opening_balance = 0,
      cash_sales,
      non_cash_sales = 0,
      payouts = 0,
      closing_balance,
      notes = ''
    } = req.body;

    // Robust validation
    if (!sale_date || cash_sales === undefined || closing_balance === undefined) {
      return res.status(400).json({ success: false, error: 'sale_date, cash_sales and closing_balance are required' });
    }
    if (isNaN(cash_sales) || isNaN(closing_balance) || cash_sales < 0 || closing_balance < 0) {
      return res.status(400).json({ success: false, error: 'Cash sales and closing balance must be valid positive numbers' });
    }

    await pool.execute(
      `INSERT INTO daily_sales
       (user_id, sale_date, opening_balance, cash_sales, non_cash_sales, payouts, closing_balance, notes)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, sale_date, opening_balance, cash_sales, non_cash_sales, payouts, closing_balance, notes]
    );

    res.json({ success: true, message: 'Sales recorded successfully – variance auto-calculated' });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ success: false, error: 'You already recorded sales for this date' });
    }
    handleError(res, err);
  }
});

// ==================== MY SALES ====================
app.get('/sales/my', authenticateToken, async (req, res) => {
  try {
    const [rows] = await pool.execute(
      'SELECT * FROM daily_sales WHERE user_id = ? ORDER BY sale_date DESC',
      [req.user.id]
    );
    res.json({ success: true, data: rows });
  } catch (err) {
    handleError(res, err);
  }
});

// ==================== ALL SALES (ADMIN) ====================
app.get('/sales/all', authenticateToken, async (req, res) => {
  try {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ success: false, error: 'Admin access only' });
    }
    const [rows] = await pool.execute(
      `SELECT ds.*, u.full_name
       FROM daily_sales ds
       JOIN users u ON ds.user_id = u.id
       ORDER BY ds.sale_date DESC`
    );
    res.json({ success: true, data: rows });
  } catch (err) {
    handleError(res, err);
  }
});

// ==================== START SERVER ====================
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 MidriftCashier Backend running on http://localhost:${PORT}`);
  console.log(`   Ngrok URL will appear when you run ngrok http ${PORT}`);
});