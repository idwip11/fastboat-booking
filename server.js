require('dotenv').config();
const express = require('express');
const mysql = require('mysql2');
const cors = require('cors');
const bodyParser = require('body-parser');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;

const app = express();
const PORT = 3011;
const JWT_SECRET = process.env.JWT_SECRET || 'fastboat_secret_key_2026';

// Middleware
app.use(cors());
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, '.')));
app.use(passport.initialize());

// Database Connection
const db = mysql.createPool({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'database_boat',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Check DB Connection
db.getConnection((err, connection) => {
    if (err) {
        console.error('Database connection failed:', err.message);
    } else {
        console.log('Connected to MySQL Database');
        connection.release();
    }
});

// =====================
// GOOGLE OAUTH STRATEGY
// =====================
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID;
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET;

passport.use(new GoogleStrategy({
    clientID: GOOGLE_CLIENT_ID,
    clientSecret: GOOGLE_CLIENT_SECRET,
    callbackURL: "http://localhost:3011/auth/google/callback"
  },
  function(accessToken, refreshToken, profile, cb) {
      // Check if user exists based on google_id
      db.query('SELECT * FROM users WHERE google_id = ?', [profile.id], (err, results) => {
          if (err) return cb(err);

          if (results.length > 0) {
              return cb(null, results[0]);
          } else {
              // Check if email already exists (link account)
              const email = profile.emails[0].value;
              db.query('SELECT * FROM users WHERE email = ?', [email], (err, results) => {
                  if (err) return cb(err);

                  if (results.length > 0) {
                      // Link google_id to existing user
                      db.query('UPDATE users SET google_id = ? WHERE id = ?', [profile.id, results[0].id], (err) => {
                          if (err) return cb(err);
                          return cb(null, { ...results[0], google_id: profile.id });
                      });
                  } else {
                      // Create new user
                      const newUser = {
                          name: profile.displayName,
                          email: email,
                          google_id: profile.id
                      };
                      db.query('INSERT INTO users SET ?', newUser, (err, result) => {
                          if (err) return cb(err);
                          newUser.id = result.insertId;
                          return cb(null, newUser);
                      });
                  }
              });
          }
      });
  }
));

// =====================
// AUTH API Endpoints
// =====================

// Google Auth Routes
app.get('/auth/google',
    passport.authenticate('google', { scope: ['profile', 'email'] }));

app.get('/auth/google/callback', 
    passport.authenticate('google', { session: false, failureRedirect: '/login.html' }),
    function(req, res) {
        // Successful authentication, generate token
        const user = req.user;
        const token = jwt.sign({ id: user.id, email: user.email, name: user.name }, JWT_SECRET, { expiresIn: '7d' });
        
        // Redirect to homepage with token in query param (simple way to pass to client)
        // In a real SPA, likely send a script that sets localStorage
        res.redirect(`/index.html?token=${token}&user=${encodeURIComponent(JSON.stringify({id:user.id, name:user.name, email:user.email}))}`);
    });


// Register new user
app.post('/api/auth/register', async (req, res) => {
    const { name, email, phone, password } = req.body;
    
    if (!name || !email || !password) {
        return res.status(400).json({ error: 'Nama, email, dan password wajib diisi' });
    }

    try {
        db.query('SELECT id FROM users WHERE email = ?', [email], async (err, results) => {
            if (err) return res.status(500).json({ error: err.message });
            
            if (results.length > 0) {
                return res.status(400).json({ error: 'Email sudah terdaftar' });
            }

            const salt = await bcrypt.genSalt(10);
            const passwordHash = await bcrypt.hash(password, salt);

            const sql = 'INSERT INTO users (name, email, phone, password_hash) VALUES (?, ?, ?, ?)';
            db.query(sql, [name, email, phone || null, passwordHash], (err, result) => {
                if (err) return res.status(500).json({ error: err.message });
                
                const token = jwt.sign({ id: result.insertId, email, name }, JWT_SECRET, { expiresIn: '7d' });
                res.json({ message: 'Registrasi berhasil', token, user: { id: result.insertId, name, email }});
            });
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Login
app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body;
    
    if (!email || !password) {
        return res.status(400).json({ error: 'Email dan password wajib diisi' });
    }

    const sql = 'SELECT * FROM users WHERE email = ?';
    db.query(sql, [email], async (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        
        if (results.length === 0) {
            return res.status(401).json({ error: 'Email tidak ditemukan' });
        }

        const user = results[0];

        if (!user.password_hash) {
            return res.status(401).json({ error: 'Akun ini terdaftar via Google. Silakan login dengan Google.' });
        }

        const isMatch = await bcrypt.compare(password, user.password_hash);
        if (!isMatch) {
            return res.status(401).json({ error: 'Password salah' });
        }

        const token = jwt.sign({ id: user.id, email: user.email, name: user.name }, JWT_SECRET, { expiresIn: '7d' });
        res.json({ message: 'Login berhasil', token, user: { id: user.id, name: user.name, email: user.email }});
    });
});

// Forgot Password
app.post('/api/auth/forgot-password', (req, res) => {
    const { email } = req.body;
    
    if (!email) return res.status(400).json({ error: 'Email wajib diisi' });

    db.query('SELECT * FROM users WHERE email = ?', [email], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length === 0) return res.status(404).json({ error: 'Email tidak terdaftar' });

        const user = results[0];
        // Generate Token
        const token = crypto.randomBytes(20).toString('hex');
        const expiry = new Date(Date.now() + 3600000); // 1 hour

        // Save to DB
        const sql = 'UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE id = ?';
        db.query(sql, [token, expiry, user.id], (err) => {
            if (err) return res.status(500).json({ error: err.message });

            // SIMULATE EMAIL SENDING
            const resetLink = `http://localhost:3011/reset-password.html?token=${token}`;
            console.log(`\n================================`);
            console.log(`[EMAIL SIMULATION] To: ${email}`);
            console.log(`Subject: Reset Password`);
            console.log(`Link: ${resetLink}`);
            console.log(`================================\n`);

            res.json({ message: 'Link reset password telah dikirim ke email Anda (Cek Console Server).' });
        });
    });
});

// Reset Password
app.post('/api/auth/reset-password', async (req, res) => {
    const { token, password } = req.body;
    
    if (!token || !password) return res.status(400).json({ error: 'Token dan password wajib diisi' });

    db.query('SELECT * FROM users WHERE reset_token = ? AND reset_token_expires > NOW()', [token], async (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length === 0) return res.status(400).json({ error: 'Token tidak valid atau kadaluarsa' });

        const user = results[0];
        
        // Hash new password
        const salt = await bcrypt.genSalt(10);
        const passwordHash = await bcrypt.hash(password, salt);

        // Update password and clear token
        const sql = 'UPDATE users SET password_hash = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?';
        db.query(sql, [passwordHash, user.id], (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ message: 'Password berhasil diubah' });
        });
    });
});


// Check current user (verify token)
app.get('/api/auth/me', (req, res) => {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Token tidak ditemukan' });
    }

    const token = authHeader.split(' ')[1];
    
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        res.json({ user: decoded });
    } catch (error) {
        res.status(401).json({ error: 'Token tidak valid' });
    }
});

// =====================
// EXISTING API Endpoints
// =====================

// 1. Get All Ports
app.get('/api/ports', (req, res) => {
    const sql = 'SELECT * FROM ports';
    db.query(sql, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// 2. Search Schedules
app.get('/api/schedules', (req, res) => {
    const { from, to, date } = req.query;
    
    // In a real app, strict filtering by date would require a 'dates' table or recurrence logic.
    // For this prototype, we'll return all schedules that match the route.
    
    // We join tables to get readable names
    const sql = `
        SELECT s.id, s.departure_time, s.arrival_time, s.price,
               sh.name as ship_name, sh.class_type,
               p1.name as origin_name, p2.name as dest_name
        FROM schedules s
        JOIN ships sh ON s.ship_id = sh.id
        JOIN ports p1 ON s.origin_id = p1.id
        JOIN ports p2 ON s.destination_id = p2.id
        WHERE p1.name = ? AND p2.name = ?
    `;

    db.query(sql, [from, to], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// 3. Create Booking
app.post('/api/bookings', (req, res) => {
    const { scheduleId, name, email, phone, pax } = req.body;
    
    // Generate simple random booking code
    const bookingCode = 'LFB-' + Math.random().toString(36).substr(2, 6).toUpperCase();

    const sql = `
        INSERT INTO bookings (booking_code, schedule_id, passenger_name, passenger_email, passenger_phone, status)
        VALUES (?, ?, ?, ?, ?, 'Confirmed')
    `;

    db.query(sql, [bookingCode, scheduleId, name, email, phone], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ 
            message: 'Booking successful', 
            bookingCode: bookingCode,
            id: result.insertId 
        });
    });
});

// 4. Get My Bookings (requires auth)
app.get('/api/my-bookings', (req, res) => {
    const authHeader = req.headers['authorization'];
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Token tidak ditemukan' });
    }

    const token = authHeader.split(' ')[1];
    
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        const userEmail = decoded.email;

        // Fetch bookings for this user
        const sql = `
            SELECT 
                b.id,
                b.booking_code,
                b.passenger_name,
                b.passenger_email,
                b.passenger_phone,
                b.status,
                b.created_at,
                s.departure_time,
                s.arrival_time,
                s.price,
                sh.name as ship_name,
                p1.name as origin,
                p2.name as destination
            FROM bookings b
            LEFT JOIN schedules s ON b.schedule_id = s.id
            LEFT JOIN ships sh ON s.ship_id = sh.id
            LEFT JOIN ports p1 ON s.origin_port_id = p1.id
            LEFT JOIN ports p2 ON s.destination_port_id = p2.id
            WHERE b.passenger_email = ?
            ORDER BY b.created_at DESC
        `;

        db.query(sql, [userEmail], (err, results) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json(results);
        });
    } catch (error) {
        res.status(401).json({ error: 'Token tidak valid' });
    }
});

// Start Server
app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});
