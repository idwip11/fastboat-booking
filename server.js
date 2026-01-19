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

// 2. Get All Ships
app.get('/api/ships', (req, res) => {
    const sql = 'SELECT * FROM ships';
    db.query(sql, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// 3. Get All Schedules (Public - for schedule page)
app.get('/api/schedules/all', (req, res) => {
    const sql = `
        SELECT s.id, s.departure_time, s.arrival_time, s.price, s.booked,
               sh.name as ship_name, sh.class_type, sh.capacity, sh.operator,
               p1.name as origin_name, p1.location as origin_location,
               p2.name as dest_name, p2.location as dest_location
        FROM schedules s
        JOIN ships sh ON s.ship_id = sh.id
        JOIN ports p1 ON s.origin_id = p1.id
        JOIN ports p2 ON s.destination_id = p2.id
        ORDER BY s.departure_time
    `;
    db.query(sql, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// 4. Search Schedules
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
    const { scheduleId, name, email, phone, pax, paymentMethod, travelDate } = req.body;
    
    // Generate simple random booking code
    const bookingCode = 'LFB-' + Math.random().toString(36).substr(2, 6).toUpperCase();

    const sql = `
        INSERT INTO bookings (booking_code, schedule_id, passenger_name, passenger_email, passenger_phone, status, payment_method, travel_date)
        VALUES (?, ?, ?, ?, ?, 'Confirmed', ?, ?)
    `;

    // Use provided travelDate or default to current date if missing (safeguard)
    const tDate = travelDate || new Date();

    db.query(sql, [bookingCode, scheduleId, name, email, phone, paymentMethod || 'Bank Transfer', tDate], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        
        // Update booked count in schedule
        db.query('UPDATE schedules SET booked = booked + 1 WHERE id = ?', [scheduleId]);
        
        res.json({ 
            message: 'Booking successful', 
            bookingCode: bookingCode,
            id: result.insertId 
        });
    });
});

// ADMIN REPORTS API
// =====================

app.get('/api/admin/reports', adminAuth, (req, res) => {
    const month = req.query.month || new Date().getMonth() + 1;
    const year = req.query.year || new Date().getFullYear();
    
    const queries = {
        topSchedules: `
            SELECT CONCAT(sh.name, ' (', p1.name, ' - ', p2.name, ')') as label, COUNT(b.id) as value
            FROM bookings b
            JOIN schedules s ON b.schedule_id = s.id
            JOIN ships sh ON s.ship_id = sh.id
            JOIN ports p1 ON s.origin_id = p1.id
            JOIN ports p2 ON s.destination_id = p2.id
            WHERE MONTH(b.booking_date) = ? AND YEAR(b.booking_date) = ?
            GROUP BY s.id
            ORDER BY value DESC
            LIMIT 5
        `,
        dailyBookings: `
            SELECT DAY(travel_date) as day, COUNT(*) as count
            FROM bookings
            WHERE MONTH(travel_date) = ? AND YEAR(travel_date) = ?
            GROUP BY DAY(travel_date)
            ORDER BY day
        `,
        paymentMethods: `
            SELECT payment_method, COUNT(*) as count
            FROM bookings
            WHERE MONTH(booking_date) = ? AND YEAR(booking_date) = ?
            GROUP BY payment_method
        `,
        shipUtilization: `
            SELECT sh.name, 
                   (SUM(s.booked) / (COUNT(s.id) * sh.capacity)) * 100 as utilization
            FROM schedules s
            JOIN ships sh ON s.ship_id = sh.id
            GROUP BY sh.id
        `
    };
    
    const results = {};
    let completed = 0;
    const keys = Object.keys(queries);
    
    if (keys.length === 0) return res.json({});

    keys.forEach(key => {
        // shipUtilization doesn't need date filter in this simple version, or we could filter by schedule time
        const params = key === 'shipUtilization' ? [] : [month, year];
        
        db.query(queries[key], params, (err, rows) => {
            if (err) {
                console.error(`Error in ${key}:`, err);
                results[key] = [];
            } else {
                results[key] = rows;
            }
            completed++;
            if (completed === keys.length) {
                res.json(results);
            }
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
                b.booking_date as created_at,
                s.departure_time,
                s.arrival_time,
                s.price,
                sh.name as ship_name,
                p1.name as origin,
                p2.name as destination
            FROM bookings b
            LEFT JOIN schedules s ON b.schedule_id = s.id
            LEFT JOIN ships sh ON s.ship_id = sh.id
            LEFT JOIN ports p1 ON s.origin_id = p1.id
            LEFT JOIN ports p2 ON s.destination_id = p2.id
            WHERE b.passenger_email = ?
            ORDER BY b.booking_date DESC
        `;

        db.query(sql, [userEmail], (err, results) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json(results);
        });
    } catch (error) {
        res.status(401).json({ error: 'Token tidak valid' });
    }
});

// =====================
// ADMIN API Endpoints
// =====================

// Admin Login (dari tabel admins di database)
app.post('/api/admin/login', async (req, res) => {
    const { username, password } = req.body;
    
    if (!username || !password) {
        return res.status(400).json({ error: 'Username dan password wajib diisi' });
    }

    db.query('SELECT * FROM admins WHERE username = ? AND is_active = TRUE', [username], async (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        
        if (results.length === 0) {
            return res.status(401).json({ error: 'Username atau password salah' });
        }

        const admin = results[0];
        
        // Compare password dengan bcrypt
        const isMatch = await bcrypt.compare(password, admin.password_hash);
        if (!isMatch) {
            return res.status(401).json({ error: 'Username atau password salah' });
        }
        
        const token = jwt.sign({ 
            id: admin.id, 
            username: admin.username, 
            name: admin.name,
            role: admin.role 
        }, JWT_SECRET, { expiresIn: '8h' });
        
        res.json({ 
            token, 
            user: { 
                id: admin.id, 
                username: admin.username, 
                name: admin.name,
                role: admin.role 
            } 
        });
    });
});

// Admin Auth Middleware
function adminAuth(req, res, next) {
    const authHeader = req.headers['authorization'];
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Unauthorized' });
    }
    
    try {
        const token = authHeader.split(' ')[1];
        const decoded = jwt.verify(token, JWT_SECRET);
        // Accept all admin roles: superadmin, admin, operator
        const validRoles = ['superadmin', 'admin', 'operator'];
        if (!validRoles.includes(decoded.role)) {
            return res.status(403).json({ error: 'Forbidden' });
        }
        req.admin = decoded;
        next();
    } catch (error) {
        res.status(401).json({ error: 'Token tidak valid' });
    }
}

// Admin Dashboard Stats
app.get('/api/admin/stats', adminAuth, (req, res) => {
    const queries = {
        total: 'SELECT COUNT(*) as count FROM bookings',
        pending: "SELECT COUNT(*) as count FROM bookings WHERE status = 'pending'",
        confirmed: "SELECT COUNT(*) as count FROM bookings WHERE status = 'Confirmed'",
        revenue: "SELECT COALESCE(SUM(s.price), 0) as total FROM bookings b LEFT JOIN schedules s ON b.schedule_id = s.id WHERE b.status = 'Confirmed' AND DATE(b.booking_date) = CURDATE()"
    };
    
    const results = {};
    let completed = 0;
    
    Object.entries(queries).forEach(([key, sql]) => {
        db.query(sql, (err, rows) => {
            if (!err && rows[0]) {
                results[key] = key === 'revenue' ? rows[0].total : rows[0].count;
            }
            completed++;
            if (completed === 4) {
                res.json(results);
            }
        });
    });
});

// Admin Get All Bookings
app.get('/api/admin/bookings', adminAuth, (req, res) => {
    const { status, date, search, limit } = req.query;
    
    let sql = `
        SELECT b.*, s.price, s.departure_time, s.arrival_time,
               sh.name as ship_name,
               p1.name as origin, p2.name as destination,
               b.travel_date
        FROM bookings b
        LEFT JOIN schedules s ON b.schedule_id = s.id
        LEFT JOIN ships sh ON s.ship_id = sh.id
        LEFT JOIN ports p1 ON s.origin_id = p1.id
        LEFT JOIN ports p2 ON s.destination_id = p2.id
        WHERE 1=1
    `;
    const params = [];
    
    if (status) {
        sql += ' AND b.status = ?';
        params.push(status);
    }
    if (date) {
        sql += ' AND DATE(b.booking_date) = ?';
        params.push(date);
    }
    if (search) {
        sql += ' AND (b.booking_code LIKE ? OR b.passenger_name LIKE ?)';
        params.push(`%${search}%`, `%${search}%`);
    }
    
    sql += ' ORDER BY b.booking_date DESC';
    
    if (limit) {
        sql += ' LIMIT ?';
        params.push(parseInt(limit));
    }
    
    db.query(sql, params, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// Admin Get Single Booking
app.get('/api/admin/bookings/:code', adminAuth, (req, res) => {
    const sql = `
        SELECT b.*, s.price, s.departure_time, s.arrival_time,
               sh.name as ship_name,
               p1.name as origin, p2.name as destination
        FROM bookings b
        LEFT JOIN schedules s ON b.schedule_id = s.id
        LEFT JOIN ships sh ON s.ship_id = sh.id
        LEFT JOIN ports p1 ON s.origin_id = p1.id
        LEFT JOIN ports p2 ON s.destination_id = p2.id
        WHERE b.booking_code = ?
    `;
    
    db.query(sql, [req.params.code], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length === 0) return res.status(404).json({ error: 'Booking tidak ditemukan' });
        res.json(results[0]);
    });
});

// Admin Update Booking Status
app.put('/api/admin/bookings/:code/status', adminAuth, (req, res) => {
    const { status } = req.body;
    
    db.query('UPDATE bookings SET status = ? WHERE booking_code = ?', [status, req.params.code], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true });
    });
});

// Admin Get All Schedules
app.get('/api/admin/schedules', adminAuth, (req, res) => {
    const sql = `
        SELECT s.*, sh.name as ship_name, sh.capacity,
               p1.name as origin_name, p2.name as dest_name,
               COALESCE(s.booked, 0) as booked
        FROM schedules s
        JOIN ships sh ON s.ship_id = sh.id
        JOIN ports p1 ON s.origin_id = p1.id
        JOIN ports p2 ON s.destination_id = p2.id
        ORDER BY s.departure_time
    `;
    
    db.query(sql, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// Admin Update Schedule Quota
app.put('/api/admin/schedules/:id/quota', adminAuth, (req, res) => {
    const { capacity, booked } = req.body;
    
    // Update ship capacity and schedule booked count
    db.query('UPDATE schedules SET booked = ? WHERE id = ?', [booked, req.params.id], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true });
    });
});

// Admin Update Schedule (Full Edit)
app.put('/api/admin/schedules/:id', adminAuth, (req, res) => {
    const { ship_id, origin_id, destination_id, departure_time, arrival_time, price } = req.body;
    
    if (!ship_id || !origin_id || !destination_id || !departure_time || !price) {
        return res.status(400).json({ error: 'Semua field wajib diisi' });
    }
    
    const sql = `UPDATE schedules SET 
        ship_id = ?, 
        origin_id = ?, 
        destination_id = ?, 
        departure_time = ?, 
        arrival_time = ?,
        price = ? 
        WHERE id = ?`;
    
    db.query(sql, [ship_id, origin_id, destination_id, departure_time, arrival_time || departure_time, price, req.params.id], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        if (result.affectedRows === 0) return res.status(404).json({ error: 'Jadwal tidak ditemukan' });
        res.json({ success: true, message: 'Jadwal berhasil diupdate' });
    });
});

// Admin Create Schedule
app.post('/api/admin/schedules', adminAuth, (req, res) => {
    const { ship_id, origin_id, destination_id, departure_time, arrival_time, price } = req.body;
    
    if (!ship_id || !origin_id || !destination_id || !departure_time || !price) {
        return res.status(400).json({ error: 'Semua field wajib diisi' });
    }
    
    const sql = 'INSERT INTO schedules (ship_id, origin_id, destination_id, departure_time, arrival_time, price, booked) VALUES (?, ?, ?, ?, ?, ?, 0)';
    db.query(sql, [ship_id, origin_id, destination_id, departure_time, arrival_time || departure_time, price], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, id: result.insertId, message: 'Jadwal berhasil ditambahkan' });
    });
});

// Admin Delete Schedule
app.delete('/api/admin/schedules/:id', adminAuth, (req, res) => {
    // Check if schedule has bookings
    db.query('SELECT COUNT(*) as count FROM bookings WHERE schedule_id = ?', [req.params.id], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        
        if (results[0].count > 0) {
            return res.status(400).json({ error: 'Jadwal tidak dapat dihapus karena sudah ada booking' });
        }
        
        db.query('DELETE FROM schedules WHERE id = ?', [req.params.id], (err, result) => {
            if (err) return res.status(500).json({ error: err.message });
            if (result.affectedRows === 0) return res.status(404).json({ error: 'Jadwal tidak ditemukan' });
            res.json({ success: true, message: 'Jadwal berhasil dihapus' });
        });
    });
});

// Admin Get All Ports (for dropdown)
app.get('/api/admin/ports', adminAuth, (req, res) => {
    db.query('SELECT * FROM ports ORDER BY name', (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// =====================
// ADMIN SHIPS CRUD API
// =====================

// Get All Ships (Admin)
app.get('/api/admin/ships', adminAuth, (req, res) => {
    const sql = 'SELECT * FROM ships ORDER BY id DESC';
    db.query(sql, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// Get Single Ship
app.get('/api/admin/ships/:id', adminAuth, (req, res) => {
    db.query('SELECT * FROM ships WHERE id = ?', [req.params.id], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length === 0) return res.status(404).json({ error: 'Kapal tidak ditemukan' });
        res.json(results[0]);
    });
});

// Create Ship
app.post('/api/admin/ships', adminAuth, (req, res) => {
    const { name, capacity, class_type, operator } = req.body;
    
    if (!name || !capacity) {
        return res.status(400).json({ error: 'Nama dan kapasitas wajib diisi' });
    }
    
    const sql = 'INSERT INTO ships (name, capacity, class_type, operator) VALUES (?, ?, ?, ?)';
    db.query(sql, [name, capacity, class_type || 'Executive', operator || null], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, id: result.insertId, message: 'Kapal berhasil ditambahkan' });
    });
});

// Update Ship
app.put('/api/admin/ships/:id', adminAuth, (req, res) => {
    const { name, capacity, class_type, operator } = req.body;
    
    if (!name || !capacity) {
        return res.status(400).json({ error: 'Nama dan kapasitas wajib diisi' });
    }
    
    const sql = 'UPDATE ships SET name = ?, capacity = ?, class_type, operator = ? WHERE id = ?';
    db.query(sql, [name, capacity, class_type, operator, req.params.id], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        if (result.affectedRows === 0) return res.status(404).json({ error: 'Kapal tidak ditemukan' });
        res.json({ success: true, message: 'Kapal berhasil diupdate' });
    });
});

// Delete Ship
app.delete('/api/admin/ships/:id', adminAuth, (req, res) => {
    // Check if ship is used in schedules
    db.query('SELECT COUNT(*) as count FROM schedules WHERE ship_id = ?', [req.params.id], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        
        if (results[0].count > 0) {
            return res.status(400).json({ error: 'Kapal tidak dapat dihapus karena masih digunakan di jadwal' });
        }
        
        db.query('DELETE FROM ships WHERE id = ?', [req.params.id], (err, result) => {
            if (err) return res.status(500).json({ error: err.message });
            if (result.affectedRows === 0) return res.status(404).json({ error: 'Kapal tidak ditemukan' });
            res.json({ success: true, message: 'Kapal berhasil dihapus' });
        });
    });
});

// Start Server
app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});
