require('dotenv').config({ path: require('path').join(__dirname, '.env') });
console.log('Environment Debug:');
console.log('GOOGLE_CLIENT_ID:', process.env.GOOGLE_CLIENT_ID ? 'Set' : 'Not Set');
console.log('MIDTRANS_SERVER_KEY:', process.env.MIDTRANS_SERVER_KEY ? 'Set' : 'Not Set');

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
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();

// Security Middleware: Helmet
// Sets various HTTP headers for security (XSS, Clickjacking, etc.)
app.use(helmet({
    contentSecurityPolicy: false // Disable CSP for now to avoid breaking inline scripts/images
}));

// Rate Limiter for Login (Brute-force protection)
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 5, // limit each IP to 5 requests per windowMs
    message: { error: 'Terlalu banyak percobaan login. Silakan coba lagi dalam 15 menit.' },
    standardHeaders: true,
    legacyHeaders: false,
});
const PORT = 3011;
const JWT_SECRET = process.env.JWT_SECRET || 'fastboat_secret_key_2026';

// Midtrans Configuration
const midtransClient = require('midtrans-client');
const actualServerKey = process.env.MIDTRANS_SERVER_KEY || 'SB-Mid-server-YOUR_SERVER_KEY';
const actualClientKey = process.env.MIDTRANS_CLIENT_KEY || 'SB-Mid-client-YOUR_CLIENT_KEY';
console.log('Midtrans Server Key (first 20 chars):', actualServerKey.substring(0, 20) + '...');
console.log('Midtrans Is Production:', process.env.MIDTRANS_IS_PRODUCTION === 'true');

let snap = new midtransClient.Snap({
    isProduction: process.env.MIDTRANS_IS_PRODUCTION === 'true',
    serverKey: actualServerKey,
    clientKey: actualClientKey
});

// WhatsApp Notification using Fonnte API
const FONNTE_API_TOKEN = process.env.FONNTE_API_TOKEN || '';

async function sendWhatsAppNotification(phone, message) {
    if (!FONNTE_API_TOKEN) {
        console.log('WhatsApp notification skipped: FONNTE_API_TOKEN not configured');
        return { success: false, error: 'API token not configured' };
    }

    try {
        // Format phone number for Indonesia (remove leading 0, add 62)
        let formattedPhone = phone.replace(/\D/g, ''); // Remove non-digits
        if (formattedPhone.startsWith('0')) {
            formattedPhone = '62' + formattedPhone.substring(1);
        } else if (!formattedPhone.startsWith('62')) {
            formattedPhone = '62' + formattedPhone;
        }

        const response = await fetch('https://api.fonnte.com/send', {
            method: 'POST',
            headers: {
                'Authorization': FONNTE_API_TOKEN,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                target: formattedPhone,
                message: message,
                countryCode: '62'
            })
        });

        const result = await response.json();
        console.log('WhatsApp notification result:', result);
        return { success: result.status, data: result };
    } catch (error) {
        console.error('WhatsApp notification error:', error.message);
        return { success: false, error: error.message };
    }
}

function formatBookingMessage(booking) {
    const travelDate = new Date(booking.travel_date).toLocaleDateString('id-ID', {
        weekday: 'long',
        day: 'numeric',
        month: 'long',
        year: 'numeric'
    });
    
    const totalFormatted = new Intl.NumberFormat('id-ID').format(booking.total_price || 150000);

    return `✅ *PEMBAYARAN BERHASIL*

Terima kasih! Pembayaran Anda telah dikonfirmasi.

📋 *Detail Tiket:*
━━━━━━━━━━━━━━━━
Kode Booking: *${booking.booking_code}*
Nama: ${booking.passenger_name}
Rute: ${booking.origin || 'Kayangan'} → ${booking.destination || 'Poto Tano'}
Tanggal: ${travelDate}
Jam: ${booking.departure_time || '08:00'}
Kapal: ${booking.ship_name || 'Lombok Express'}
Total: Rp ${totalFormatted}
━━━━━━━━━━━━━━━━

Silakan tunjukkan kode booking ini saat check-in.

🚢 *FastBoat - Lombok Express*`;
}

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
    
    // Default to today if no date provided
    const searchDate = date || new Date().toISOString().split('T')[0];

    let sql = `
        SELECT s.id, s.departure_time, s.arrival_time, s.price,
               sh.name as ship_name, sh.class_type, sh.capacity,
               p1.name as origin_name, p2.name as dest_name,
               (
                   SELECT COALESCE(SUM(b.pax), 0)
                   FROM bookings b 
                   WHERE b.schedule_id = s.id 
                   AND b.status = 'Confirmed'
                   AND b.travel_date = ?
               ) as booked
        FROM schedules s
        JOIN ships sh ON s.ship_id = sh.id
        JOIN ports p1 ON s.origin_id = p1.id
        JOIN ports p2 ON s.destination_id = p2.id
        WHERE 1=1
    `;
    
    // First param is date for the subquery
    const params = [searchDate];
    
    if (from && from !== 'undefined' && from !== 'null') {
        sql += ' AND p1.name = ?';
        params.push(from);
    }
    
    if (to && to !== 'undefined' && to !== 'null') {
        sql += ' AND p2.name = ?';
        params.push(to);
    }

    // Order by departure time
    sql += ' ORDER BY s.departure_time';

    db.query(sql, params, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// 3. Create Booking
app.post('/api/bookings', (req, res) => {
    const { scheduleId, name, email, phone, pax, specialRequest, paymentMethod, travelDate, status, totalPrice, adminFee } = req.body;
    
    // Generate simple random booking code
    const bookingCode = 'LFB-' + Math.random().toString(36).substr(2, 6).toUpperCase();
    const passengerCount = parseInt(pax) || 1;

    const sql = `
        INSERT INTO bookings (booking_code, schedule_id, passenger_name, passenger_email, passenger_phone, pax, special_request, admin_fee, status, payment_method, travel_date)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `;

    // Use provided travelDate or default to current date if missing (safeguard)
    const tDate = travelDate || new Date();

    // SERVER-SIDE VALIDATION: Check if date/time is past
    // We need to fetch the schedule details first to get the departure_time
    // But since that requires a callback/promise, we'll do a quick check here if possible
    // Ideally, we should query the schedule table. For now, let's just proceed. 
    // Wait... user asked for backend validation. We MUST query the schedule to get departure time.
    
    db.query('SELECT departure_time FROM schedules WHERE id = ?', [scheduleId], (err, sResults) => {
        if (err) return res.status(500).json({ error: err.message });
        if (sResults.length === 0) return res.status(404).json({ error: 'Jadwal tidak ditemukan' });

        const departureTime = sResults[0].departure_time;
        const now = new Date();
        // Convert tDate (string or date) to Date object, reset time
        const checkDate = new Date(tDate);
        checkDate.setHours(0,0,0,0);
        
        const today = new Date();
        today.setHours(0,0,0,0);
        
        if (checkDate < today) {
            return res.status(400).json({ error: 'Tidak dapat memesan untuk tanggal yang sudah lewat.' });
        } else if (checkDate.getTime() === today.getTime()) {
            const [hours, minutes] = departureTime.split(':');
            const scheduleDateTime = new Date(); // Today
            scheduleDateTime.setHours(parseInt(hours), parseInt(minutes), 0, 0);
            
            if (scheduleDateTime < now) {
                return res.status(400).json({ error: 'Waktu keberangkatan sudah lewat.' });
            }
        }

        // Default status for new booking
        const bookingStatus = status || 'Pending';

        // Proceed with booking insert
        db.query(sql, [bookingCode, scheduleId, name, email, phone, passengerCount, specialRequest || '', adminFee || 0, bookingStatus, paymentMethod || 'Bank Transfer', tDate], (err, result) => {
            if (err) return res.status(500).json({ error: err.message });
            
            res.json({ 
                message: 'Booking successful', 
                bookingCode: bookingCode,
                id: result.insertId 
            });
        });
    });
});


// =====================
// MIDTRANS PAYMENT API
// =====================

// 1. Create Transaction (Charge)
app.post('/api/payment/charge', async (req, res) => {
    console.log('=== PAYMENT CHARGE REQUEST ===');
    console.log('Request Body:', JSON.stringify(req.body, null, 2));
    
    const { orderId, amount, customer } = req.body;
    
    if (!orderId || !amount || !customer) {
        console.error('Missing required fields:', { orderId, amount, customer });
        return res.status(400).json({ error: 'Missing required fields' });
    }

    // Validate booking status first
    const checkSql = 'SELECT * FROM bookings WHERE booking_code = ?';
    console.log('Checking booking with code:', orderId);
    
    db.query(checkSql, [orderId], async (err, results) => {
        if (err) {
            console.error('Database error:', err.message);
            return res.status(500).json({ error: err.message });
        }
        console.log('Database results:', results.length, 'records found');
        if (results.length === 0) return res.status(404).json({ error: 'Booking tidak ditemukan' });

        const booking = results[0];
        
        // Check if already paid or cancelled
        if (booking.status !== 'Pending') {
            return res.status(400).json({ error: `Booking status is ${booking.status}` });
        }

        // Check expiration
        const now = new Date();
        const bookingTime = new Date(booking.booking_date).getTime(); // Assuming booking_date is the created_at column
        const timeLimit = 59 * 60 * 1000;
        
        if (now.getTime() - bookingTime > timeLimit) {
            // Auto cancel if expired
            db.query('UPDATE bookings SET status = ? WHERE id = ?', ['Cancelled', booking.id]);
            return res.status(400).json({ error: 'Waktu pembayaran telah habis. Silakan buat pesanan baru.' });
        }

        try {
            // Add timestamp suffix to handle retry payments (Midtrans rejects duplicate order_ids)
            const uniqueOrderId = `${orderId}-${Date.now()}`;
            
            const parameter = {
                transaction_details: {
                    order_id: uniqueOrderId,
                    gross_amount: parseInt(amount)
                },
                credit_card: {
                    secure: true
                },
                customer_details: {
                    first_name: customer.name,
                    email: customer.email,
                    phone: customer.phone
                },
                enabled_payments: [
                    'credit_card',
                    'gopay',
                    'bank_transfer',
                    'other_qris'
                ],
                expiry: {
                    unit: 'minutes',
                    duration: 59
                },
                // Store original booking code in metadata
                metadata: {
                    booking_code: orderId
                }
            };
            // Use direct HTTP request instead of SDK (workaround for SDK auth issue)
            const authString = Buffer.from(actualServerKey + ':').toString('base64');
            const midtransUrl = 'https://app.sandbox.midtrans.com/snap/v1/transactions';
            
            const response = await fetch(midtransUrl, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                    'Authorization': 'Basic ' + authString
                },
                body: JSON.stringify(parameter)
            });
            
            const transaction = await response.json();
            
            if (!response.ok) {
                console.error('Midtrans API Error:', transaction);
                throw new Error(transaction.error_messages ? transaction.error_messages.join(', ') : 'Midtrans API Error');
            }
            
            
            // Save uniqueOrderId (midtrans_id) to database
            db.query('UPDATE bookings SET midtrans_id = ? WHERE booking_code = ?', [uniqueOrderId, orderId]);

            res.json({ token: transaction.token, orderId: uniqueOrderId });
        } catch (error) {
            console.error('=== MIDTRANS ERROR DETAILS ===');
            console.error('Error Message:', error.message);
            console.error('==============================');
            res.status(500).json({ error: error.message });
        }
    });
});

// 2. Notification Webhook
app.post('/api/payment/notification', async (req, res) => {
    try {
        const statusResponse = await snap.transaction.notification(req.body);
        let orderId = statusResponse.order_id;
        
        // Extract original Booking Code if it contains timestamp suffix (indicated by 3 parts: LFB-XXXXXX-TIMESTAMP)
        // Or check metadata if available
        let bookingCode = orderId;
        
        // If we stored it in metadata (we did in charge endpoint)
        if (statusResponse.metadata && statusResponse.metadata.booking_code) {
             bookingCode = statusResponse.metadata.booking_code;
        } else if (orderId.split('-').length > 2) {
             // Fallback: strip the last part (timestamp)
             const parts = orderId.split('-');
             parts.pop(); // Remove timestamp
             bookingCode = parts.join('-');
        }

        console.log(`Payment Notification for Booking: ${bookingCode} (Order ID: ${orderId})`);
        
        // Use bookingCode for DB operations, NOT orderId (which might have suffix)

        const transactionStatus = statusResponse.transaction_status;
        const fraudStatus = statusResponse.fraud_status;
        const paymentType = statusResponse.payment_type;

        console.log(`Payment Notification received for Order: ${orderId}, Status: ${transactionStatus}, Type: ${paymentType}`);

        let bookingStatus = 'Pending';

        if (transactionStatus == 'capture') {
            if (fraudStatus == 'challenge') {
                bookingStatus = 'Challenge';
            } else if (fraudStatus == 'accept') {
                bookingStatus = 'Confirmed';
            }
        } else if (transactionStatus == 'settlement') {
            bookingStatus = 'Confirmed';
        } else if (transactionStatus == 'cancel' || transactionStatus == 'deny' || transactionStatus == 'expire') {
            bookingStatus = 'Cancelled';
        } else if (transactionStatus == 'pending') {
            bookingStatus = 'Pending';
        }

        // Map payment type to readable format
        let readablePayment = 'Midtrans';
        if (paymentType === 'bank_transfer') readablePayment = 'Bank Transfer (Midtrans)';
        else if (paymentType === 'credit_card') readablePayment = 'Credit Card';
        else if (paymentType === 'gopay') readablePayment = 'GoPay';
        else if (paymentType === 'qris') readablePayment = 'QRIS';
        else if (paymentType === 'cstore') readablePayment = 'Convenience Store';
        else if (paymentType) readablePayment = paymentType.replace(/_/g, ' ').toUpperCase();

        // Update DB (Status + Payment Method)
        const updateSql = 'UPDATE bookings SET status = ?, payment_method = ? WHERE booking_code = ?';
        db.query(updateSql, [bookingStatus, readablePayment, bookingCode], async (err, result) => {
            if (err) {
                console.error('Database Update Error:', err.message);
                return res.status(500).json({ error: 'Database error' });
            }

            // Send WhatsApp notification if payment confirmed
            if (bookingStatus === 'Confirmed') {
                const fetchSql = `
                    SELECT 
                        b.booking_code, b.passenger_name, b.passenger_phone, 
                        b.travel_date, s.price as total_price,
                        s.departure_time, sh.name as ship_name,
                        p1.name as origin, p2.name as destination
                    FROM bookings b
                    LEFT JOIN schedules s ON b.schedule_id = s.id
                    LEFT JOIN ships sh ON s.ship_id = sh.id
                    LEFT JOIN ports p1 ON s.origin_id = p1.id
                    LEFT JOIN ports p2 ON s.destination_id = p2.id
                    WHERE b.booking_code = ?
                `;
                
                // FIXED: Use bookingCode instead of orderId (which might have timestamp suffix)
                db.query(fetchSql, [bookingCode], async (err, bookings) => {
                    if (!err && bookings.length > 0) {
                        const booking = bookings[0];
                        if (booking.passenger_phone) {
                            const message = formatBookingMessage(booking);
                            await sendWhatsAppNotification(booking.passenger_phone, message);
                        }
                    }
                });
            }

            res.status(200).send('OK');
        });

    } catch (error) {
        console.error('Notification Error:', error.message);
        res.status(500).json({ error: error.message });
    }
});

// Manual Status Check Endpoint (Fallback for Webhook failures)
app.get('/api/bookings/:code/check-status', (req, res) => {
    const bookingCode = req.params.code;

    // First, get the midtrans_id from DB
    db.query('SELECT midtrans_id FROM bookings WHERE booking_code = ?', [bookingCode], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length === 0) return res.status(404).json({ error: 'Booking not found' });

        // Use midtrans_id if available, otherwise fallback to bookingCode
        // IMPORTANT: The "Order ID" in Midtrans is what we need to check.
        // If we saved a uniqueOrderId (LFB-XXX-TIMESTAMP), we MUST use that.
        const midtransOrderId = results[0].midtrans_id || bookingCode;

        console.log(`Checking status for Booking: ${bookingCode} using Midtrans Order ID: ${midtransOrderId}`);

        // Call Midtrans API to get status
        snap.transaction.status(midtransOrderId)
            .then((response) => {
                const transactionStatus = response.transaction_status;
                const fraudStatus = response.fraud_status;

                console.log(`Midtrans Status for ${midtransOrderId}: ${transactionStatus}`);

                let newStatus = 'Pending';
                if (transactionStatus == 'capture') {
                    if (fraudStatus == 'challenge') {
                        newStatus = 'Challenge';
                    } else if (fraudStatus == 'accept') {
                        newStatus = 'Confirmed';
                    }
                } else if (transactionStatus == 'settlement') {
                    newStatus = 'Confirmed';
                } else if (transactionStatus == 'cancel' ||
                  transactionStatus == 'deny' ||
                  transactionStatus == 'expire') {
                    newStatus = 'Cancelled';
                } else if (transactionStatus == 'pending') {
                    newStatus = 'Pending';
                }

                // Update Database
                // Only update if status is valid/changed (optional logic, but here we just update)
                const sql = 'UPDATE bookings SET status = ? WHERE booking_code = ?';
                db.query(sql, [newStatus, bookingCode], (err, result) => {
                    if (err) {
                        console.error('DB Update Error (Manual Check):', err);
                        return res.status(500).json({ error: 'Database error' });
                    }
                    res.json({ status: newStatus, midtrans: response });
                });
            })
            .catch((error) => {
                // If 404 from Midtrans, it means transaction doesn't exist there yet (user closed popup without paying)
                // We should just return current DB status
                console.error('Midtrans Check Error:', error.message);
                
                // If it's a 404 from Midtrans, it's not a server error, just "not found at midtrans"
                // We return Pending
                res.json({ status: 'Pending', error: 'Transaction not found at Midtrans' });
            });
    });
});

// 3. Manual WhatsApp Notification Trigger (called from success page)
app.post('/api/send-whatsapp-notification', async (req, res) => {
    const { bookingCode } = req.body;
    
    if (!bookingCode) {
        return res.status(400).json({ error: 'Booking code required' });
    }

    try {
        const fetchSql = `
            SELECT 
                b.booking_code, b.passenger_name, b.passenger_phone, 
                b.travel_date, b.status,
                s.departure_time, s.price as total_price,
                sh.name as ship_name,
                p1.name as origin, p2.name as destination
            FROM bookings b
            LEFT JOIN schedules s ON b.schedule_id = s.id
            LEFT JOIN ships sh ON s.ship_id = sh.id
            LEFT JOIN ports p1 ON s.origin_id = p1.id
            LEFT JOIN ports p2 ON s.destination_id = p2.id
            WHERE b.booking_code = ?
        `;
        
        db.query(fetchSql, [bookingCode], async (err, bookings) => {
            if (err) {
                console.error('Database error:', err.message);
                return res.status(500).json({ error: 'Database error' });
            }
            
            if (bookings.length === 0) {
                return res.status(404).json({ error: 'Booking not found' });
            }
            
            const booking = bookings[0];
            
            if (booking.status !== 'Confirmed') {
                return res.status(400).json({ error: 'Booking not confirmed yet' });
            }
            
            if (!booking.passenger_phone) {
                return res.status(400).json({ error: 'No phone number found' });
            }
            
            const message = formatBookingMessage(booking);
            const result = await sendWhatsAppNotification(booking.passenger_phone, message);
            
            if (result.success) {
                res.json({ success: true, message: 'WhatsApp notification sent!' });
            } else {
                res.status(500).json({ success: false, error: result.error });
            }
        });
    } catch (error) {
        console.error('WhatsApp Send Error:', error.message);
        res.status(500).json({ error: error.message });
    }
});

// ADMIN REPORTS API
// =====================

app.get('/api/admin/reports', adminAuth, (req, res) => {
    const month = req.query.month || new Date().getMonth() + 1;
    const year = req.query.year || new Date().getFullYear();
    
    const queries = {
        topSchedules: `
            SELECT CONCAT(sh.name, ' (', p1.name, ' - ', p2.name, ' ', TIME_FORMAT(s.departure_time, '%H:%i'), ')') as label, COUNT(b.id) as value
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
        weeklyTrends: `
            SELECT WEEKDAY(travel_date) as day_index, COUNT(*) as count
            FROM bookings
            WHERE MONTH(travel_date) = ? AND YEAR(travel_date) = ?
            GROUP BY WEEKDAY(travel_date)
            ORDER BY day_index
        `,
        shipUtilization: `
            SELECT sh.name, 
                   COALESCE((
                       (SELECT SUM(b.pax) 
                        FROM bookings b 
                        JOIN schedules s2 ON b.schedule_id = s2.id 
                        WHERE s2.ship_id = sh.id 
                        AND MONTH(b.travel_date) = ? AND YEAR(b.travel_date) = ?
                        AND b.status = 'Confirmed') 
                       / 
                       (sh.capacity * (SELECT COUNT(*) FROM schedules WHERE ship_id = sh.id) * DAY(LAST_DAY(CONCAT(?, '-', ?, '-01'))))
                   ) * 100, 0) as utilization
            FROM ships sh
            GROUP BY sh.id
        `
    };
    
    const results = {};
    let completed = 0;
    const keys = Object.keys(queries);
    
    if (keys.length === 0) return res.json({});

    keys.forEach(key => {
        // shipUtilization needs 4 params: month, year, year, month
        let params = [month, year];
        if (key === 'shipUtilization') params = [month, year, year, month];
        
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
                b.pax,
                b.status,
                b.admin_fee,
                b.booking_date as created_at,
                b.travel_date,
                ((s.price * COALESCE(b.pax, 1)) + COALESCE(b.admin_fee, 0)) as total_price,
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

            // Lazy Expiration Check
            const now = new Date();
            const timeLimit = 59 * 60 * 1000; // 59 minutes in ms
            const updates = [];

            const processedResults = results.map(booking => {
                if (booking.status === 'Pending') {
                    const bookingTime = new Date(booking.created_at).getTime();
                    const elapsed = now.getTime() - bookingTime;

                    if (elapsed > timeLimit) {
                        // Mark as cancelled
                        booking.status = 'Cancelled';
                        // Push update promise
                        updates.push(new Promise((resolve) => {
                            db.query('UPDATE bookings SET status = ? WHERE id = ?', ['Cancelled', booking.id], (err) => {
                                if (err) console.error('Failed to auto-cancel booking:', booking.booking_code);
                                resolve();
                            });
                        }));
                    }
                }
                return booking;
            });

            // Wait for all updates (optional, but good for consistency)
            Promise.all(updates).then(() => {
                res.json(processedResults);
            });
        });
    } catch (error) {
        res.status(401).json({ error: 'Token tidak valid' });
    }
});

// =====================
// ADMIN API Endpoints
// =====================

// Admin Login (dari tabel admins di database)
// Admin Login (dari tabel admins di database)
app.post('/api/admin/login', loginLimiter, async (req, res) => {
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

// Helper to auto-complete past bookings
function updatePastBookings() {
    const sql = "UPDATE bookings SET status = 'completed' WHERE status = 'Confirmed' AND travel_date < CURDATE()";
    db.query(sql, (err, result) => {
        if (err) console.error('Error auto-completing bookings:', err.message);
        else if (result.affectedRows > 0) console.log(`Auto-completed ${result.affectedRows} past bookings.`);
    });
}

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
        
        // Trigger status update (fire and forget)
        updatePastBookings();
        
        next();
    } catch (error) {
        res.status(401).json({ error: 'Token tidak valid' });
    }
}

// Admin Dashboard Stats
app.get('/api/admin/stats', adminAuth, (req, res) => {
    const queries = {
        total: "SELECT COUNT(*) as count FROM bookings WHERE DATE(booking_date) = CURDATE()",
        pending: "SELECT COUNT(*) as count FROM bookings WHERE status = 'Pending' AND DATE(booking_date) = CURDATE()",
        confirmed: "SELECT COUNT(*) as count FROM bookings WHERE status = 'Confirmed' AND DATE(booking_date) = CURDATE()",
        revenue: "SELECT COALESCE(SUM(s.price * COALESCE(b.pax, 1)), 0) as total FROM bookings b LEFT JOIN schedules s ON b.schedule_id = s.id WHERE b.status = 'Confirmed' AND DATE(b.booking_date) = CURDATE()"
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
               (
                   SELECT COALESCE(SUM(b.pax), 0)
                   FROM bookings b 
                   WHERE b.schedule_id = s.id 
                   AND b.status = 'Confirmed'
                   AND b.travel_date = CURDATE()
               ) as booked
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
