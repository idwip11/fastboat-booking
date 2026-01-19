
require('dotenv').config();
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');

const db = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'database_boat'
});

db.connect(async err => {
    if (err) { console.error(err); process.exit(1); }
    
    const passwordHash = await bcrypt.hash('admin123', 10);
    
    db.query('SELECT * FROM admins WHERE username = ?', ['admin'], (err, results) => {
        if (results.length === 0) {
            db.query('INSERT INTO admins (username, password_hash, name, role, is_active) VALUES (?, ?, ?, ?, ?)', 
                ['admin', passwordHash, 'Test Admin', 'superadmin', true], 
                (err) => {
                    if(err) console.error(err);
                    else console.log('Admin created: admin/admin123');
                    process.exit(0);
                });
        } else {
            // Update password to be sure
            db.query('UPDATE admins SET password_hash = ? WHERE username = ?', [passwordHash, 'admin'], (err) => {
                console.log('Admin updated: admin/admin123');
                process.exit(0);
            });
        }
    });
});
