
require('dotenv').config();
const mysql = require('mysql2');

const db = mysql.createConnection({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME
});

db.connect(err => {
    if (err) {
        console.error('Connect error:', err);
        process.exit(1);
    }
    console.log('Connected to DB');

    db.query('DESCRIBE bookings', (err, results) => {
        if (err) {
            console.error('Describe error:', err);
            process.exit(1);
        }
        
        console.log('Columns:', results.map(r => r.Field));
        
        const hasPaymentMethod = results.some(r => r.Field === 'payment_method');
        if (!hasPaymentMethod) {
            console.log('Adding payment_method column...');
            db.query('ALTER TABLE bookings ADD COLUMN payment_method VARCHAR(50)', (err) => {
                if (err) console.error('Add column error:', err);
                else console.log('Column payment_method added.');
                process.exit(0);
            });
        } else {
            console.log('payment_method already exists.');
            process.exit(0);
        }
    });
});
