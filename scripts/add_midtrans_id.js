require('dotenv').config({ path: require('path').join(__dirname, '../.env') });
const mysql = require('mysql2');

const db = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'database_boat'
});

db.connect(err => {
    if (err) {
        console.error('Database connection failed:', err.message);
        process.exit(1);
    }
    console.log('Connected to database.');

    const sql = "ALTER TABLE bookings ADD COLUMN midtrans_id VARCHAR(255) NULL AFTER status";

    db.query(sql, (err) => {
        if (err) {
            if (err.code === 'ER_DUP_FIELDNAME') {
                console.log('Column midtrans_id already exists.');
            } else {
                console.error('Failed to add column:', err.message);
                process.exit(1);
            }
        } else {
            console.log('✅ Column midtrans_id added successfully.');
        }
        db.end();
        process.exit(0);
    });
});
