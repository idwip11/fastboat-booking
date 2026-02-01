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

    // 1. Clear Bookings
    db.query('TRUNCATE TABLE bookings', (err) => {
        if (err) {
            console.error('Failed to truncate bookings:', err.message);
            process.exit(1);
        }
        console.log('✅ All bookings deleted.');

        // 2. Reset Schedule Commitments (booked = 0)
        db.query('UPDATE schedules SET booked = 0', (err) => {
            if (err) {
                console.error('Failed to reset schedule counts:', err.message);
                process.exit(1);
            }
            console.log('✅ All schedule quotas reset to 0.');
            
            db.end();
            process.exit(0);
        });
    });
});
