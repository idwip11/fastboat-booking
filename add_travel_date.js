
require('dotenv').config();
const mysql = require('mysql2');

const db = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'database_boat'
});

db.connect(err => {
    if (err) { console.error(err); process.exit(1); }
    console.log('Connected to DB');

    db.query('DESCRIBE bookings', (err, results) => {
        if (err) { console.error(err); process.exit(1); }
        
        const hasColumn = results.some(r => r.Field === 'travel_date');
        if (!hasColumn) {
            console.log('Adding travel_date column...');
            // Add after schedule_id for better organization, default to booking_date/created_at if null for backward compatibility? NO, default NULL is fine, or update existing.
            // Let's add it.
            db.query('ALTER TABLE bookings ADD COLUMN travel_date DATE AFTER schedule_id', (err) => {
                if (err) console.error(err);
                else {
                    console.log('Column travel_date added.');
                    // Optional: Update existing records to set travel_date = booking_date (created_at) so reports aren't empty
                    db.query('UPDATE bookings SET travel_date = DATE(booking_date) WHERE travel_date IS NULL', (err) => {
                        if (err) console.error('Error backfilling data:', err);
                        else console.log('Existing data backfilled.');
                        process.exit(0);
                    });
                }
            });
        } else {
            console.log('travel_date already exists.');
            process.exit(0);
        }
    });
});
