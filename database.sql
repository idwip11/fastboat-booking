-- Database Schema for Lombok Fast Boat

CREATE DATABASE IF NOT EXISTS database_boat;
USE database_boat;

-- 1. Ports (Pelabuhan)
CREATE TABLE IF NOT EXISTS ports (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    code VARCHAR(10) UNIQUE,
    location VARCHAR(100) -- e.g., 'Lombok', 'Sumbawa'
);

-- 2. Ships (Kapal)
CREATE TABLE IF NOT EXISTS ships (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    capacity INT NOT NULL,
    class_type ENUM('Economy', 'Executive', 'VIP') DEFAULT 'Executive',
    operator VARCHAR(100) -- e.g., 'Ocean Express'
);

-- 3. Schedules (Jadwal)
CREATE TABLE IF NOT EXISTS schedules (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ship_id INT,
    origin_port_id INT,
    destination_port_id INT,
    departure_time TIME NOT NULL,
    arrival_time TIME NOT NULL,
    price DECIMAL(10, 2) NOT NULL,
    booked INT DEFAULT 0,
    FOREIGN KEY (ship_id) REFERENCES ships(id),
    FOREIGN KEY (origin_port_id) REFERENCES ports(id),
    FOREIGN KEY (destination_port_id) REFERENCES ports(id)
);

-- 4. Bookings (Pemesanan)
CREATE TABLE IF NOT EXISTS bookings (
    id INT AUTO_INCREMENT PRIMARY KEY,
    booking_code VARCHAR(20) UNIQUE, -- e.g., LFB-XXXXXX
    schedule_id INT,
    passenger_name VARCHAR(100) NOT NULL,
    passenger_email VARCHAR(100) NOT NULL,
    passenger_phone VARCHAR(20),
    booking_date DATETIME DEFAULT CURRENT_TIMESTAMP,
    status ENUM('Pending', 'Confirmed', 'Cancelled') DEFAULT 'Pending',
    FOREIGN KEY (schedule_id) REFERENCES schedules(id)
);

-- 5. Users (Pengguna Customer)
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    phone VARCHAR(20),
    password_hash VARCHAR(255),  -- NULL jika login via Google
    google_id VARCHAR(100),      -- NULL jika registrasi manual
    reset_token VARCHAR(100),    -- Untuk fitur lupa password
    reset_token_expires DATETIME, -- Expiry token
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 6. Admins (Admin Panel - TERPISAH dari Customer)
CREATE TABLE IF NOT EXISTS admins (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    name VARCHAR(100),
    role ENUM('superadmin', 'admin', 'operator') DEFAULT 'admin',
    is_active BOOLEAN DEFAULT TRUE,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Seed Data (Data Awal)
INSERT INTO ports (name, code, location) VALUES 
('Kayangan', 'KYG', 'Lombok'),
('Poto Tano', 'PTN', 'Sumbawa');

INSERT INTO ships (name, capacity, class_type, operator) VALUES 
('Ocean Express I', 80, 'Executive', 'Ocean Express'),
('Marina Fast II', 100, 'Executive', 'Marina Group');

INSERT INTO schedules (ship_id, origin_id, destination_id, departure_time, arrival_time, price) VALUES 
(1, 1, 2, '08:30:00', '09:15:00', 150000), -- Kayangan -> Poto Tano
(2, 1, 2, '10:00:00', '10:45:00', 165000),
(1, 2, 1, '13:00:00', '13:45:00', 150000); -- Poto Tano -> Kayangan
