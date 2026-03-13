-- =============================================
-- MIDRIFTCASHIER DATABASE SCHEMA
-- Version: 1.0
-- Purpose: Track cashiers' daily sales + auto variance
-- =============================================

CREATE DATABASE IF NOT EXISTS midriftcashier
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE midriftcashier;

-- =============================================
-- USERS TABLE (with bcrypt password hashing)
-- =============================================
CREATE TABLE IF NOT EXISTS users (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    username        VARCHAR(50) UNIQUE NOT NULL,
    password_hash   VARCHAR(255) NOT NULL,
    full_name       VARCHAR(100) NOT NULL,
    role            ENUM('cashier', 'admin') DEFAULT 'cashier',
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_username (username)
);

-- =============================================
-- DAILY SALES TABLE (core of the puzzle solver)
-- =============================================
CREATE TABLE IF NOT EXISTS daily_sales (
    id                INT AUTO_INCREMENT PRIMARY KEY,
    user_id           INT NOT NULL,
    sale_date         DATE NOT NULL,
    opening_balance   DECIMAL(12,2) DEFAULT 0.00,
    cash_sales        DECIMAL(12,2) NOT NULL,
    non_cash_sales    DECIMAL(12,2) DEFAULT 0.00,
    payouts           DECIMAL(12,2) DEFAULT 0.00,
    closing_balance   DECIMAL(12,2) NOT NULL,
    notes             TEXT,

    -- AUTO CALCULATED VARIANCE (this solves the cash short mystery!)
    variance          DECIMAL(12,2) GENERATED ALWAYS AS (
        closing_balance - (opening_balance + cash_sales - payouts)
    ) STORED,

    created_at        TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_daily_entry (user_id, sale_date),   -- prevents double entry same day
    INDEX idx_sale_date (sale_date),
    INDEX idx_user_id (user_id)
);

-- =============================================
-- SAMPLE DATA (for testing)
-- =============================================
INSERT IGNORE INTO users (username, password_hash, full_name, role) VALUES
('admin', '$2a$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'System Admin', 'admin'),   -- password = "password"
('cashier1', '$2a$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'John Doe', 'cashier');

-- =============================================
-- VIEW FOR QUICK ANALYSIS (optional but very useful)
-- =============================================
CREATE OR REPLACE VIEW daily_variance_report AS
SELECT
    ds.sale_date,
    u.full_name,
    ds.opening_balance,
    ds.cash_sales,
    ds.non_cash_sales,
    ds.payouts,
    ds.closing_balance,
    ds.variance,
    CASE
        WHEN ds.variance > 0 THEN 'OVER'
        WHEN ds.variance < 0 THEN 'SHORT'
        ELSE 'BALANCED'
    END as status
FROM daily_sales ds
JOIN users u ON ds.user_id = u.id
ORDER BY ds.sale_date DESC;

-- =============================================
-- DONE!
-- =============================================