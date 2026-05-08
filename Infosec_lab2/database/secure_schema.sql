-- =====================================================
-- SECURE STUDENT MANAGEMENT SYSTEM - DATABASE SCHEMA
-- =====================================================
-- Description: Normalized database with security features
-- Author: Security Enhancement Team
-- Date: May 2025
-- =====================================================

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@OLD_COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

-- --------------------------------------------------------
-- Database: `infosec_lab_secure`
-- --------------------------------------------------------
CREATE DATABASE IF NOT EXISTS `infosec_lab_secure` 
    CHARACTER SET utf8mb4 
    COLLATE utf8mb4_unicode_ci;

USE `infosec_lab_secure`;

-- =====================================================
-- TABLE: users (SECURE VERSION)
-- =====================================================
-- Changes from insecure version:
-- 1. Password field increased to 255 chars for bcrypt
-- 2. Added role field for access control
-- 3. Added timestamps for audit trail
-- 4. Added email field for contact
-- 5. Added is_active for account management
-- 6. Added unique constraint on username
-- =====================================================

CREATE TABLE IF NOT EXISTS `users` (
  `id` int(11) UNSIGNED NOT NULL AUTO_INCREMENT,
  `username` varchar(50) NOT NULL,
  `password_hash` varchar(255) NOT NULL COMMENT 'BCRYPT hashed password',
  `email` varchar(100) NOT NULL,
  `role` enum('admin','user') NOT NULL DEFAULT 'user' COMMENT 'Role-based access control',
  `is_active` tinyint(1) NOT NULL DEFAULT 1 COMMENT 'Account status',
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  `last_login` datetime DEFAULT NULL,
  `failed_login_attempts` tinyint(3) UNSIGNED NOT NULL DEFAULT 0,
  `locked_until` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `idx_username` (`username`),
  UNIQUE KEY `idx_email` (`email`),
  KEY `idx_role` (`role`),
  KEY `idx_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =====================================================
-- TABLE: courses (NORMALIZED)
-- =====================================================
-- Normalization: Separated course information to reduce redundancy
-- Each course has one entry, students reference via course_id
-- =====================================================

CREATE TABLE IF NOT EXISTS `courses` (
  `id` int(11) UNSIGNED NOT NULL AUTO_INCREMENT,
  `course_code` varchar(20) NOT NULL COMMENT 'e.g., CS101, IT201',
  `course_name` varchar(100) NOT NULL,
  `description` text,
  `department` varchar(50) DEFAULT NULL,
  `credits` tinyint(2) UNSIGNED DEFAULT 3,
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `idx_course_code` (`course_code`),
  KEY `idx_department` (`department`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =====================================================
-- TABLE: students (NORMALIZED)
-- =====================================================
-- Changes from insecure version:
-- 1. Removed course_description (normalized to courses table)
-- 2. Added course_id as foreign key
-- 3. Added data validation constraints
-- 4. Added user_id to track who created the record
-- 5. Added timestamps for audit trail
-- 6. Added proper indexes for performance
-- =====================================================

CREATE TABLE IF NOT EXISTS `students` (
  `id` int(11) UNSIGNED NOT NULL AUTO_INCREMENT,
  `student_id` varchar(20) NOT NULL COMMENT 'Unique student ID (e.g., 20230001)',
  `fullname` varchar(100) NOT NULL,
  `email` varchar(100) NOT NULL,
  `phone` varchar(20) DEFAULT NULL,
  `course_id` int(11) UNSIGNED DEFAULT NULL,
  `enrollment_year` year DEFAULT NULL,
  `status` enum('active','inactive','graduated','suspended') NOT NULL DEFAULT 'active',
  `address` text,
  `created_by` int(11) UNSIGNED DEFAULT NULL,
  `updated_by` int(11) UNSIGNED DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `idx_student_id` (`student_id`),
  UNIQUE KEY `idx_student_email` (`email`),
  KEY `idx_course_id` (`course_id`),
  KEY `idx_status` (`status`),
  KEY `idx_fullname` (`fullname`),
  CONSTRAINT `fk_students_course` 
    FOREIGN KEY (`course_id`) 
    REFERENCES `courses`(`id`) 
    ON DELETE SET NULL 
    ON UPDATE CASCADE,
  CONSTRAINT `fk_students_created_by` 
    FOREIGN KEY (`created_by`) 
    REFERENCES `users`(`id`) 
    ON DELETE SET NULL,
  CONSTRAINT `fk_students_updated_by` 
    FOREIGN KEY (`updated_by`) 
    REFERENCES `users`(`id`) 
    ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =====================================================
-- TABLE: audit_log (SECURITY FEATURE)
-- =====================================================
-- Purpose: Track all important actions for security auditing
-- =====================================================

CREATE TABLE IF NOT EXISTS `audit_log` (
  `id` int(11) UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` int(11) UNSIGNED DEFAULT NULL,
  `username` varchar(50) DEFAULT NULL,
  `action` varchar(50) NOT NULL COMMENT 'login, logout, create, update, delete',
  `table_name` varchar(50) DEFAULT NULL,
  `record_id` int(11) UNSIGNED DEFAULT NULL,
  `old_values` json DEFAULT NULL,
  `new_values` json DEFAULT NULL,
  `ip_address` varchar(45) NOT NULL,
  `user_agent` varchar(255) DEFAULT NULL,
  `status` enum('success','failure') NOT NULL,
  `message` varchar(255) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_user_id` (`user_id`),
  KEY `idx_action` (`action`),
  KEY `idx_created_at` (`created_at`),
  KEY `idx_ip_address` (`ip_address`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =====================================================
-- TABLE: csrf_tokens (SECURITY FEATURE)
-- =====================================================
-- Purpose: Store CSRF tokens for form validation
-- Auto-cleanup via cron or scheduled task
-- =====================================================

CREATE TABLE IF NOT EXISTS `csrf_tokens` (
  `id` int(11) UNSIGNED NOT NULL AUTO_INCREMENT,
  `session_id` varchar(128) NOT NULL,
  `token` varchar(64) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `expires_at` timestamp NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `idx_session_token` (`session_id`, `token`),
  KEY `idx_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =====================================================
-- INSERT DEFAULT DATA
-- =====================================================

-- Insert default admin user (password: Admin@123)
-- NOTE: In production, change this password immediately after first login
INSERT INTO `users` (`username`, `password_hash`, `email`, `role`, `is_active`) VALUES
('admin', '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'admin@university.edu', 'admin', 1);
-- Password hash above is for: Admin@123

-- Insert sample courses
INSERT INTO `courses` (`course_code`, `course_name`, `description`, `department`, `credits`) VALUES
('CS101', 'Introduction to Computer Science', 'Fundamentals of programming and computer systems', 'Computer Science', 3),
('CS201', 'Data Structures', 'Advanced data structures and algorithms', 'Computer Science', 3),
('IT301', 'Information Security', 'Principles of information security and cryptography', 'Information Technology', 3),
('IS401', 'Database Management Systems', 'Design and implementation of database systems', 'Information Systems', 3),
('SE501', 'Software Engineering', 'Software development lifecycle and best practices', 'Software Engineering', 4);

-- =====================================================
-- STORED PROCEDURES FOR BACKUP/MAINTENANCE
-- =====================================================

DELIMITER //

-- Procedure to clean up expired CSRF tokens
CREATE PROCEDURE IF NOT EXISTS `cleanup_expired_tokens`()
BEGIN
    DELETE FROM `csrf_tokens` WHERE `expires_at` < NOW();
    SELECT ROW_COUNT() AS deleted_tokens;
END //

-- Procedure to clean up old audit logs (keep last 90 days)
CREATE PROCEDURE IF NOT EXISTS `cleanup_old_audit_logs`()
BEGIN
    DELETE FROM `audit_log` WHERE `created_at` < DATE_SUB(NOW(), INTERVAL 90 DAY);
    SELECT ROW_COUNT() AS deleted_logs;
END //

-- Procedure to get backup summary
CREATE PROCEDURE IF NOT EXISTS `get_table_statistics`()
BEGIN
    SELECT 
        'users' as table_name, COUNT(*) as record_count FROM users
    UNION ALL
    SELECT 
        'students', COUNT(*) FROM students
    UNION ALL
    SELECT 
        'courses', COUNT(*) FROM courses
    UNION ALL
    SELECT 
        'audit_log', COUNT(*) FROM audit_log;
END //

DELIMITER ;

-- =====================================================
-- EVENTS FOR AUTOMATIC MAINTENANCE
-- =====================================================

-- Event to clean up expired tokens daily
SET GLOBAL event_scheduler = ON;

DELIMITER //

CREATE EVENT IF NOT EXISTS `cleanup_tokens_daily`
ON SCHEDULE EVERY 1 DAY
STARTS CURRENT_TIMESTAMP
DO
BEGIN
    CALL cleanup_expired_tokens();
END //

CREATE EVENT IF NOT EXISTS `cleanup_audit_logs_monthly`
ON SCHEDULE EVERY 1 MONTH
STARTS CURRENT_TIMESTAMP
DO
BEGIN
    CALL cleanup_old_audit_logs();
END //

DELIMITER ;

-- =====================================================
-- END OF SCHEMA
-- =====================================================

COMMIT;

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
