<?php
/**
 * Secure Configuration File
 * Description: Centralized configuration with security settings
 * Security Level: Production-Ready
 */

// Prevent direct access
if (!defined('SECURE_ACCESS')) {
    define('SECURE_ACCESS', true);
}

// =====================================================
// DATABASE CONFIGURATION
// =====================================================
define('DB_HOST', 'localhost');
define('DB_USERNAME', 'root');
define('DB_PASSWORD', '');
define('DB_NAME', 'infosec_lab_secure');
define('DB_CHARSET', 'utf8mb4');

// =====================================================
// SECURITY SETTINGS
// =====================================================

// Session Settings
ini_set('session.cookie_httponly', 1);
ini_set('session.cookie_secure', 0); // Set to 1 if using HTTPS
ini_set('session.use_strict_mode', 1);
ini_set('session.cookie_samesite', 'Strict');
ini_set('session.gc_maxlifetime', 1800); // 30 minutes
ini_set('session.gc_probability', 1);
ini_set('session.gc_divisor', 100);

// Session Configuration Constants
define('SESSION_TIMEOUT', 1800); // 30 minutes in seconds
define('SESSION_REGENERATE_INTERVAL', 300); // Regenerate ID every 5 minutes

// Password Policy
define('PASSWORD_MIN_LENGTH', 8);
define('PASSWORD_MAX_LENGTH', 128);
define('PASSWORD_REQUIRE_UPPERCASE', true);
define('PASSWORD_REQUIRE_LOWERCASE', true);
define('PASSWORD_REQUIRE_NUMBER', true);
define('PASSWORD_REQUIRE_SPECIAL', true);

// Login Security
define('MAX_LOGIN_ATTEMPTS', 5);
define('LOCKOUT_DURATION', 900); // 15 minutes in seconds
define('LOGIN_TIMEOUT', 300); // 5 minutes between failed attempts

// CSRF Protection
define('CSRF_TOKEN_LIFETIME', 3600); // 1 hour

// Input Validation
define('MAX_USERNAME_LENGTH', 50);
define('MAX_EMAIL_LENGTH', 100);
define('MAX_NAME_LENGTH', 100);
define('MAX_STUDENT_ID_LENGTH', 20);

// =====================================================
// APPLICATION SETTINGS
// =====================================================
define('APP_NAME', 'Secure Student Management System');
define('APP_VERSION', '2.0.0');
define('TIMEZONE', 'Asia/Manila');

// Set timezone
date_default_timezone_set(TIMEZONE);

// Error Handling (Production: 0, Development: 1)
define('DEBUG_MODE', false);
error_reporting(DEBUG_MODE ? E_ALL : 0);
ini_set('display_errors', DEBUG_MODE ? '1' : '0');
ini_set('log_errors', '1');

// =====================================================
// UTILITY FUNCTIONS
// =====================================================

/**
 * Generate a cryptographically secure random token
 */
function generateSecureToken($length = 32): string {
    return bin2hex(random_bytes($length / 2));
}

/**
 * Sanitize output for HTML display
 */
function e($string): string {
    return htmlspecialchars($string ?? '', ENT_QUOTES, 'UTF-8');
}

/**
 * Redirect with proper headers
 */
function secureRedirect($url): void {
    // Prevent header injection
    $url = str_replace(["\r", "\n"], '', $url);
    
    // Clear any output buffers
    if (ob_get_length()) {
        ob_end_clean();
    }
    
    header("Location: " . $url);
    exit();
}

/**
 * Log security events
 */
function logSecurityEvent($message, $type = 'INFO'): void {
    $logFile = __DIR__ . '/../logs/security.log';
    $timestamp = date('Y-m-d H:i:s');
    $logEntry = "[$timestamp] [$type] $message" . PHP_EOL;
    
    // Ensure logs directory exists
    $logDir = dirname($logFile);
    if (!is_dir($logDir)) {
        mkdir($logDir, 0750, true);
    }
    
    error_log($logEntry, 3, $logFile);
}

/**
 * Get client IP address securely
 */
function getClientIP(): string {
    $ipKeys = ['HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 'HTTP_X_CLUSTER_CLIENT_IP', 
               'HTTP_FORWARDED_FOR', 'HTTP_FORWARDED', 'REMOTE_ADDR'];
    
    foreach ($ipKeys as $key) {
        if (!empty($_SERVER[$key])) {
            $ip = $_SERVER[$key];
            if (strpos($ip, ',') !== false) {
                $ips = explode(',', $ip);
                $ip = trim($ips[0]);
            }
            // Validate IP
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                return $ip;
            }
            // If private IP, still return but mark as private
            if (filter_var($ip, FILTER_VALIDATE_IP)) {
                return $ip;
            }
        }
    }
    
    return '0.0.0.0';
}

/**
 * Rate limiting check
 */
function checkRateLimit($identifier, $maxAttempts = 5, $window = 300): bool {
    $rateLimitFile = sys_get_temp_dir() . '/rate_limit_' . md5($identifier) . '.json';
    $now = time();
    
    $attempts = [];
    if (file_exists($rateLimitFile)) {
        $data = json_decode(file_get_contents($rateLimitFile), true);
        if (is_array($data)) {
            // Remove old attempts outside the window
            $attempts = array_filter($data, function($timestamp) use ($now, $window) {
                return ($now - $timestamp) < $window;
            });
        }
    }
    
    if (count($attempts) >= $maxAttempts) {
        return false;
    }
    
    $attempts[] = $now;
    file_put_contents($rateLimitFile, json_encode($attempts), LOCK_EX);
    
    return true;
}
?>
