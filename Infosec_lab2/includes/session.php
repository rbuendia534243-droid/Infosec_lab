<?php
/**
 * Secure Session Management
 * Handles authentication, authorization, and session security
 * Security Level: Production-Ready
 */

if (!defined('SECURE_ACCESS')) {
    die('Direct access not permitted');
}

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/database.php';

class SessionManager {
    private static bool $initialized = false;
    
    /**
     * Initialize secure session
     */
    public static function init(): void {
        if (self::$initialized) {
            return;
        }
        
        // Set secure session parameters before starting
        ini_set('session.cookie_httponly', '1');
        ini_set('session.use_strict_mode', '1');
        ini_set('session.cookie_samesite', 'Strict');
        
        if (!session_id()) {
            session_start();
        }
        
        self::$initialized = true;
        
        // Validate and secure the session
        self::validateSession();
        self::regenerateIfNeeded();
    }
    
    /**
     * Validate session security parameters
     */
    private static function validateSession(): void {
        // Check if session is new
        if (!isset($_SESSION['created'])) {
            $_SESSION['created'] = time();
            $_SESSION['ip_address'] = getClientIP();
            $_SESSION['user_agent'] = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';
            return;
        }
        
        // Check IP binding (optional - can be strict or loose)
        if (isset($_SESSION['ip_address'])) {
            $currentIP = getClientIP();
            // Allow for minor network changes (last octet)
            if (!self::ipAddressesMatch($_SESSION['ip_address'], $currentIP)) {
                self::destroy('IP address mismatch');
                return;
            }
        }
        
        // Check User Agent (prevent session hijacking)
        if (isset($_SESSION['user_agent'])) {
            $currentUA = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';
            if ($_SESSION['user_agent'] !== $currentUA) {
                self::destroy('User agent mismatch');
                return;
            }
        }
        
        // Check session timeout
        if (isset($_SESSION['last_activity'])) {
            $inactive = time() - $_SESSION['last_activity'];
            if ($inactive > SESSION_TIMEOUT) {
                self::destroy('Session timeout');
                return;
            }
        }
        
        // Update last activity
        $_SESSION['last_activity'] = time();
    }
    
    /**
     * Check if IP addresses match (allows for subnet changes)
     */
    private static function ipAddressesMatch(string $stored, string $current): bool {
        // For strict matching, use exact comparison
        // For loose matching, compare first 3 octets
        $storedParts = explode('.', $stored);
        $currentParts = explode('.', $current);
        
        if (count($storedParts) !== 4 || count($currentParts) !== 4) {
            return $stored === $current; // IPv6 or other format - exact match
        }
        
        // Compare first 3 octets (allows for DHCP changes)
        return $storedParts[0] === $currentParts[0] &&
               $storedParts[1] === $currentParts[1] &&
               $storedParts[2] === $currentParts[2];
    }
    
    /**
     * Regenerate session ID periodically
     */
    private static function regenerateIfNeeded(): void {
        if (!isset($_SESSION['last_regeneration'])) {
            $_SESSION['last_regeneration'] = time();
            return;
        }
        
        $timeSinceRegeneration = time() - $_SESSION['last_regeneration'];
        
        if ($timeSinceRegeneration > SESSION_REGENERATE_INTERVAL) {
            // Backup session data
            $sessionData = $_SESSION;
            
            // Regenerate ID
            session_regenerate_id(true);
            
            // Restore session data
            $_SESSION = $sessionData;
            $_SESSION['last_regeneration'] = time();
        }
    }
    
    /**
     * Login user and create secure session
     */
    public static function login(string $username, string $password): array {
        // Rate limiting check
        if (!checkRateLimit('login_' . getClientIP(), MAX_LOGIN_ATTEMPTS, LOCKOUT_DURATION)) {
            return ['success' => false, 'message' => 'Too many login attempts. Please try again later.'];
        }
        
        // Check for account lockout
        $user = dbFetchOne(
            "SELECT id, username, password_hash, role, is_active, failed_login_attempts, locked_until 
             FROM users WHERE username = ?",
            [$username]
        );
        
        if (!$user) {
            // Don't reveal if username exists
            return ['success' => false, 'message' => 'Invalid username or password.'];
        }
        
        // Check if account is locked
        if ($user['locked_until'] && strtotime($user['locked_until']) > time()) {
            $waitTime = ceil((strtotime($user['locked_until']) - time()) / 60);
            return ['success' => false, 'message' => "Account locked. Please try again in {$waitTime} minutes."];
        }
        
        // Check if account is active
        if (!$user['is_active']) {
            return ['success' => false, 'message' => 'Account is disabled. Please contact administrator.'];
        }
        
        // Verify password
        if (!password_verify($password, $user['password_hash'])) {
            // Increment failed attempts
            dbQuery(
                "UPDATE users SET failed_login_attempts = failed_login_attempts + 1 
                 WHERE id = ?",
                [$user['id']]
            );
            
            // Lock account if max attempts reached
            if ($user['failed_login_attempts'] + 1 >= MAX_LOGIN_ATTEMPTS) {
                $lockUntil = date('Y-m-d H:i:s', time() + LOCKOUT_DURATION);
                dbQuery(
                    "UPDATE users SET locked_until = ? WHERE id = ?",
                    [$lockUntil, $user['id']]
                );
                
                // Log security event
                self::auditLog('login_failure_locked', 'users', $user['id'], null, null, 'failure', 'Account locked due to multiple failed attempts');
                
                return ['success' => false, 'message' => 'Account locked due to multiple failed attempts. Please try again in 15 minutes.'];
            }
            
            // Log failed attempt
            self::auditLog('login_failure', 'users', $user['id'], null, null, 'failure', 'Invalid password');
            
            return ['success' => false, 'message' => 'Invalid username or password.'];
        }
        
        // Successful login - reset failed attempts
        dbQuery(
            "UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login = NOW() 
             WHERE id = ?",
            [$user['id']]
        );
        
        // Create secure session
        self::init();
        
        // Store minimal data in session
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['role'] = $user['role'];
        $_SESSION['logged_in'] = true;
        $_SESSION['login_time'] = time();
        $_SESSION['created'] = time();
        $_SESSION['last_activity'] = time();
        $_SESSION['ip_address'] = getClientIP();
        $_SESSION['user_agent'] = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';
        $_SESSION['last_regeneration'] = time();
        
        // Regenerate ID for security
        session_regenerate_id(true);
        
        // Log successful login
        self::auditLog('login_success', 'users', $user['id'], null, null, 'success', 'User logged in successfully');
        
        return [
            'success' => true, 
            'user_id' => $user['id'],
            'username' => $user['username'],
            'role' => $user['role']
        ];
    }
    
    /**
     * Logout user and destroy session
     */
    public static function logout(): void {
        if (isset($_SESSION['user_id'])) {
            self::auditLog('logout', 'users', $_SESSION['user_id'], null, null, 'success', 'User logged out');
        }
        
        self::destroy('User logout');
    }
    
    /**
     * Check if user is logged in
     */
    public static function isLoggedIn(): bool {
        self::init();
        return isset($_SESSION['logged_in']) && $_SESSION['logged_in'] === true;
    }
    
    /**
     * Check if user is admin
     */
    public static function isAdmin(): bool {
        self::init();
        return self::isLoggedIn() && isset($_SESSION['role']) && $_SESSION['role'] === 'admin';
    }
    
    /**
     * Get current user ID
     */
    public static function getUserId(): ?int {
        self::init();
        return $_SESSION['user_id'] ?? null;
    }
    
    /**
     * Get current username
     */
    public static function getUsername(): ?string {
        self::init();
        return $_SESSION['username'] ?? null;
    }
    
    /**
     * Require authentication
     */
    public static function requireAuth(): void {
        self::init();
        
        if (!self::isLoggedIn()) {
            // Store intended URL for redirect after login
            $_SESSION['redirect_after_login'] = $_SERVER['REQUEST_URI'];
            
            header("Location: login.php");
            exit();
        }
    }
    
    /**
     * Require admin privileges
     */
    public static function requireAdmin(): void {
        self::requireAuth();
        
        if (!self::isAdmin()) {
            header("Location: dashboard.php?error=unauthorized");
            exit();
        }
    }
    
    /**
     * Destroy session completely
     */
    public static function destroy(string $reason = ''): void {
        if (!empty($reason)) {
            logSecurityEvent("Session destroyed: $reason", 'INFO');
        }
        
        // Clear session data
        $_SESSION = [];
        
        // Delete session cookie
        if (ini_get("session.use_cookies")) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', [
                'expires' => time() - 42000,
                'path' => $params["path"],
                'domain' => $params["domain"],
                'secure' => $params["secure"],
                'httponly' => $params["httponly"],
                'samesite' => 'Strict'
            ]);
        }
        
        // Destroy session
        session_destroy();
        
        // Re-initialize for potential new session
        self::$initialized = false;
    }
    
    /**
     * Create audit log entry
     */
    public static function auditLog(string $action, ?string $tableName = null, ?int $recordId = null, 
                                    $oldValues = null, $newValues = null, 
                                    string $status = 'success', ?string $message = null): void {
        try {
            $oldJson = $oldValues ? json_encode($oldValues) : null;
            $newJson = $newValues ? json_encode($newValues) : null;
            
            dbQuery(
                "INSERT INTO audit_log (user_id, username, action, table_name, record_id, 
                                        old_values, new_values, ip_address, user_agent, status, message)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    $_SESSION['user_id'] ?? null,
                    $_SESSION['username'] ?? null,
                    $action,
                    $tableName,
                    $recordId,
                    $oldJson,
                    $newJson,
                    getClientIP(),
                    $_SERVER['HTTP_USER_AGENT'] ?? null,
                    $status,
                    $message
                ]
            );
        } catch (Exception $e) {
            logSecurityEvent('Failed to create audit log: ' . $e->getMessage(), 'ERROR');
        }
    }
}

// Initialize session on include
SessionManager::init();
?>
