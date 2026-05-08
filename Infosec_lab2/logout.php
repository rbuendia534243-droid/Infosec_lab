<?php
/**
 * Secure Logout
 * Features: Complete session destruction, cookie cleanup, audit logging
 */

define('SECURE_ACCESS', true);
require_once 'includes/config.php';
require_once 'includes/session.php';

// Log the logout before destroying session
if (SessionManager::isLoggedIn() && isset($_SESSION['user_id'])) {
    SessionManager::auditLog('logout', 'users', $_SESSION['user_id'], null, null, 'success', 'User logged out');
}

// Use the secure session manager to completely destroy session
SessionManager::logout();

// Additional security: clear any remaining session cookies manually
if (isset($_COOKIE[session_name()])) {
    setcookie(session_name(), '', [
        'expires' => time() - 3600,
        'path' => '/',
        'secure' => false,
        'httponly' => true,
        'samesite' => 'Strict'
    ]);
}

// Redirect to login with success message
secureRedirect('login.php?success=' . urlencode('You have been successfully logged out.'));
?>
