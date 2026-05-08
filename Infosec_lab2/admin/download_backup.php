<?php
/**
 * Secure Backup Download
 * Validates admin access and serves backup file securely
 */

define('SECURE_ACCESS', true);
require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/database.php';
require_once __DIR__ . '/../includes/session.php';

// Require admin authentication
SessionManager::requireAdmin();

$filename = basename($_GET['file'] ?? '');
$token = $_GET['token'] ?? '';

// Validate CSRF token
if (!CSRFProtection::validateToken($token)) {
    http_response_code(403);
    die('Invalid security token');
}

// Validate filename
if (empty($filename) || !preg_match('/^[\w\-]+\.sql$/', $filename)) {
    http_response_code(400);
    die('Invalid filename');
}

$filepath = __DIR__ . '/../backups/' . $filename;

// Check file exists and is readable
if (!file_exists($filepath) || !is_readable($filepath)) {
    http_response_code(404);
    die('File not found');
}

// Log download
SessionManager::auditLog('backup_download', null, null, null, 
    ['filename' => $filename, 'size' => filesize($filepath)], 
    'success', 'Backup file downloaded');

// Set headers for download
header('Content-Type: application/octet-stream');
header('Content-Disposition: attachment; filename="' . $filename . '"');
header('Content-Length: ' . filesize($filepath));
header('Cache-Control: no-cache, must-revalidate');
header('Expires: 0');

// Output file
readfile($filepath);
exit;
?>
