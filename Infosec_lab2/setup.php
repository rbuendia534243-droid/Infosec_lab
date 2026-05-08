<?php
/**
 * System Setup Script
 * Run this once to verify installation and create necessary directories
 */

// Prevent access after setup
$lockFile = __DIR__ . '/.setup_complete';
if (file_exists($lockFile) && !isset($_GET['force'])) {
    die('Setup has already been completed. Delete .setup_complete to run again.');
}

$errors = [];
$warnings = [];
$success = [];

// Check PHP version
if (version_compare(PHP_VERSION, '8.0.0', '<')) {
    $errors[] = 'PHP version 8.0 or higher is required. Current: ' . PHP_VERSION;
} else {
    $success[] = 'PHP version ' . PHP_VERSION . ' - OK';
}

// Check required extensions
$requiredExtensions = ['pdo', 'pdo_mysql', 'json', 'mbstring'];
foreach ($requiredExtensions as $ext) {
    if (!extension_loaded($ext)) {
        $errors[] = "Required extension not loaded: $ext";
    } else {
        $success[] = "Extension $ext - OK";
    }
}

// Check directory structure
$directories = [
    'includes' => 0750,
    'logs' => 0750,
    'backups' => 0750,
    'assets/css' => 0755,
    'admin' => 0750,
    'database' => 0755,
    'docs' => 0755
];

foreach ($directories as $dir => $perms) {
    $path = __DIR__ . '/' . $dir;
    if (!is_dir($path)) {
        if (mkdir($path, $perms, true)) {
            $success[] = "Created directory: $dir";
        } else {
            $errors[] = "Failed to create directory: $dir";
        }
    } else {
        // Check permissions
        $currentPerms = fileperms($path) & 0777;
        if ($currentPerms < $perms) {
            $warnings[] = "Directory $dir has permissions " . sprintf('%04o', $currentPerms) . " (recommended: " . sprintf('%04o', $perms) . ")";
        } else {
            $success[] = "Directory $dir exists with correct permissions";
        }
    }
}

// Test database connection
try {
    require_once __DIR__ . '/includes/config.php';
    require_once __DIR__ . '/includes/database.php';
    
    // Try to connect
    $db = SecureDatabase::getInstance();
    $success[] = 'Database connection - OK';
    
    // Check if tables exist
    $tables = dbFetchAll("SHOW TABLES");
    $tableNames = array_column($tables, 'Tables_in_' . DB_NAME);
    
    $requiredTables = ['users', 'students', 'courses', 'audit_log'];
    foreach ($requiredTables as $table) {
        if (in_array($table, $tableNames)) {
            $success[] = "Table '$table' exists - OK";
        } else {
            $errors[] = "Required table '$table' not found. Please import database/secure_schema.sql";
        }
    }
    
} catch (Exception $e) {
    $errors[] = 'Database connection failed: ' . $e->getMessage();
    $errors[] = 'Please ensure MySQL is running and config.php has correct credentials';
}

// Check for default admin
try {
    $admin = dbFetchOne("SELECT id, username, role FROM users WHERE username = 'admin'");
    if ($admin) {
        if ($admin['role'] === 'admin') {
            $success[] = 'Default admin account exists - OK';
            $warnings[] = 'Default password: Admin@123 - Please change after first login!';
        } else {
            $errors[] = 'Admin account exists but does not have admin role';
        }
    } else {
        $warnings[] = 'No admin account found. Please import the database schema.';
    }
} catch (Exception $e) {
    // Ignore if database connection failed earlier
}

// Security recommendations
if (!extension_loaded('openssl')) {
    $warnings[] = 'OpenSSL extension not loaded (recommended for stronger security)';
}

if (ini_get('display_errors')) {
    $warnings[] = 'display_errors is enabled in php.ini (should be disabled in production)';
}

if (!ini_get('session.cookie_httponly')) {
    $warnings[] = 'session.cookie_httponly is not enabled in php.ini';
}

// Create lock file if no errors
if (empty($errors)) {
    file_put_contents($lockFile, date('Y-m-d H:i:s'));
}

?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>System Setup - Secure Student Management System</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            line-height: 1.6;
            max-width: 800px;
            margin: 50px auto;
            padding: 20px;
            background: #f5f5f5;
        }
        .setup-container {
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            border-bottom: 2px solid #4CAF50;
            padding-bottom: 10px;
        }
        .status {
            padding: 10px 15px;
            margin: 10px 0;
            border-radius: 4px;
            border-left: 4px solid;
        }
        .success {
            background: #d4edda;
            border-color: #28a745;
            color: #155724;
        }
        .warning {
            background: #fff3cd;
            border-color: #ffc107;
            color: #856404;
        }
        .error {
            background: #f8d7da;
            border-color: #dc3545;
            color: #721c24;
        }
        .actions {
            margin-top: 30px;
            padding-top: 20px;
            border-top: 1px solid #ddd;
        }
        .btn {
            display: inline-block;
            padding: 10px 20px;
            background: #4CAF50;
            color: white;
            text-decoration: none;
            border-radius: 4px;
            margin-right: 10px;
        }
        .btn:hover {
            background: #45a049;
        }
        .btn-secondary {
            background: #6c757d;
        }
        .btn-secondary:hover {
            background: #5a6268;
        }
        .summary {
            margin: 20px 0;
            padding: 15px;
            background: #f8f9fa;
            border-radius: 4px;
        }
        code {
            background: #e9ecef;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: monospace;
        }
    </style>
</head>
<body>
    <div class="setup-container">
        <h1>System Setup Verification</h1>
        
        <div class="summary">
            <strong>Summary:</strong>
            <?php echo count($success); ?> checks passed, 
            <?php echo count($warnings); ?> warnings, 
            <?php echo count($errors); ?> errors
        </div>
        
        <?php if (!empty($errors)): ?>
            <h3 style="color: #dc3545;">Errors (Must Fix)</h3>
            <?php foreach ($errors as $msg): ?>
                <div class="status error">❌ <?php echo htmlspecialchars($msg); ?></div>
            <?php endforeach; ?>
        <?php endif; ?>
        
        <?php if (!empty($warnings)): ?>
            <h3 style="color: #ffc107;">Warnings (Recommended)</h3>
            <?php foreach ($warnings as $msg): ?>
                <div class="status warning">⚠️ <?php echo htmlspecialchars($msg); ?></div>
            <?php endforeach; ?>
        <?php endif; ?>
        
        <?php if (!empty($success)): ?>
            <h3 style="color: #28a745;">Passed Checks</h3>
            <?php foreach ($success as $msg): ?>
                <div class="status success">✓ <?php echo htmlspecialchars($msg); ?></div>
            <?php endforeach; ?>
        <?php endif; ?>
        
        <div class="actions">
            <?php if (empty($errors)): ?>
                <p style="color: #28a745; font-weight: bold;">✓ System is ready!</p>
                <a href="login.php" class="btn">Go to Login</a>
                <a href="README.md" class="btn btn-secondary" target="_blank">View Documentation</a>
            <?php else: ?>
                <p style="color: #dc3545; font-weight: bold;">✗ Please fix errors above before using the system.</p>
                <a href="?force=1" class="btn btn-secondary">Retry Setup</a>
            <?php endif; ?>
        </div>
        
        <?php if (empty($errors)): ?>
        <div style="margin-top: 30px; padding: 15px; background: #e7f3ff; border-radius: 4px;">
            <h3>Next Steps:</h3>
            <ol>
                <li>Login with default credentials: <code>admin</code> / <code>Admin@123</code></li>
                <li>Change the default password immediately</li>
                <li>Review the <a href="docs/SECURITY_DOCUMENTATION.md">Security Documentation</a></li>
                <li>Set up automated backups (see README.md)</li>
                <li>Configure HTTPS for production use</li>
            </ol>
        </div>
        <?php endif; ?>
        
        <div style="margin-top: 30px; padding: 15px; background: #fff3cd; border-radius: 4px;">
            <h3>Important Security Notes:</h3>
            <ul>
                <li>Delete this <code>setup.php</code> file after successful installation</li>
                <li>Ensure <code>logs/</code> and <code>backups/</code> directories are not accessible via web browser</li>
                <li>Change default passwords before production deployment</li>
                <li>Enable HTTPS and update session settings in production</li>
            </ul>
        </div>
    </div>
</body>
</html>
