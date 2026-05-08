<?php
/**
 * Automated Backup Script
 * Usage: php admin/backup_cron.php [weekly|daily]
 * Recommended: Run via cron job
 */

define('SECURE_ACCESS', true);
require_once __DIR__ . '/../includes/config.php';

// This script should only be run from CLI
if (php_sapi_name() !== 'cli') {
    die('This script can only be run from command line');
}

$backupType = $argv[1] ?? 'daily';
$backupDir = __DIR__ . '/../backups/';

// Ensure backup directory exists
if (!is_dir($backupDir)) {
    mkdir($backupDir, 0750, true);
}

// Generate filename
$date = date('Y-m-d_H-i-s');
$typePrefix = $backupType === 'weekly' ? 'weekly_' : '';
$filename = $typePrefix . 'backup_' . $date . '.sql';
$filepath = $backupDir . $filename;

// Create backup
$host = DB_HOST;
$dbname = DB_NAME;
$user = DB_USERNAME;
$pass = DB_PASSWORD;

$command = sprintf(
    'mysqldump --host=%s --user=%s --password=%s --databases %s --add-drop-database --add-drop-table --routines --events > %s 2>&1',
    escapeshellarg($host),
    escapeshellarg($user),
    escapeshellarg($pass),
    escapeshellarg($dbname),
    escapeshellarg($filepath)
);

exec($command, $output, $returnCode);

if ($returnCode === 0 && file_exists($filepath) && filesize($filepath) > 0) {
    chmod($filepath, 0640);
    echo "[SUCCESS] Backup created: $filename (" . formatBytes(filesize($filepath)) . ")\n";
    
    // Clean old backups
    cleanupOldBackups($backupDir, $backupType);
    exit(0);
} else {
    echo "[ERROR] Backup failed: " . implode("\n", $output) . "\n";
    exit(1);
}

function formatBytes($bytes) {
    $units = ['B', 'KB', 'MB', 'GB'];
    $unitIndex = 0;
    while ($bytes >= 1024 && $unitIndex < count($units) - 1) {
        $bytes /= 1024;
        $unitIndex++;
    }
    return round($bytes, 2) . ' ' . $units[$unitIndex];
}

function cleanupOldBackups($dir, $type) {
    $pattern = $type === 'weekly' ? 'weekly_backup_*.sql' : 'backup_*.sql';
    $files = glob($dir . $pattern);
    
    // Sort by modification time
    usort($files, function($a, $b) {
        return filemtime($b) - filemtime($a);
    });
    
    // Keep last 7 daily or 4 weekly backups
    $keepCount = $type === 'weekly' ? 4 : 7;
    
    for ($i = $keepCount; $i < count($files); $i++) {
        unlink($files[$i]);
        echo "[INFO] Deleted old backup: " . basename($files[$i]) . "\n";
    }
}
?>
