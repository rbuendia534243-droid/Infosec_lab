<?php

define('SECURE_ACCESS', true);
require_once '../includes/config.php';
require_once '../includes/database.php';
require_once '../includes/session.php';


SessionManager::requireAdmin();

$backupDir = __DIR__ . '/../backups/';
$message = '';
$messageType = '';

if (!is_dir($backupDir)) {
    mkdir($backupDir, 0750, true);
}

if (isset($_POST['create_backup'])) {
    $filename = 'backup_' . date('Y-m-d_H-i-s') . '.sql';
    $filepath = $backupDir . $filename;
    
    try {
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
            
            SessionManager::auditLog('backup_create', null, null, null, 
                ['filename' => $filename, 'size' => filesize($filepath)], 
                'success', 'Database backup created successfully');
            
            $message = "Backup created successfully: $filename";
            $messageType = 'success';
        } else {
            throw new Exception('Backup command failed: ' . implode("\n", $output));
        }
    } catch (Exception $e) {
        logSecurityEvent('Backup failed: ' . $e->getMessage(), 'ERROR');
        $message = 'Failed to create backup. Error: ' . $e->getMessage();
        $messageType = 'danger';
    }
}

if (isset($_POST['restore_backup'])) {
    $filename = basename($_POST['backup_file']);
    $filepath = $backupDir . $filename;
    
    if (!file_exists($filepath) || !is_readable($filepath)) {
        $message = 'Invalid backup file selected.';
        $messageType = 'danger';
    } else {
        // Verify file extension
        $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
        if ($ext !== 'sql') {
            $message = 'Invalid file type. Only SQL files are allowed.';
            $messageType = 'danger';
        } else {
            try {
                $host = DB_HOST;
                $dbname = DB_NAME;
                $user = DB_USERNAME;
                $pass = DB_PASSWORD;
                
                // Create restore command
                $command = sprintf(
                    'mysql --host=%s --user=%s --password=%s %s < %s 2>&1',
                    escapeshellarg($host),
                    escapeshellarg($user),
                    escapeshellarg($pass),
                    escapeshellarg($dbname),
                    escapeshellarg($filepath)
                );
                
                exec($command, $output, $returnCode);
                
                if ($returnCode === 0) {
                    SessionManager::auditLog('backup_restore', null, null, null,
                        ['filename' => $filename], 'success', 'Database restored from backup');
                    
                    $message = "Database restored successfully from: $filename";
                    $messageType = 'success';
                } else {
                    throw new Exception('Restore command failed: ' . implode("\n", $output));
                }
            } catch (Exception $e) {
                logSecurityEvent('Restore failed: ' . $e->getMessage(), 'ERROR');
                $message = 'Failed to restore backup. Error: ' . $e->getMessage();
                $messageType = 'danger';
            }
        }
    }
}

// Delete backup
if (isset($_POST['delete_backup'])) {
    $filename = basename($_POST['backup_file']);
    $filepath = $backupDir . $filename;
    
    if (file_exists($filepath) && is_writable($filepath)) {
        unlink($filepath);
        SessionManager::auditLog('backup_delete', null, null, null,
            ['filename' => $filename], 'success', 'Backup file deleted');
        $message = "Backup deleted: $filename";
        $messageType = 'success';
    } else {
        $message = 'Failed to delete backup file.';
        $messageType = 'danger';
    }
}

// Get list of backups
$backups = [];
if (is_dir($backupDir)) {
    $files = glob($backupDir . '*.sql');
    rsort($files); // Newest first
    
    foreach ($files as $file) {
        $backups[] = [
            'filename' => basename($file),
            'size' => filesize($file),
            'created' => filemtime($file)
        ];
    }
}

$csrfToken = CSRFProtection::generateToken();

// Format file size
function formatSize($bytes) {
    $units = ['B', 'KB', 'MB', 'GB'];
    $unitIndex = 0;
    while ($bytes >= 1024 && $unitIndex < count($units) - 1) {
        $bytes /= 1024;
        $unitIndex++;
    }
    return round($bytes, 2) . ' ' . $units[$unitIndex];
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Backup & Restore - <?php echo e(APP_NAME); ?></title>
    <link rel="stylesheet" href="../assets/css/style.css">
    <style>
        .backup-info { 
            background: var(--gray-50); 
            padding: 1.5rem; 
            border-radius: var(--border-radius-lg);
            margin-bottom: 1.5rem;
        }
        .backup-info h3 {
            margin-bottom: 1rem;
            color: var(--gray-800);
        }
        .backup-info ul {
            margin-left: 1.5rem;
        }
        .backup-info li {
            margin-bottom: 0.5rem;
        }
        .code-block {
            background: var(--gray-800);
            color: var(--gray-100);
            padding: 1rem;
            border-radius: var(--border-radius);
            font-family: var(--font-mono);
            font-size: 0.8rem;
            overflow-x: auto;
            margin: 1rem 0;
        }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="nav-brand">
            <h1><?php echo e(APP_NAME); ?></h1>
        </div>
        <div class="nav-user">
            <span>Welcome, <strong><?php echo e(SessionManager::getUsername()); ?></strong></span>
            <a href="../dashboard.php" class="btn">Dashboard</a>
            <a href="../logout.php" class="btn btn-logout">Logout</a>
        </div>
    </nav>
    
    <div class="container">
        <div class="dashboard-header">
            <h2>Database Backup & Restore</h2>
            <div class="actions">
                <a href="../dashboard.php" class="btn btn-secondary">Back to Dashboard</a>
            </div>
        </div>
        
        <?php if ($message): ?>
            <div class="alert alert-<?php echo $messageType; ?>">
                <?php echo e($message); ?>
            </div>
        <?php endif; ?>
        
        <!-- Backup Information -->
        <div class="backup-info">
            <h3>Backup Strategy & Procedures</h3>
            <p><strong>Manual Backup Process:</strong></p>
            <ul>
                <li>Use the "Create Backup" button below to generate a full database backup</li>
                <li>Backups are stored in the <code>/backups/</code> directory</li>
                <li>Each backup is timestamped for easy identification</li>
                <li>Backup files include structure and data with DROP statements for clean restore</li>
            </ul>
            
            <p><strong>Automatic Backup Recommendation (Cron Job):</strong></p>
            <div class="code-block">
# Add to crontab for daily backups at 2:00 AM
0 2 * * * cd /path/to/project && php admin/backup_cron.php

# Weekly backup (every Sunday at 3:00 AM)
0 3 * * 0 cd /path/to/project && php admin/backup_cron.php weekly
            </div>
            
            <p><strong>Restore/Recovery Process:</strong></p>
            <ul>
                <li>Select a backup file from the list below</li>
                <li>Click "Restore Selected Backup" to restore the database</li>
                <li><strong>Warning:</strong> This will overwrite the current database</li>
                <li>Ensure you have a current backup before restoring</li>
            </ul>
        </div>
        
        <!-- Create Backup -->
        <div class="table-container">
            <h3 style="padding: 1rem;">Create New Backup</h3>
            <form method="POST" action="" style="padding: 1rem;">
                <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
                <button type="submit" name="create_backup" class="btn btn-primary">
                    Create Backup Now
                </button>
            </form>
        </div>
        
        <!-- Backup List -->
        <div class="table-container">
            <h3 style="padding: 1rem;">Available Backups</h3>
            
            <?php if (empty($backups)): ?>
                <p style="padding: 1rem;">No backups found. Create your first backup above.</p>
            <?php else: ?>
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Filename</th>
                            <th>Size</th>
                            <th>Created</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($backups as $backup): ?>
                            <tr>
                                <td><?php echo e($backup['filename']); ?></td>
                                <td><?php echo formatSize($backup['size']); ?></td>
                                <td><?php echo e(date('Y-m-d H:i:s', $backup['created'])); ?></td>
                                <td class="actions">
                                    <form method="POST" action="" style="display: inline;">
                                        <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
                                        <input type="hidden" name="backup_file" value="<?php echo e($backup['filename']); ?>">
                                        <button type="submit" name="restore_backup" class="btn btn-sm btn-warning"
                                                onclick="return confirm('WARNING: This will overwrite the current database. Are you sure?')">
                                            Restore
                                        </button>
                                        <button type="submit" name="delete_backup" class="btn btn-sm btn-danger"
                                                onclick="return confirm('Delete this backup file?')">
                                            Delete
                                        </button>
                                        <a href="download_backup.php?file=<?php echo e($backup['filename']); ?>&token=<?php echo e($csrfToken); ?>" 
                                           class="btn btn-sm btn-info">Download</a>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
        </div>
        
        <!-- Manual Backup Instructions -->
        <div class="backup-info">
            <h3>Manual Backup via phpMyAdmin</h3>
            <ol>
                <li>Open <a href="http://localhost/phpmyadmin" target="_blank">phpMyAdmin</a></li>
                <li>Select the <code><?php echo e(DB_NAME); ?></code> database</li>
                <li>Click the "Export" tab</li>
                <li>Choose "Custom" export method</li>
                <li>Ensure all tables are selected</li>
                <li>Check "Add DROP TABLE" option</li>
                <li>Click "Go" to download the SQL file</li>
            </ol>
            
            <h3>Manual Restore via phpMyAdmin</h3>
            <ol>
                <li>Open <a href="http://localhost/phpmyadmin" target="_blank">phpMyAdmin</a></li>
                <li>Select the <code><?php echo e(DB_NAME); ?></code> database (or create it)</li>
                <li>Click the "Import" tab</li>
                <li>Choose your backup SQL file</li>
                <li>Click "Go" to restore</li>
            </ol>
        </div>
    </div>
</body>
</html>
