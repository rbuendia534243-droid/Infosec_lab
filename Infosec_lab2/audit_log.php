<?php
/**
 * Audit Log Viewer
 * Features: Authentication, pagination, filtering, admin-only access
 */

define('SECURE_ACCESS', true);
require_once 'includes/config.php';
require_once 'includes/database.php';
require_once 'includes/session.php';
require_once 'includes/validator.php';

// Require admin authentication
SessionManager::requireAdmin();

// Pagination settings
$perPage = 25;
$currentPage = max(1, filter_input(INPUT_GET, 'page', FILTER_VALIDATE_INT) ?: 1);
$offset = ($currentPage - 1) * $perPage;

// Filters
$actionFilter = sanitizeInput($_GET['action'] ?? '', 'string');
$userFilter = sanitizeInput($_GET['user'] ?? '', 'string');
$tableFilter = sanitizeInput($_GET['table'] ?? '', 'string');
$dateFrom = sanitizeInput($_GET['date_from'] ?? '', 'string');
$dateTo = sanitizeInput($_GET['date_to'] ?? '', 'string');
$statusFilter = sanitizeInput($_GET['status'] ?? '', 'string');

// Build query
$params = [];
$whereConditions = ['1=1'];

if ($actionFilter) {
    $whereConditions[] = 'action = ?';
    $params[] = $actionFilter;
}

if ($userFilter) {
    $whereConditions[] = 'username LIKE ?';
    $params[] = "%$userFilter%";
}

if ($tableFilter) {
    $whereConditions[] = 'table_name = ?';
    $params[] = $tableFilter;
}

if ($statusFilter) {
    $whereConditions[] = 'status = ?';
    $params[] = $statusFilter;
}

if ($dateFrom) {
    $whereConditions[] = 'created_at >= ?';
    $params[] = $dateFrom . ' 00:00:00';
}

if ($dateTo) {
    $whereConditions[] = 'created_at <= ?';
    $params[] = $dateTo . ' 23:59:59';
}

$whereClause = implode(' AND ', $whereConditions);

// Get total count
$countResult = dbFetchOne("SELECT COUNT(*) as total FROM audit_log WHERE $whereClause", $params);
$totalRecords = $countResult['total'] ?? 0;
$totalPages = ceil($totalRecords / $perPage);

// Get audit logs
$sql = "SELECT * FROM audit_log WHERE $whereClause ORDER BY created_at DESC LIMIT ? OFFSET ?";
$params[] = $perPage;
$params[] = $offset;

$logs = dbFetchAll($sql, $params);

// Get unique actions and tables for filter dropdowns
$actions = dbFetchAll("SELECT DISTINCT action FROM audit_log ORDER BY action");
$tables = dbFetchAll("SELECT DISTINCT table_name FROM audit_log WHERE table_name IS NOT NULL ORDER BY table_name");

// Generate CSRF token
$csrfToken = CSRFProtection::generateToken();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Audit Log - <?php echo e(APP_NAME); ?></title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
    <nav class="navbar">
        <div class="nav-brand">
            <h1><?php echo e(APP_NAME); ?></h1>
        </div>
        <div class="nav-user">
            <span>Welcome, <strong><?php echo e(SessionManager::getUsername()); ?></strong></span>
            <a href="dashboard.php" class="btn">Dashboard</a>
            <a href="logout.php" class="btn btn-logout">Logout</a>
        </div>
    </nav>
    
    <div class="container">
        <div class="dashboard-header">
            <h2>Audit Log</h2>
            <div class="actions">
                <a href="export_audit.php" class="btn btn-secondary">Export to CSV</a>
                <a href="dashboard.php" class="btn btn-secondary">Back to Dashboard</a>
            </div>
        </div>
        
        <!-- Filters -->
        <div class="filter-section">
            <form method="GET" action="" class="audit-filters">
                <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
                
                <div class="form-group">
                    <label>Action</label>
                    <select name="action" class="form-control">
                        <option value="">All Actions</option>
                        <?php foreach ($actions as $action): ?>
                            <option value="<?php echo e($action['action']); ?>" 
                                    <?php echo $actionFilter === $action['action'] ? 'selected' : ''; ?>>
                                <?php echo e(str_replace('_', ' ', ucfirst($action['action']))); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                
                <div class="form-group">
                    <label>User</label>
                    <input type="text" name="user" class="form-control" 
                           placeholder="Username" value="<?php echo e($userFilter); ?>">
                </div>
                
                <div class="form-group">
                    <label>Table</label>
                    <select name="table" class="form-control">
                        <option value="">All Tables</option>
                        <?php foreach ($tables as $table): ?>
                            <option value="<?php echo e($table['table_name']); ?>"
                                    <?php echo $tableFilter === $table['table_name'] ? 'selected' : ''; ?>>
                                <?php echo e(ucfirst($table['table_name'])); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                
                <div class="form-group">
                    <label>Status</label>
                    <select name="status" class="form-control">
                        <option value="">All</option>
                        <option value="success" <?php echo $statusFilter === 'success' ? 'selected' : ''; ?>>Success</option>
                        <option value="failure" <?php echo $statusFilter === 'failure' ? 'selected' : ''; ?>>Failure</option>
                    </select>
                </div>
                
                <div class="form-group">
                    <label>From Date</label>
                    <input type="date" name="date_from" class="form-control" value="<?php echo e($dateFrom); ?>">
                </div>
                
                <div class="form-group">
                    <label>To Date</label>
                    <input type="date" name="date_to" class="form-control" value="<?php echo e($dateTo); ?>">
                </div>
                
                <div class="form-group" style="align-self: flex-end;">
                    <button type="submit" class="btn btn-primary">Filter</button>
                    <a href="audit_log.php" class="btn btn-secondary">Clear</a>
                </div>
            </form>
        </div>
        
        <!-- Audit Log Table -->
        <div class="table-container">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Timestamp</th>
                        <th>User</th>
                        <th>Action</th>
                        <th>Table</th>
                        <th>Record ID</th>
                        <th>Status</th>
                        <th>IP Address</th>
                        <th>Message</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($logs)): ?>
                        <tr>
                            <td colspan="9" class="text-center">No audit records found.</td>
                        </tr>
                    <?php else: ?>
                        <?php foreach ($logs as $log): ?>
                            <tr>
                                <td><?php echo e($log['id']); ?></td>
                                <td><?php echo e(date('Y-m-d H:i:s', strtotime($log['created_at']))); ?></td>
                                <td><?php echo e($log['username'] ?? 'System'); ?></td>
                                <td><?php echo e(str_replace('_', ' ', ucfirst($log['action']))); ?></td>
                                <td><?php echo e($log['table_name'] ? ucfirst($log['table_name']) : '-'); ?></td>
                                <td><?php echo e($log['record_id'] ?? '-'); ?></td>
                                <td>
                                    <span class="badge badge-<?php echo $log['status'] === 'success' ? 'active' : 'suspended'; ?>">
                                        <?php echo e(ucfirst($log['status'])); ?>
                                    </span>
                                </td>
                                <td><?php echo e($log['ip_address']); ?></td>
                                <td><?php echo e($log['message'] ?? '-'); ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
        
        <!-- Pagination -->
        <?php if ($totalPages > 1): ?>
            <div class="pagination">
                <?php if ($currentPage > 1): ?>
                    <a href="?page=<?php echo $currentPage - 1; ?>&action=<?php echo e($actionFilter); ?>&user=<?php echo e($userFilter); ?>&table=<?php echo e($tableFilter); ?>&status=<?php echo e($statusFilter); ?>&date_from=<?php echo e($dateFrom); ?>&date_to=<?php echo e($dateTo); ?>">← Prev</a>
                <?php endif; ?>
                
                <?php for ($i = max(1, $currentPage - 2); $i <= min($totalPages, $currentPage + 2); $i++): ?>
                    <?php if ($i == $currentPage): ?>
                        <span class="current"><?php echo $i; ?></span>
                    <?php else: ?>
                        <a href="?page=<?php echo $i; ?>&action=<?php echo e($actionFilter); ?>&user=<?php echo e($userFilter); ?>&table=<?php echo e($tableFilter); ?>&status=<?php echo e($statusFilter); ?>&date_from=<?php echo e($dateFrom); ?>&date_to=<?php echo e($dateTo); ?>"><?php echo $i; ?></a>
                    <?php endif; ?>
                <?php endfor; ?>
                
                <?php if ($currentPage < $totalPages): ?>
                    <a href="?page=<?php echo $currentPage + 1; ?>&action=<?php echo e($actionFilter); ?>&user=<?php echo e($userFilter); ?>&table=<?php echo e($tableFilter); ?>&status=<?php echo e($statusFilter); ?>&date_from=<?php echo e($dateFrom); ?>&date_to=<?php echo e($dateTo); ?>">Next →</a>
                <?php endif; ?>
            </div>
        <?php endif; ?>
        
        <div class="dashboard-footer">
            <p>Showing <?php echo count($logs); ?> of <?php echo $totalRecords; ?> records | Page <?php echo $currentPage; ?> of <?php echo $totalPages; ?></p>
        </div>
    </div>
</body>
</html>
