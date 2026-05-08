<?php
/**
 * Export Audit Log to CSV
 * Admin-only access with date range filtering
 */

define('SECURE_ACCESS', true);
require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/database.php';
require_once __DIR__ . '/../includes/session.php';

// Require admin authentication
SessionManager::requireAdmin();

// Get filter parameters
$dateFrom = sanitizeInput($_GET['date_from'] ?? date('Y-m-d', strtotime('-30 days')), 'string');
$dateTo = sanitizeInput($_GET['date_to'] ?? date('Y-m-d'), 'string');
$actionFilter = sanitizeInput($_GET['action'] ?? '', 'string');

// Build query
$params = [$dateFrom . ' 00:00:00', $dateTo . ' 23:59:59'];
$sql = "SELECT * FROM audit_log WHERE created_at BETWEEN ? AND ?";

if ($actionFilter) {
    $sql .= " AND action = ?";
    $params[] = $actionFilter;
}

$sql .= " ORDER BY created_at DESC";

$logs = dbFetchAll($sql, $params);

// Generate filename
$filename = 'audit_log_' . date('Y-m-d_H-i-s') . '.csv';

// Log export action
SessionManager::auditLog('audit_export', null, null, null,
    ['date_from' => $dateFrom, 'date_to' => $dateTo, 'records' => count($logs)],
    'success', 'Audit log exported to CSV');

// Set headers
header('Content-Type: text/csv; charset=utf-8');
header('Content-Disposition: attachment; filename="' . $filename . '"');

// Open output stream
$output = fopen('php://output', 'w');

// UTF-8 BOM for Excel compatibility
fprintf($output, chr(0xEF).chr(0xBB).chr(0xBF));

// Headers
fputcsv($output, [
    'ID', 'Timestamp', 'User ID', 'Username', 'Action', 'Table', 'Record ID',
    'Status', 'IP Address', 'User Agent', 'Message', 'Old Values', 'New Values'
]);

// Data rows
foreach ($logs as $log) {
    fputcsv($output, [
        $log['id'],
        $log['created_at'],
        $log['user_id'] ?? '',
        $log['username'] ?? '',
        $log['action'],
        $log['table_name'] ?? '',
        $log['record_id'] ?? '',
        $log['status'],
        $log['ip_address'],
        $log['user_agent'] ?? '',
        $log['message'] ?? '',
        $log['old_values'] ?? '',
        $log['new_values'] ?? ''
    ]);
}

fclose($output);
exit;
?>
