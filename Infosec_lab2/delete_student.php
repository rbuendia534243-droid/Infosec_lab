<?php
/**
 * Secure Delete Student
 * Features: Authentication, CSRF validation, prepared statements, audit logging, admin-only
 */

define('SECURE_ACCESS', true);
require_once 'includes/config.php';
require_once 'includes/database.php';
require_once 'includes/session.php';
require_once 'includes/validator.php';

// Require admin authentication
SessionManager::requireAdmin();

// Get parameters
$studentId = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
$csrfToken = $_GET['token'] ?? '';

// Validate student ID
if (!$studentId) {
    secureRedirect('dashboard.php?error=' . urlencode('Invalid student ID'));
}

// Validate CSRF token
if (!CSRFProtection::validateToken($csrfToken)) {
    SessionManager::auditLog('delete_attempt_failed', 'students', $studentId, null, null, 
        'failure', 'Invalid CSRF token');
    secureRedirect('dashboard.php?error=' . urlencode('Invalid security token'));
}

// Get student details before deletion for audit log
$student = dbFetchOne(
    "SELECT s.id, s.student_id, s.fullname, s.email, s.course_id, c.course_code
     FROM students s
     LEFT JOIN courses c ON s.course_id = c.id
     WHERE s.id = ?",
    [$studentId]
);

if (!$student) {
    secureRedirect('dashboard.php?error=' . urlencode('Student not found'));
}

// Additional confirmation via POST for destructive action
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    // Show confirmation page
    ?>
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Confirm Delete - <?php echo e(APP_NAME); ?></title>
        <link rel="stylesheet" href="assets/css/style.css">
    </head>
    <body>
        <div class="container">
            <div class="confirmation-box">
                <h2>Confirm Deletion</h2>
                <div class="alert alert-warning">
                    <p><strong>Warning:</strong> This action cannot be undone.</p>
                </div>
                <p>Are you sure you want to delete the following student?</p>
                
                <table class="confirm-table">
                    <tr>
                        <th>Student ID:</th>
                        <td><?php echo e($student['student_id']); ?></td>
                    </tr>
                    <tr>
                        <th>Full Name:</th>
                        <td><?php echo e($student['fullname']); ?></td>
                    </tr>
                    <tr>
                        <th>Email:</th>
                        <td><?php echo e($student['email']); ?></td>
                    </tr>
                    <tr>
                        <th>Course:</th>
                        <td><?php echo e($student['course_code'] ?? 'N/A'); ?></td>
                    </tr>
                </table>
                
                <form method="POST" action="" class="confirm-form">
                    <input type="hidden" name="csrf_token" value="<?php echo e(CSRFProtection::generateToken()); ?>">
                    <input type="hidden" name="confirm" value="yes">
                    
                    <button type="submit" class="btn btn-danger">Yes, Delete Student</button>
                    <a href="dashboard.php" class="btn btn-secondary">Cancel</a>
                </form>
            </div>
        </div>
    </body>
    </html>
    <?php
    exit;
}

// Handle confirmed deletion
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Verify POST CSRF token
    if (!CSRFProtection::verifyRequest()) {
        SessionManager::auditLog('delete_confirmed_failed', 'students', $studentId, $student, null,
            'failure', 'CSRF validation failed on delete confirmation');
        secureRedirect('dashboard.php?error=' . urlencode('Invalid security token'));
    }
    
    if ($_POST['confirm'] === 'yes') {
        try {
            // Delete with prepared statement
            dbQuery("DELETE FROM students WHERE id = ?", [$studentId]);
            
            // Audit log the deletion
            SessionManager::auditLog('student_delete', 'students', $studentId, $student, null,
                'success', 'Student record permanently deleted');
            
            logSecurityEvent("Student ID {$student['student_id']} deleted by " . SessionManager::getUsername(), 'INFO');
            
            secureRedirect('dashboard.php?success=' . urlencode('Student deleted successfully'));
            
        } catch (Exception $e) {
            SessionManager::auditLog('student_delete_failed', 'students', $studentId, null, null,
                'failure', 'Database error: ' . $e->getMessage());
            secureRedirect('dashboard.php?error=' . urlencode('Failed to delete student'));
        }
    }
}

// Fallback redirect
secureRedirect('dashboard.php');
