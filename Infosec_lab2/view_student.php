<?php
/**
 * Secure View Student Page
 * Features: Authentication, prepared statements, XSS protection
 */

define('SECURE_ACCESS', true);
require_once 'includes/config.php';
require_once 'includes/database.php';
require_once 'includes/session.php';
require_once 'includes/validator.php';

// Require authentication
SessionManager::requireAuth();

// Get and validate student ID
$studentId = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
$csrfToken = $_GET['token'] ?? '';

if (!$studentId) {
    secureRedirect('dashboard.php?error=' . urlencode('Invalid student ID'));
}

// Validate CSRF token
if (!CSRFProtection::validateToken($csrfToken)) {
    secureRedirect('dashboard.php?error=' . urlencode('Invalid security token'));
}

// Fetch student with course details
$student = dbFetchOne(
    "SELECT s.*, c.course_code, c.course_name, c.description as course_description,
            c.department, c.credits,
            u.username as created_by_name, u2.username as updated_by_name
     FROM students s
     LEFT JOIN courses c ON s.course_id = c.id
     LEFT JOIN users u ON s.created_by = u.id
     LEFT JOIN users u2 ON s.updated_by = u2.id
     WHERE s.id = ?",
    [$studentId]
);

if (!$student) {
    secureRedirect('dashboard.php?error=' . urlencode('Student not found'));
}

// Log view action
SessionManager::auditLog('student_view', 'students', $studentId, null, null, 'success', 'Student record viewed');

$isAdmin = SessionManager::isAdmin();
$csrfToken = CSRFProtection::generateToken();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>View Student - <?php echo e(APP_NAME); ?></title>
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
        <div class="form-container">
            <div class="dashboard-header">
                <h2>Student Details</h2>
                <div class="actions">
                    <a href="edit_student.php?id=<?php echo e($studentId); ?>&token=<?php echo e($csrfToken); ?>" 
                       class="btn btn-warning">Edit Student</a>
                    <a href="dashboard.php" class="btn btn-secondary">Back to List</a>
                </div>
            </div>
            
            <div class="table-container">
                <table class="data-table confirm-table">
                    <tr>
                        <th>Student ID</th>
                        <td><?php echo e($student['student_id']); ?></td>
                    </tr>
                    <tr>
                        <th>Full Name</th>
                        <td><?php echo e($student['fullname']); ?></td>
                    </tr>
                    <tr>
                        <th>Email Address</th>
                        <td><?php echo e($student['email']); ?></td>
                    </tr>
                    <tr>
                        <th>Phone Number</th>
                        <td><?php echo e($student['phone'] ?? 'N/A'); ?></td>
                    </tr>
                    <tr>
                        <th>Course</th>
                        <td>
                            <?php if ($student['course_code']): ?>
                                <?php echo e($student['course_code'] . ' - ' . $student['course_name']); ?><br>
                                <small><?php echo e($student['course_description'] ?? ''); ?></small><br>
                                <small>Department: <?php echo e($student['department'] ?? 'N/A'); ?> | 
                                       Credits: <?php echo e($student['credits'] ?? 'N/A'); ?></small>
                            <?php else: ?>
                                N/A
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th>Status</th>
                        <td>
                            <span class="badge badge-<?php echo e($student['status']); ?>">
                                <?php echo e(ucfirst($student['status'])); ?>
                            </span>
                        </td>
                    </tr>
                    <tr>
                        <th>Enrollment Year</th>
                        <td><?php echo e($student['enrollment_year'] ?? 'N/A'); ?></td>
                    </tr>
                    <tr>
                        <th>Address</th>
                        <td><?php echo nl2br(e($student['address'] ?? 'N/A')); ?></td>
                    </tr>
                    <tr>
                        <th>Created By</th>
                        <td><?php echo e($student['created_by_name'] ?? 'System'); ?> 
                            on <?php echo e(date('M d, Y H:i', strtotime($student['created_at']))); ?></td>
                    </tr>
                    <tr>
                        <th>Last Updated</th>
                        <td>
                            <?php if ($student['updated_by_name']): ?>
                                By <?php echo e($student['updated_by_name']); ?> 
                                on <?php echo e(date('M d, Y H:i', strtotime($student['updated_at']))); ?>
                            <?php else: ?>
                                <?php echo e(date('M d, Y H:i', strtotime($student['created_at']))); ?>
                            <?php endif; ?>
                        </td>
                    </tr>
                </table>
            </div>
            
            <div class="form-actions">
                <a href="edit_student.php?id=<?php echo e($studentId); ?>&token=<?php echo e($csrfToken); ?>" 
                   class="btn btn-warning">Edit</a>
                <?php if ($isAdmin): ?>
                    <a href="delete_student.php?id=<?php echo e($studentId); ?>&token=<?php echo e($csrfToken); ?>" 
                       class="btn btn-danger"
                       onclick="return confirm('Are you sure you want to delete this student?')">Delete</a>
                <?php endif; ?>
                <a href="dashboard.php" class="btn btn-secondary">Back</a>
            </div>
        </div>
    </div>
</body>
</html>
