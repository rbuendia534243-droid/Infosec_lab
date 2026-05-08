<?php
/**
 * Secure Dashboard
 * Features: Authentication, XSS protection, prepared statements, audit logging
 */

define('SECURE_ACCESS', true);
require_once 'includes/config.php';
require_once 'includes/database.php';
require_once 'includes/session.php';
require_once 'includes/validator.php';

// Require authentication
SessionManager::requireAuth();

// Handle messages
$error = $_GET['error'] ?? '';
$success = $_GET['success'] ?? '';

// Get search/filter parameters
$search = sanitizeInput($_GET['search'] ?? '', 'string');
$courseFilter = sanitizeInput($_GET['course'] ?? '', 'string');
$statusFilter = sanitizeInput($_GET['status'] ?? '', 'string');

// Build query dynamically with prepared statements
$params = [];
$sql = "SELECT s.id, s.student_id, s.fullname, s.email, s.phone, s.status,
               s.enrollment_year, s.created_at,
               c.course_code, c.course_name, 
               u.username as created_by_name
        FROM students s
        LEFT JOIN courses c ON s.course_id = c.id
        LEFT JOIN users u ON s.created_by = u.id
        WHERE 1=1";

if ($search) {
    $sql .= " AND (s.fullname LIKE ? OR s.student_id LIKE ? OR s.email LIKE ?)";
    $searchParam = "%$search%";
    $params[] = $searchParam;
    $params[] = $searchParam;
    $params[] = $searchParam;
}

if ($courseFilter) {
    $sql .= " AND c.course_code = ?";
    $params[] = $courseFilter;
}

if ($statusFilter) {
    $sql .= " AND s.status = ?";
    $params[] = $statusFilter;
}

$sql .= " ORDER BY s.created_at DESC";

$students = dbFetchAll($sql, $params);

// Get all courses for filter dropdown
$courses = dbFetchAll("SELECT id, course_code, course_name FROM courses WHERE is_active = 1 ORDER BY course_code");

// Generate CSRF token for actions
$csrfToken = CSRFProtection::generateToken();

// Get current user info
$currentUser = SessionManager::getUsername();
$isAdmin = SessionManager::isAdmin();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard - <?php echo e(APP_NAME); ?></title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
    <nav class="navbar">
        <div class="nav-brand">
            <h1><?php echo e(APP_NAME); ?></h1>
        </div>
        <div class="nav-user">
            <span>Welcome, <strong><?php echo e($currentUser); ?></strong></span>
            <?php if ($isAdmin): ?>
                <span class="badge badge-admin">Admin</span>
            <?php endif; ?>
            <a href="logout.php" class="btn btn-logout">Logout</a>
        </div>
    </nav>
    
    <div class="container">
        <?php if ($error): ?>
            <div class="alert alert-danger">
                <?php echo e($error); ?>
            </div>
        <?php endif; ?>
        
        <?php if ($success): ?>
            <div class="alert alert-success">
                <?php echo e($success); ?>
            </div>
        <?php endif; ?>
        
        <div class="dashboard-header">
            <h2>Student Management</h2>
            <div class="actions">
                <a href="add_student.php" class="btn btn-primary">+ Add New Student</a>
                <a href="audit_log.php" class="btn btn-secondary">View Audit Log</a>
            </div>
        </div>
        
        <!-- Search and Filter -->
        <div class="filter-section">
            <form method="GET" action="" class="filter-form">
                <div class="form-group">
                    <input type="text" name="search" class="form-control" 
                           placeholder="Search by name, ID, or email..." 
                           value="<?php echo e($search); ?>">
                </div>
                
                <div class="form-group">
                    <select name="course" class="form-control">
                        <option value="">All Courses</option>
                        <?php foreach ($courses as $course): ?>
                            <option value="<?php echo e($course['course_code']); ?>" 
                                    <?php echo $courseFilter === $course['course_code'] ? 'selected' : ''; ?>>
                                <?php echo e($course['course_code'] . ' - ' . $course['course_name']); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                
                <div class="form-group">
                    <select name="status" class="form-control">
                        <option value="">All Status</option>
                        <option value="active" <?php echo $statusFilter === 'active' ? 'selected' : ''; ?>>Active</option>
                        <option value="inactive" <?php echo $statusFilter === 'inactive' ? 'selected' : ''; ?>>Inactive</option>
                        <option value="graduated" <?php echo $statusFilter === 'graduated' ? 'selected' : ''; ?>>Graduated</option>
                        <option value="suspended" <?php echo $statusFilter === 'suspended' ? 'selected' : ''; ?>>Suspended</option>
                    </select>
                </div>
                
                <button type="submit" class="btn btn-secondary">Filter</button>
                <a href="dashboard.php" class="btn btn-link">Clear</a>
            </form>
        </div>
        
        <!-- Students Table -->
        <div class="table-container">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Student ID</th>
                        <th>Full Name</th>
                        <th>Email</th>
                        <th>Phone</th>
                        <th>Course</th>
                        <th>Status</th>
                        <th>Enrollment Year</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($students)): ?>
                        <tr>
                            <td colspan="9" class="text-center">No students found.</td>
                        </tr>
                    <?php else: ?>
                        <?php foreach ($students as $student): ?>
                            <tr>
                                <td><?php echo e($student['id']); ?></td>
                                <td><?php echo e($student['student_id']); ?></td>
                                <td><?php echo e($student['fullname']); ?></td>
                                <td><?php echo e($student['email']); ?></td>
                                <td><?php echo e($student['phone'] ?? 'N/A'); ?></td>
                                <td><?php echo e($student['course_code'] ?? 'N/A'); ?></td>
                                <td>
                                    <span class="badge badge-<?php echo e($student['status']); ?>">
                                        <?php echo e(ucfirst($student['status'])); ?>
                                    </span>
                                </td>
                                <td><?php echo e($student['enrollment_year'] ?? 'N/A'); ?></td>
                                <td class="actions">
                                    <a href="view_student.php?id=<?php echo e($student['id']); ?>&token=<?php echo e($csrfToken); ?>" 
                                       class="btn btn-sm btn-info">View</a>
                                    <a href="edit_student.php?id=<?php echo e($student['id']); ?>&token=<?php echo e($csrfToken); ?>" 
                                       class="btn btn-sm btn-warning">Edit</a>
                                    <?php if ($isAdmin): ?>
                                        <a href="delete_student.php?id=<?php echo e($student['id']); ?>&token=<?php echo e($csrfToken); ?>" 
                                           class="btn btn-sm btn-danger"
                                           onclick="return confirm('Are you sure you want to delete this student? This action cannot be undone.');">Delete</a>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
        
        <div class="dashboard-footer">
            <p>Total Students: <strong><?php echo count($students); ?></strong></p>
            <p class="help-text">Logged in as <?php echo e($currentUser); ?> | Session expires in <?php echo ceil(SESSION_TIMEOUT / 60); ?> minutes</p>
        </div>
    </div>
</body>
</html>
