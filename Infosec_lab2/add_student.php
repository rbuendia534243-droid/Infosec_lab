<?php
/**
 * Secure Add Student Page
 * Features: Input validation, prepared statements, CSRF protection, audit logging
 */

define('SECURE_ACCESS', true);
require_once 'includes/config.php';
require_once 'includes/database.php';
require_once 'includes/session.php';
require_once 'includes/validator.php';

// Require authentication
SessionManager::requireAuth();

// Get current user ID
$currentUserId = SessionManager::getUserId();

$error = '';
$success = '';

// Get courses for dropdown (normalized database)
$courses = dbFetchAll("SELECT id, course_code, course_name FROM courses WHERE is_active = 1 ORDER BY course_code");

// Handle form submission
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Verify CSRF token
    if (!CSRFProtection::verifyRequest()) {
        $error = 'Invalid security token. Please refresh the page and try again.';
        logSecurityEvent('CSRF validation failed on add_student', 'WARNING');
    } else {
        // Validate inputs
        $validator = new Validator();
        $isValid = $validator->validate($_POST, [
            'student_id' => 'required|min:3|max:20|alphanumeric',
            'fullname' => 'required|min:2|max:100',
            'email' => 'required|email|max:100',
            'phone' => 'phone',
            'course_id' => 'numeric',
            'enrollment_year' => 'numeric',
            'status' => 'required|in:active,inactive,graduated,suspended',
            'address' => 'max:500'
        ]);
        
        if (!$isValid) {
            $error = $validator->getFirstError();
        } else {
            $studentId = $validator->get('student_id');
            $email = $validator->get('email');
            
            // Check for duplicate student ID or email
            $existing = dbFetchOne(
                "SELECT id FROM students WHERE student_id = ? OR email = ?",
                [$studentId, $email]
            );
            
            if ($existing) {
                $error = 'A student with this ID or email already exists.';
            } else {
                // Prepare data for insertion
                $data = [
                    'student_id' => $studentId,
                    'fullname' => $validator->get('fullname'),
                    'email' => $email,
                    'phone' => $validator->get('phone'),
                    'course_id' => $validator->get('course_id') ?: null,
                    'enrollment_year' => $validator->get('enrollment_year') ?: null,
                    'status' => $validator->get('status'),
                    'address' => $validator->get('address'),
                    'created_by' => $currentUserId
                ];
                
                try {
                    // Insert with prepared statement
                    dbQuery(
                        "INSERT INTO students (student_id, fullname, email, phone, course_id, 
                                             enrollment_year, status, address, created_by)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        [
                            $data['student_id'],
                            $data['fullname'],
                            $data['email'],
                            $data['phone'],
                            $data['course_id'],
                            $data['enrollment_year'],
                            $data['status'],
                            $data['address'],
                            $data['created_by']
                        ]
                    );
                    
                    $newStudentId = SecureDatabase::lastInsertId();
                    
                    // Audit log
                    SessionManager::auditLog('student_create', 'students', (int)$newStudentId, null, 
                        $data, 'success', 'New student added');
                    
                    $success = 'Student added successfully!';
                    
                } catch (Exception $e) {
                    logSecurityEvent('Failed to add student: ' . $e->getMessage(), 'ERROR');
                    $error = 'Failed to add student. Please try again.';
                }
            }
        }
    }
}

$csrfToken = CSRFProtection::generateToken();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Add Student - <?php echo e(APP_NAME); ?></title>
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
            <h2>Add New Student</h2>
            
            <?php if ($error): ?>
                <div class="alert alert-danger"><?php echo e($error); ?></div>
            <?php endif; ?>
            
            <?php if ($success): ?>
                <div class="alert alert-success">
                    <?php echo e($success); ?>
                    <p><a href="dashboard.php" class="btn btn-success">View Students</a></p>
                </div>
            <?php endif; ?>
            
            <form method="POST" action="" class="student-form">
                <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
                
                <div class="form-row">
                    <div class="form-group">
                        <label for="student_id">Student ID *</label>
                        <input type="text" id="student_id" name="student_id" class="form-control"
                               required minlength="3" maxlength="20" pattern="[a-zA-Z0-9_-]+"
                               value="<?php echo e($_POST['student_id'] ?? ''); ?>">
                        <small>Unique identifier (e.g., 20230001)</small>
                    </div>
                    
                    <div class="form-group">
                        <label for="fullname">Full Name *</label>
                        <input type="text" id="fullname" name="fullname" class="form-control"
                               required minlength="2" maxlength="100"
                               value="<?php echo e($_POST['fullname'] ?? ''); ?>">
                    </div>
                </div>
                
                <div class="form-row">
                    <div class="form-group">
                        <label for="email">Email Address *</label>
                        <input type="email" id="email" name="email" class="form-control"
                               required maxlength="100"
                               value="<?php echo e($_POST['email'] ?? ''); ?>">
                    </div>
                    
                    <div class="form-group">
                        <label for="phone">Phone Number</label>
                        <input type="tel" id="phone" name="phone" class="form-control"
                               maxlength="20"
                               value="<?php echo e($_POST['phone'] ?? ''); ?>">
                    </div>
                </div>
                
                <div class="form-row">
                    <div class="form-group">
                        <label for="course_id">Course</label>
                        <select id="course_id" name="course_id" class="form-control">
                            <option value="">-- Select Course --</option>
                            <?php foreach ($courses as $course): ?>
                                <option value="<?php echo e($course['id']); ?>"
                                        <?php echo ($_POST['course_id'] ?? '') == $course['id'] ? 'selected' : ''; ?>>
                                    <?php echo e($course['course_code'] . ' - ' . $course['course_name']); ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    
                    <div class="form-group">
                        <label for="enrollment_year">Enrollment Year</label>
                        <input type="number" id="enrollment_year" name="enrollment_year" class="form-control"
                               min="2000" max="2100"
                               value="<?php echo e($_POST['enrollment_year'] ?? date('Y')); ?>">
                    </div>
                </div>
                
                <div class="form-row">
                    <div class="form-group">
                        <label for="status">Status *</label>
                        <select id="status" name="status" class="form-control" required>
                            <option value="active" <?php echo ($_POST['status'] ?? '') === 'active' ? 'selected' : ''; ?>>Active</option>
                            <option value="inactive" <?php echo ($_POST['status'] ?? '') === 'inactive' ? 'selected' : ''; ?>>Inactive</option>
                            <option value="graduated" <?php echo ($_POST['status'] ?? '') === 'graduated' ? 'selected' : ''; ?>>Graduated</option>
                            <option value="suspended" <?php echo ($_POST['status'] ?? '') === 'suspended' ? 'selected' : ''; ?>>Suspended</option>
                        </select>
                    </div>
                </div>
                
                <div class="form-group">
                    <label for="address">Address</label>
                    <textarea id="address" name="address" class="form-control" rows="3" maxlength="500"><?php echo e($_POST['address'] ?? ''); ?></textarea>
                </div>
                
                <div class="form-actions">
                    <button type="submit" class="btn btn-primary">Add Student</button>
                    <a href="dashboard.php" class="btn btn-secondary">Cancel</a>
                </div>
            </form>
        </div>
    </div>
</body>
</html>
