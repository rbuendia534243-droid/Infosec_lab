<?php
/**
 * Secure Edit Student Page
 * Features: Authentication, input validation, prepared statements, CSRF protection, audit logging
 */

define('SECURE_ACCESS', true);
require_once 'includes/config.php';
require_once 'includes/database.php';
require_once 'includes/session.php';
require_once 'includes/validator.php';

// Require authentication
SessionManager::requireAuth();

$currentUserId = SessionManager::getUserId();

// Get and validate student ID
$studentId = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
$csrfToken = $_GET['token'] ?? '';

if (!$studentId) {
    secureRedirect('dashboard.php?error=' . urlencode('Invalid student ID'));
}

// Validate CSRF token from URL
if (!CSRFProtection::validateToken($csrfToken)) {
    secureRedirect('dashboard.php?error=' . urlencode('Invalid security token'));
}

// Fetch existing student data
$student = dbFetchOne(
    "SELECT s.*, c.course_code, c.course_name
     FROM students s
     LEFT JOIN courses c ON s.course_id = c.id
     WHERE s.id = ?",
    [$studentId]
);

if (!$student) {
    secureRedirect('dashboard.php?error=' . urlencode('Student not found'));
}

// Get courses for dropdown
$courses = dbFetchAll("SELECT id, course_code, course_name FROM courses WHERE is_active = 1 ORDER BY course_code");

$error = '';
$success = '';

// Handle form submission
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Verify POST CSRF token
    if (!CSRFProtection::verifyRequest()) {
        $error = 'Invalid security token. Please refresh the page and try again.';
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
            $newStudentId = $validator->get('student_id');
            $newEmail = $validator->get('email');
            
            // Check for duplicates (excluding current student)
            $existing = dbFetchOne(
                "SELECT id FROM students WHERE (student_id = ? OR email = ?) AND id != ?",
                [$newStudentId, $newEmail, $studentId]
            );
            
            if ($existing) {
                $error = 'Another student with this ID or email already exists.';
            } else {
                // Store old values for audit log
                $oldValues = $student;
                
                // Prepare new data
                $newData = [
                    'student_id' => $newStudentId,
                    'fullname' => $validator->get('fullname'),
                    'email' => $newEmail,
                    'phone' => $validator->get('phone'),
                    'course_id' => $validator->get('course_id') ?: null,
                    'enrollment_year' => $validator->get('enrollment_year') ?: null,
                    'status' => $validator->get('status'),
                    'address' => $validator->get('address'),
                    'updated_by' => $currentUserId
                ];
                
                try {
                    // Update with prepared statement
                    dbQuery(
                        "UPDATE students SET
                            student_id = ?,
                            fullname = ?,
                            email = ?,
                            phone = ?,
                            course_id = ?,
                            enrollment_year = ?,
                            status = ?,
                            address = ?,
                            updated_by = ?
                         WHERE id = ?",
                        [
                            $newData['student_id'],
                            $newData['fullname'],
                            $newData['email'],
                            $newData['phone'],
                            $newData['course_id'],
                            $newData['enrollment_year'],
                            $newData['status'],
                            $newData['address'],
                            $newData['updated_by'],
                            $studentId
                        ]
                    );
                    
                    // Audit log
                    SessionManager::auditLog('student_update', 'students', $studentId, $oldValues, 
                        $newData, 'success', 'Student record updated');
                    
                    $success = 'Student updated successfully!';
                    
                    // Refresh student data
                    $student = array_merge($student, $newData);
                    
                } catch (Exception $e) {
                    logSecurityEvent('Failed to update student: ' . $e->getMessage(), 'ERROR');
                    $error = 'Failed to update student. Please try again.';
                }
            }
        }
    }
}

// Generate new CSRF token for form
$csrfToken = CSRFProtection::generateToken();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Edit Student - <?php echo e(APP_NAME); ?></title>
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
            <h2>Edit Student</h2>
            
            <?php if ($error): ?>
                <div class="alert alert-danger"><?php echo e($error); ?></div>
            <?php endif; ?>
            
            <?php if ($success): ?>
                <div class="alert alert-success">
                    <?php echo e($success); ?>
                    <p>
                        <a href="view_student.php?id=<?php echo e($studentId); ?>&token=<?php echo e($csrfToken); ?>" 
                           class="btn btn-success">View Student</a>
                        <a href="dashboard.php" class="btn btn-secondary">Back to List</a>
                    </p>
                </div>
            <?php endif; ?>
            
            <form method="POST" action="" class="student-form">
                <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
                
                <div class="form-row">
                    <div class="form-group">
                        <label for="student_id">Student ID *</label>
                        <input type="text" id="student_id" name="student_id" class="form-control"
                               required minlength="3" maxlength="20" pattern="[a-zA-Z0-9_-]+"
                               value="<?php echo e($student['student_id']); ?>">
                    </div>
                    
                    <div class="form-group">
                        <label for="fullname">Full Name *</label>
                        <input type="text" id="fullname" name="fullname" class="form-control"
                               required minlength="2" maxlength="100"
                               value="<?php echo e($student['fullname']); ?>">
                    </div>
                </div>
                
                <div class="form-row">
                    <div class="form-group">
                        <label for="email">Email Address *</label>
                        <input type="email" id="email" name="email" class="form-control"
                               required maxlength="100"
                               value="<?php echo e($student['email']); ?>">
                    </div>
                    
                    <div class="form-group">
                        <label for="phone">Phone Number</label>
                        <input type="tel" id="phone" name="phone" class="form-control"
                               maxlength="20"
                               value="<?php echo e($student['phone'] ?? ''); ?>">
                    </div>
                </div>
                
                <div class="form-row">
                    <div class="form-group">
                        <label for="course_id">Course</label>
                        <select id="course_id" name="course_id" class="form-control">
                            <option value="">-- Select Course --</option>
                            <?php foreach ($courses as $course): ?>
                                <option value="<?php echo e($course['id']); ?>"
                                        <?php echo ($student['course_id'] == $course['id']) ? 'selected' : ''; ?>>
                                    <?php echo e($course['course_code'] . ' - ' . $course['course_name']); ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    
                    <div class="form-group">
                        <label for="enrollment_year">Enrollment Year</label>
                        <input type="number" id="enrollment_year" name="enrollment_year" class="form-control"
                               min="2000" max="2100"
                               value="<?php echo e($student['enrollment_year'] ?? ''); ?>">
                    </div>
                </div>
                
                <div class="form-row">
                    <div class="form-group">
                        <label for="status">Status *</label>
                        <select id="status" name="status" class="form-control" required>
                            <option value="active" <?php echo $student['status'] === 'active' ? 'selected' : ''; ?>>Active</option>
                            <option value="inactive" <?php echo $student['status'] === 'inactive' ? 'selected' : ''; ?>>Inactive</option>
                            <option value="graduated" <?php echo $student['status'] === 'graduated' ? 'selected' : ''; ?>>Graduated</option>
                            <option value="suspended" <?php echo $student['status'] === 'suspended' ? 'selected' : ''; ?>>Suspended</option>
                        </select>
                    </div>
                </div>
                
                <div class="form-group">
                    <label for="address">Address</label>
                    <textarea id="address" name="address" class="form-control" rows="3" maxlength="500"><?php echo e($student['address'] ?? ''); ?></textarea>
                </div>
                
                <div class="form-actions">
                    <button type="submit" class="btn btn-primary">Update Student</button>
                    <a href="view_student.php?id=<?php echo e($studentId); ?>&token=<?php echo e($csrfToken); ?>" 
                       class="btn btn-info">View</a>
                    <a href="dashboard.php" class="btn btn-secondary">Cancel</a>
                </div>
            </form>
        </div>
    </div>
</body>
</html>
