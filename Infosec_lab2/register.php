<?php
/**
 * Secure User Registration Page
 * Features: Input validation, password strength, email verification prep
 */

define('SECURE_ACCESS', true);
require_once 'includes/config.php';
require_once 'includes/database.php';
require_once 'includes/session.php';
require_once 'includes/validator.php';

// Initialize session
SessionManager::init();

// Redirect if already logged in
if (SessionManager::isLoggedIn()) {
    secureRedirect('dashboard.php');
}

$error = '';
$success = '';

// Handle registration form submission
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Verify CSRF token
    if (!CSRFProtection::verifyRequest()) {
        $error = 'Invalid security token. Please refresh the page and try again.';
    } else {
        // Validate all inputs
        $validator = new Validator();
        $isValid = $validator->validate($_POST, [
            'username' => 'required|min:3|max:50|alphanumeric',
            'email' => 'required|email|max:100',
            'password' => 'required|password',
            'password_confirm' => 'required|match:password',
            'role' => 'in:admin,user'
        ]);
        
        if (!$isValid) {
            $error = $validator->getFirstError();
        } else {
            $username = $validator->get('username');
            $email = $validator->get('email');
            $password = $_POST['password'];
            $role = $validator->get('role', 'user');
            
            // Check if username already exists
            $existingUser = dbFetchOne(
                "SELECT id FROM users WHERE username = ? OR email = ?",
                [$username, $email]
            );
            
            if ($existingUser) {
                $error = 'Username or email already exists. Please choose different credentials.';
            } else {
                // Hash password securely
                $passwordHash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
                
                try {
                    // Insert new user
                    dbQuery(
                        "INSERT INTO users (username, password_hash, email, role, is_active) 
                         VALUES (?, ?, ?, ?, 1)",
                        [$username, $passwordHash, $email, $role]
                    );
                    
                    $newUserId = SecureDatabase::lastInsertId();
                    
                    // Log the registration
                    SessionManager::auditLog('user_registration', 'users', (int)$newUserId, null, 
                        ['username' => $username, 'email' => $email, 'role' => $role], 
                        'success', 'New user registered');
                    
                    $success = 'Registration successful! Please log in with your credentials.';
                    
                } catch (Exception $e) {
                    logSecurityEvent('Registration failed: ' . $e->getMessage(), 'ERROR');
                    $error = 'Registration failed. Please try again later.';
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
    <title>Register - <?php echo e(APP_NAME); ?></title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body class="login-page">
    <div class="login-container">
        <div class="login-card">
            <div class="login-header">
                <h1>Create Account</h1>
                <p>Register for secure access</p>
            </div>
            
            <?php if ($error): ?>
                <div class="alert alert-danger">
                    <strong>Error:</strong> <?php echo e($error); ?>
                </div>
            <?php endif; ?>
            
            <?php if ($success): ?>
                <div class="alert alert-success">
                    <?php echo e($success); ?>
                    <p><a href="login.php" class="btn btn-success">Go to Login</a></p>
                </div>
            <?php else: ?>
            
            <form method="POST" action="" class="login-form" autocomplete="off">
                <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
                
                <div class="form-group">
                    <label for="username">Username *</label>
                    <input 
                        type="text" 
                        id="username" 
                        name="username" 
                        class="form-control" 
                        placeholder="Choose a username (3-50 chars)"
                        required
                        minlength="3"
                        maxlength="50"
                        pattern="[a-zA-Z0-9_-]+"
                        title="Only letters, numbers, underscores, and hyphens allowed"
                        value="<?php echo e($_POST['username'] ?? ''); ?>"
                    >
                    <small class="help-text">Letters, numbers, underscores, and hyphens only</small>
                </div>
                
                <div class="form-group">
                    <label for="email">Email Address *</label>
                    <input 
                        type="email" 
                        id="email" 
                        name="email" 
                        class="form-control" 
                        placeholder="your.email@example.com"
                        required
                        maxlength="100"
                        value="<?php echo e($_POST['email'] ?? ''); ?>"
                    >
                </div>
                
                <div class="form-group">
                    <label for="password">Password *</label>
                    <div class="password-input-wrapper">
                        <input 
                            type="password" 
                            id="password" 
                            name="password" 
                            class="form-control" 
                            placeholder="Create a secure password"
                            required
                            minlength="8"
                            onkeyup="checkPasswordStrength()"
                        >
                        <button type="button" class="toggle-password" onclick="togglePassword('password')">Show</button>
                    </div>
                    <div id="password-strength" class="password-strength"></div>
                    <small class="help-text">
                        Minimum 8 characters with uppercase, lowercase, number, and special character
                    </small>
                </div>
                
                <div class="form-group">
                    <label for="password_confirm">Confirm Password *</label>
                    <div class="password-input-wrapper">
                        <input 
                            type="password" 
                            id="password_confirm" 
                            name="password_confirm" 
                            class="form-control" 
                            placeholder="Confirm your password"
                            required
                            minlength="8"
                        >
                        <button type="button" class="toggle-password" onclick="togglePassword('password_confirm')">Show</button>
                    </div>
                </div>
                
                <div class="form-group">
                    <label for="role">Account Type</label>
                    <select id="role" name="role" class="form-control">
                        <option value="user">Regular User</option>
                        <option value="admin">Administrator</option>
                    </select>
                </div>
                
                <div class="form-group">
                    <button type="submit" class="btn btn-primary btn-block">
                        Create Account
                    </button>
                </div>
            </form>
            
            <div class="login-footer">
                <p>Already have an account? <a href="login.php">Sign in</a></p>
            </div>
            
            <?php endif; ?>
        </div>
    </div>
    
    <script>
    function togglePassword(fieldId) {
        const field = document.getElementById(fieldId);
        const button = field.nextElementSibling;
        if (field.type === 'password') {
            field.type = 'text';
            button.textContent = 'Hide';
        } else {
            field.type = 'password';
            button.textContent = 'Show';
        }
    }
    
    function checkPasswordStrength() {
        const password = document.getElementById('password').value;
        const strengthDiv = document.getElementById('password-strength');
        
        let strength = 0;
        if (password.length >= 8) strength++;
        if (password.match(/[a-z]/)) strength++;
        if (password.match(/[A-Z]/)) strength++;
        if (password.match(/[0-9]/)) strength++;
        if (password.match(/[^a-zA-Z0-9]/)) strength++;
        
        let message = '';
        let className = '';
        
        if (password.length === 0) {
            strengthDiv.innerHTML = '';
            return;
        } else if (strength <= 2) {
            message = 'Weak password';
            className = 'strength-weak';
        } else if (strength <= 3) {
            message = 'Medium strength';
            className = 'strength-medium';
        } else {
            message = 'Strong password';
            className = 'strength-strong';
        }
        
        strengthDiv.innerHTML = '<span class="' + className + '">' + message + '</span>';
    }
    </script>
</body>
</html>
