<?php


define('SECURE_ACCESS', true);
require_once 'includes/config.php';
require_once 'includes/database.php';
require_once 'includes/session.php';
require_once 'includes/validator.php';

SessionManager::init();

if (SessionManager::isLoggedIn()) {
    secureRedirect('dashboard.php');
}

$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!CSRFProtection::verifyRequest()) {
        $error = 'Invalid security token. Please refresh the page and try again.';
        logSecurityEvent('CSRF validation failed on login', 'WARNING');
    } else {
        $validator = new Validator();
        $isValid = $validator->validate($_POST, [
            'username' => 'required|min:3|max:50',
            'password' => 'required|min:6|max:128'
        ]);
        
        if (!$isValid) {
            $error = $validator->getFirstError();
        } else {
            $username = $validator->get('username');
            $password = $_POST['password']; 
     
            $result = SessionManager::login($username, $password);
            
            if ($result['success']) {

                $redirect = $_SESSION['redirect_after_login'] ?? 'dashboard.php';
                unset($_SESSION['redirect_after_login']);
                secureRedirect($redirect);
            } else {
                $error = $result['message'];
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
    <meta name="description" content="Secure Student Management System Login">
    <title>Login - <?php echo e(APP_NAME); ?></title>
    <link rel="stylesheet" href="assets/css/style.css">
    <link rel="icon" type="image/x-icon" href="assets/images/favicon.ico">
</head>
<body class="login-page">
    <div class="login-container">
        <div class="login-card">
            <div class="login-header">
                <h1>Secure Student Management System</h1>
                <p>Please sign in to continue</p>
            </div>
            
            <?php if ($error): ?>
                <div class="alert alert-danger" role="alert">
                    <strong>Error:</strong> <?php echo e($error); ?>
                </div>
            <?php endif; ?>
            
            <?php if ($success): ?>
                <div class="alert alert-success" role="alert">
                    <?php echo e($success); ?>
                </div>
            <?php endif; ?>
            
            <form method="POST" action="" class="login-form" autocomplete="off">
                <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
                
                <div class="form-group">
                    <label for="username">Username</label>
                    <input 
                        type="text" 
                        id="username" 
                        name="username" 
                        class="form-control" 
                        placeholder="Enter your username"
                        required
                        minlength="3"
                        maxlength="50"
                        autocomplete="username"
                        autofocus
                    >
                </div>
                
                <div class="form-group">
                    <label for="password">Password</label>
                    <div class="password-input-wrapper">
                        <input 
                            type="password" 
                            id="password" 
                            name="password" 
                            class="form-control" 
                            placeholder="Enter your password"
                            required
                            minlength="6"
                            maxlength="128"
                            autocomplete="current-password"
                        >
                        <button type="button" class="toggle-password" onclick="togglePassword('password')">
                            Show
                        </button>
                    </div>
                </div>
                
                <div class="form-group">
                    <button type="submit" name="login" class="btn btn-primary btn-block">
                        Sign In
                    </button>
                </div>
            </form>
            
            <div class="login-footer">
                <p>Default Admin: <strong>admin</strong> / <strong>Admin@123</strong></p>
                <p><a href="register.php">Create new account</a></p>
            </div>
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
    </script>
</body>
</html>
