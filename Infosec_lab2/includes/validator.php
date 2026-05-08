<?php
/**
 * Input Validation and Sanitization Class
 * Provides comprehensive validation for all form inputs
 * Security Level: Production-Ready
 */

if (!defined('SECURE_ACCESS')) {
    die('Direct access not permitted');
}

require_once __DIR__ . '/config.php';

class Validator {
    private array $errors = [];
    private array $data = [];
    
    /**
     * Validate and sanitize input data
     */
    public function validate(array $data, array $rules): bool {
        $this->errors = [];
        $this->data = [];
        
        foreach ($rules as $field => $ruleSet) {
            $value = $data[$field] ?? null;
            $ruleArray = is_array($ruleSet) ? $ruleSet : explode('|', $ruleSet);
            
            foreach ($ruleArray as $rule) {
                $this->applyRule($field, $value, $rule);
            }
            
            // Store sanitized value if no errors for this field
            if (!isset($this->errors[$field])) {
                $this->data[$field] = $this->sanitize($value, $ruleArray);
            }
        }
        
        return empty($this->errors);
    }
    
    /**
     * Apply a single validation rule
     */
    private function applyRule(string $field, $value, string $rule): void {
        // Parse rule with parameters (e.g., min:8)
        $parts = explode(':', $rule);
        $ruleName = $parts[0];
        $param = $parts[1] ?? null;
        
        switch ($ruleName) {
            case 'required':
                if (empty($value) && $value !== '0' && $value !== 0) {
                    $this->errors[$field][] = "$field is required.";
                }
                break;
                
            case 'email':
                if (!empty($value) && !filter_var($value, FILTER_VALIDATE_EMAIL)) {
                    $this->errors[$field][] = "Invalid email format.";
                }
                break;
                
            case 'min':
                if (!empty($value) && strlen($value) < (int)$param) {
                    $this->errors[$field][] = "$field must be at least $param characters.";
                }
                break;
                
            case 'max':
                if (!empty($value) && strlen($value) > (int)$param) {
                    $this->errors[$field][] = "$field must not exceed $param characters.";
                }
                break;
                
            case 'numeric':
                if (!empty($value) && !is_numeric($value)) {
                    $this->errors[$field][] = "$field must be numeric.";
                }
                break;
                
            case 'alpha':
                if (!empty($value) && !ctype_alpha(str_replace(' ', '', $value))) {
                    $this->errors[$field][] = "$field must contain only letters.";
                }
                break;
                
            case 'alphanumeric':
                if (!empty($value) && !ctype_alnum(str_replace([' ', '-', '_'], '', $value))) {
                    $this->errors[$field][] = "$field must contain only letters, numbers, spaces, hyphens, and underscores.";
                }
                break;
                
            case 'phone':
                if (!empty($value) && !$this->isValidPhone($value)) {
                    $this->errors[$field][] = "Invalid phone number format.";
                }
                break;
                
            case 'password':
                if (!empty($value) && !$this->isValidPassword($value)) {
                    $this->errors[$field][] = "Password must be at least 8 characters with uppercase, lowercase, number, and special character.";
                }
                break;
                
            case 'match':
                if ($value !== ($this->data[$param] ?? null)) {
                    $this->errors[$field][] = "$field does not match $param.";
                }
                break;
                
            case 'unique':
                // Requires database - handled separately
                break;
                
            case 'in':
                $allowed = explode(',', $param);
                if (!empty($value) && !in_array($value, $allowed, true)) {
                    $this->errors[$field][] = "Invalid value for $field.";
                }
                break;
                
            case 'date':
                if (!empty($value) && !strtotime($value)) {
                    $this->errors[$field][] = "Invalid date format.";
                }
                break;
                
            case 'url':
                if (!empty($value) && !filter_var($value, FILTER_VALIDATE_URL)) {
                    $this->errors[$field][] = "Invalid URL format.";
                }
                break;
        }
    }
    
    /**
     * Sanitize value based on rules
     */
    private function sanitize($value, array $rules) {
        if ($value === null) {
            return null;
        }
        
        // Strip HTML tags
        $value = strip_tags($value);
        
        // Trim whitespace
        $value = trim($value);
        
        // Remove null bytes
        $value = str_replace("\0", '', $value);
        
        foreach ($rules as $rule) {
            $parts = explode(':', $rule);
            $ruleName = $parts[0];
            
            switch ($ruleName) {
                case 'email':
                    $value = strtolower($value);
                    break;
                    
                case 'numeric':
                    $value = is_numeric($value) ? $value + 0 : $value;
                    break;
                    
                case 'lowercase':
                    $value = strtolower($value);
                    break;
                    
                case 'uppercase':
                    $value = strtoupper($value);
                    break;
                    
                case 'int':
                    $value = (int)$value;
                    break;
            }
        }
        
        return $value;
    }
    
    /**
     * Validate password strength
     */
    private function isValidPassword(string $password): bool {
        // Check minimum length
        if (strlen($password) < PASSWORD_MIN_LENGTH) {
            return false;
        }
        
        // Check maximum length
        if (strlen($password) > PASSWORD_MAX_LENGTH) {
            return false;
        }
        
        // Check for uppercase
        if (PASSWORD_REQUIRE_UPPERCASE && !preg_match('/[A-Z]/', $password)) {
            return false;
        }
        
        // Check for lowercase
        if (PASSWORD_REQUIRE_LOWERCASE && !preg_match('/[a-z]/', $password)) {
            return false;
        }
        
        // Check for numbers
        if (PASSWORD_REQUIRE_NUMBER && !preg_match('/[0-9]/', $password)) {
            return false;
        }
        
        // Check for special characters
        if (PASSWORD_REQUIRE_SPECIAL && !preg_match('/[!@#$%^&*(),.?":{}|<>_\-=\[\]\\;\'\/]/', $password)) {
            return false;
        }
        
        return true;
    }
    
    /**
     * Validate phone number
     */
    private function isValidPhone(string $phone): bool {
        // Remove all non-numeric characters
        $cleaned = preg_replace('/[^0-9+]/', '', $phone);
        
        // Check length (international: 8-15 digits)
        $digitsOnly = preg_replace('/[^0-9]/', '', $cleaned);
        return strlen($digitsOnly) >= 8 && strlen($digitsOnly) <= 15;
    }
    
    /**
     * Get validation errors
     */
    public function getErrors(): array {
        return $this->errors;
    }
    
    /**
     * Get first error message
     */
    public function getFirstError(): ?string {
        if (empty($this->errors)) {
            return null;
        }
        $firstField = array_key_first($this->errors);
        return $this->errors[$firstField][0] ?? null;
    }
    
    /**
     * Get sanitized data
     */
    public function getData(): array {
        return $this->data;
    }
    
    /**
     * Get single sanitized value
     */
    public function get(string $field, $default = null) {
        return $this->data[$field] ?? $default;
    }
    
    /**
     * Check if field has error
     */
    public function hasError(string $field): bool {
        return isset($this->errors[$field]);
    }
    
    /**
     * Get errors for specific field
     */
    public function getFieldErrors(string $field): array {
        return $this->errors[$field] ?? [];
    }
    
    /**
     * Display error message for field
     */
    public function error(string $field): string {
        if (isset($this->errors[$field])) {
            return '<span class="error-message">' . e($this->errors[$field][0]) . '</span>';
        }
        return '';
    }
}

// =====================================================
// CSRF PROTECTION
// =====================================================

class CSRFProtection {
    const TOKEN_LENGTH = 32;
    
    /**
     * Generate and store CSRF token
     */
    public static function generateToken(): string {
        $token = bin2hex(random_bytes(self::TOKEN_LENGTH));
        
        // Store in session
        if (!isset($_SESSION['csrf_tokens'])) {
            $_SESSION['csrf_tokens'] = [];
        }
        
        // Clean old tokens
        $now = time();
        $_SESSION['csrf_tokens'] = array_filter($_SESSION['csrf_tokens'], function($timestamp) use ($now) {
            return ($now - $timestamp) < CSRF_TOKEN_LIFETIME;
        });
        
        $_SESSION['csrf_tokens'][$token] = time();
        
        return $token;
    }
    
    /**
     * Validate CSRF token
     */
    public static function validateToken(string $token): bool {
        if (empty($token) || !isset($_SESSION['csrf_tokens'][$token])) {
            return false;
        }
        
        // Check expiration
        $created = $_SESSION['csrf_tokens'][$token];
        if ((time() - $created) > CSRF_TOKEN_LIFETIME) {
            unset($_SESSION['csrf_tokens'][$token]);
            return false;
        }
        
        // Single-use token - remove after validation
        unset($_SESSION['csrf_tokens'][$token]);
        
        return true;
    }
    
    /**
     * Get CSRF input field HTML
     */
    public static function getTokenField(): string {
        $token = self::generateToken();
        return '<input type="hidden" name="csrf_token" value="' . e($token) . '">';
    }
    
    /**
     * Verify CSRF token from request
     */
    public static function verifyRequest(): bool {
        $token = $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        return self::validateToken($token);
    }
    
    /**
     * Require valid CSRF token or die
     */
    public static function requireValidToken(): void {
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && !self::verifyRequest()) {
            http_response_code(403);
            die('Invalid or expired CSRF token');
        }
    }
}

// =====================================================
// UTILITY FUNCTIONS
// =====================================================

/**
 * Quick validation helper
 */
function validate(array $data, array $rules): Validator {
    $validator = new Validator();
    $validator->validate($data, $rules);
    return $validator;
}

/**
 * Sanitize single value
 */
function sanitizeInput($value, string $type = 'string') {
    if ($value === null) return null;
    
    switch ($type) {
        case 'email':
            return filter_var(trim($value), FILTER_SANITIZE_EMAIL);
        case 'int':
            return (int)$value;
        case 'float':
            return (float)$value;
        case 'url':
            return filter_var(trim($value), FILTER_SANITIZE_URL);
        case 'string':
        default:
            return htmlspecialchars(trim(strip_tags($value)), ENT_QUOTES, 'UTF-8');
    }
}
?>
