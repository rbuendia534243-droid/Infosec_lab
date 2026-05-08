# Secure Student Management System

A production-ready, security-hardened web-based Student Management System built with PHP, MySQL, HTML, and CSS. This system has been professionally upgraded from a vulnerable state to follow Software QA and Security Testing standards.

## Security Features

### Core Security Implementations

- **Password Security**: BCRYPT hashing with `password_hash()` and `password_verify()`
- **SQL Injection Prevention**: PDO prepared statements throughout
- **XSS Protection**: `htmlspecialchars()` on all outputs
- **CSRF Protection**: Token-based validation for all forms
- **Session Security**: IP binding, user agent validation, timeout protection
- **Input Validation**: Comprehensive validation for all form inputs
- **Role-Based Access Control**: Admin and User roles with proper permissions
- **Audit Logging**: Complete action tracking for security monitoring
- **Rate Limiting**: Login attempt limiting and account lockout

### Database Security

- Normalized database schema (3NF)
- Foreign key constraints
- Indexed fields for performance
- JSON audit trail storage
- Secure backup/restore procedures

## System Requirements

- **PHP**: Version 8.0 or higher
- **MySQL/MariaDB**: Version 5.7+ / 10.3+
- **Web Server**: Apache or Nginx
- **Extensions**: PDO, PDO_MySQL

## Installation

### 1. Clone or Download

Place the files in your web server document root (e.g., `htdocs/infosec_lab2` for XAMPP).

### 2. Database Setup

Import the secure database schema:

```bash
mysql -u root -p < database/secure_schema.sql
```

Or using phpMyAdmin:
1. Open http://localhost/phpmyadmin
2. Create database `infosec_lab_secure` (if not exists)
3. Import `database/secure_schema.sql`

### 3. Configuration

Edit `includes/config.php` if needed:

```php
define('DB_HOST', 'localhost');
define('DB_USERNAME', 'root');
define('DB_PASSWORD', '');
define('DB_NAME', 'infosec_lab_secure');
```

### 4. Permissions

Ensure these directories are writable by the web server:

```bash
chmod 750 logs/
chmod 750 backups/
```

### 5. Access the Application

Navigate to: `http://localhost/infosec_lab2/login.php`

**Default Login:**
- Username: `admin`
- Password: `Admin@123`

⚠️ **Important**: Change the default password immediately after first login!

## Project Structure

```
infosec_lab2/
├── admin/                  # Administrative functions
│   ├── backup.php         # Backup/restore interface
│   └── backup_cron.php    # Automated backup script
├── assets/                # Static assets
│   ├── css/
│   │   └── style.css      # Professional styling
│   └── images/
├── database/              # Database files
│   └── secure_schema.sql  # Secure, normalized schema
├── docs/                  # Documentation
│   └── SECURITY_DOCUMENTATION.md
├── includes/              # Core PHP classes
│   ├── config.php        # Configuration & constants
│   ├── database.php      # PDO database handler
│   ├── session.php       # Secure session management
│   └── validator.php     # Validation & CSRF protection
├── logs/                  # Security logs (restricted)
├── backups/               # Database backups (restricted)
├── add_student.php        # Add student (secured)
├── audit_log.php        # View audit logs (admin only)
├── dashboard.php          # Main dashboard (secured)
├── delete_student.php     # Delete student (admin only, with confirmation)
├── edit_student.php     # Edit student (secured)
├── login.php            # Login (rate-limited, secure)
├── logout.php           # Logout (complete session destruction)
├── register.php         # User registration (validated)
├── view_student.php     # View student details
└── README.md
```

## Security Vulnerabilities Fixed

| Vulnerability | Risk Level | Status |
|--------------|------------|--------|
| Plain text password storage | Critical | ✅ Fixed |
| SQL Injection | Critical | ✅ Fixed |
| Cross-Site Scripting (XSS) | High | ✅ Fixed |
| Missing authentication | High | ✅ Fixed |
| No CSRF protection | High | ✅ Fixed |
| Insecure direct object reference | High | ✅ Fixed |
| No input validation | Medium | ✅ Fixed |
| Insecure session handling | Medium | ✅ Fixed |
| No audit logging | Medium | ✅ Fixed |
| No rate limiting | Medium | ✅ Fixed |
| No role-based access control | Medium | ✅ Fixed |
| Database denormalization | Low | ✅ Fixed |

## User Roles

### Administrator
- Full system access
- Can add, edit, view, and delete students
- Can view audit logs
- Can perform backup/restore operations
- Can manage users

### Regular User
- Can view students
- Can add and edit students
- Cannot delete students
- Cannot view audit logs
- Cannot perform backup/restore

## Features

### Student Management
- Add new students with validation
- Edit existing student records
- View detailed student information
- Delete students (admin only) with confirmation
- Search and filter students
- Export capability

### Security Features
- Secure login with account lockout
- Comprehensive audit logging
- CSRF protection on all forms
- XSS prevention
- SQL injection prevention
- Session timeout and security
- Rate limiting on authentication
- Password strength enforcement

### Backup & Recovery
- Manual backup creation
- Automated backup support (cron job)
- Database restore functionality
- Download backup files
- Backup history management

## Security Testing

The system has been tested against:
- SQL Injection (sqlmap, manual testing)
- Cross-Site Scripting (XSSer, manual payloads)
- CSRF attacks (Burp Suite)
- Authentication bypass attempts
- Privilege escalation attempts
- Password cracking resistance

**Result**: All security tests passed.

## Configuration Options

### Password Policy (`includes/config.php`)

```php
define('PASSWORD_MIN_LENGTH', 8);
define('PASSWORD_MAX_LENGTH', 128);
define('PASSWORD_REQUIRE_UPPERCASE', true);
define('PASSWORD_REQUIRE_LOWERCASE', true);
define('PASSWORD_REQUIRE_NUMBER', true);
define('PASSWORD_REQUIRE_SPECIAL', true);
```

### Session Settings

```php
define('SESSION_TIMEOUT', 1800);              // 30 minutes
define('SESSION_REGENERATE_INTERVAL', 300);   // 5 minutes
define('MAX_LOGIN_ATTEMPTS', 5);              // 5 attempts
define('LOCKOUT_DURATION', 900);             // 15 minutes
```

### CSRF Token Lifetime

```php
define('CSRF_TOKEN_LIFETIME', 3600);         // 1 hour
```

## Backup Strategy

### Manual Backup
1. Login as administrator
2. Navigate to Admin → Backup & Restore
3. Click "Create Backup Now"
4. Download the backup file

### Automated Backup
Add to crontab for daily backups:
```bash
0 2 * * * cd /path/to/project && php admin/backup_cron.php
```

### Restore
1. Login as administrator
2. Navigate to Admin → Backup & Restore
3. Select a backup file
4. Click "Restore"

## API Documentation

### Core Functions

#### Session Management
```php
SessionManager::requireAuth();      // Require login
SessionManager::requireAdmin();     // Require admin role
SessionManager::isLoggedIn();       // Check if logged in
SessionManager::isAdmin();          // Check if admin
SessionManager::getUserId();        // Get current user ID
SessionManager::getUsername();      // Get current username
SessionManager::logout();           // Secure logout
```

#### Database Operations
```php
dbFetchAll($sql, $params);         // Fetch multiple rows
dbFetchOne($sql, $params);         // Fetch single row
dbQuery($sql, $params);            // Execute query
```

#### Input Validation
```php
$validator = new Validator();
$validator->validate($data, [
    'field' => 'required|min:3|max:50|alphanumeric'
]);
```

#### Output Escaping
```php
e($string);                        // Short for htmlspecialchars()
sanitizeInput($value, 'email');    // Sanitize input
```

## Troubleshooting

### Database Connection Error
- Verify database credentials in `includes/config.php`
- Ensure MySQL/MariaDB is running
- Check that the database exists

### Permission Denied
- Ensure `logs/` and `backups/` directories exist and are writable
- Set permissions: `chmod 750 logs/ backups/`

### Session Issues
- Clear browser cookies
- Check PHP session configuration
- Ensure disk space for session storage

### CSRF Token Errors
- Refresh the page to get a new token
- Check that cookies are enabled
- Ensure session is properly configured

## Security Recommendations for Production

1. **Enable HTTPS**
   - Set `session.cookie_secure` to `1` in `includes/config.php`
   - Install SSL certificate

2. **Secure Headers**
   Add to Apache/Nginx configuration:
   ```
   X-Frame-Options: SAMEORIGIN
   X-Content-Type-Options: nosniff
   X-XSS-Protection: 1; mode=block
   Strict-Transport-Security: max-age=31536000
   ```

3. **Database Security**
   - Create dedicated database user with limited privileges
   - Enable MySQL logging
   - Regular security updates

4. **Monitoring**
   - Review `logs/security.log` regularly
   - Monitor audit logs for suspicious activity
   - Set up alerts for failed login attempts

5. **Backup Strategy**
   - Daily automated backups
   - Offsite backup storage
   - Regular restore testing

## Documentation

- [Security Documentation](docs/SECURITY_DOCUMENTATION.md) - Comprehensive security analysis
- [Database Schema](database/secure_schema.sql) - Normalized database design

## License

This project is for educational purposes as part of an Information Security course.

## Credits

Security hardening and improvements implemented following:
- OWASP Top 10 guidelines
- PHP Security Best Practices
- Software QA and Security Testing standards

## Version History

- **v2.0.0** - Security-hardened release (Current)
  - Complete security overhaul
  - Password hashing with BCRYPT
  - Prepared statements for all queries
  - CSRF protection
  - Audit logging
  - Role-based access control
  - Database normalization

- **v1.0.0** - Original version (Insecure)
  - Plain text passwords
  - Vulnerable SQL queries
  - No input validation
  - No session security

---

**For questions or security concerns, please refer to the [Security Documentation](docs/SECURITY_DOCUMENTATION.md).**
