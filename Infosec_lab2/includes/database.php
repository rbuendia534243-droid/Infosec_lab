<?php
/**
 * Secure Database Connection
 * Uses PDO with prepared statements for all database operations
 * Security Level: Production-Ready
 */

if (!defined('SECURE_ACCESS')) {
    die('Direct access not permitted');
}

require_once __DIR__ . '/config.php';

class SecureDatabase {
    private static ?PDO $instance = null;
    
    /**
     * Get singleton PDO instance
     */
    public static function getInstance(): PDO {
        if (self::$instance === null) {
            try {
                $dsn = "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=" . DB_CHARSET;
                
                $options = [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES => false, // Use real prepared statements
                    PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES " . DB_CHARSET . " COLLATE utf8mb4_unicode_ci",
                    PDO::ATTR_PERSISTENT => true // Connection pooling
                ];
                
                self::$instance = new PDO($dsn, DB_USERNAME, DB_PASSWORD, $options);
                
            } catch (PDOException $e) {
                logSecurityEvent('Database connection failed: ' . $e->getMessage(), 'CRITICAL');
                throw new Exception('Database connection failed. Please try again later.');
            }
        }
        
        return self::$instance;
    }
    
    /**
     * Prevent cloning
     */
    private function __clone() {}
    
    /**
     * Prepare and execute a secure query
     */
    public static function query(string $sql, array $params = []): PDOStatement {
        $stmt = self::getInstance()->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }
    
    /**
     * Fetch single row
     */
    public static function fetchOne(string $sql, array $params = []): ?array {
        $stmt = self::query($sql, $params);
        $result = $stmt->fetch();
        return $result ?: null;
    }
    
    /**
     * Fetch all rows
     */
    public static function fetchAll(string $sql, array $params = []): array {
        $stmt = self::query($sql, $params);
        return $stmt->fetchAll();
    }
    
    /**
     * Get last inserted ID
     */
    public static function lastInsertId(): string {
        return self::getInstance()->lastInsertId();
    }
    
    /**
     * Begin transaction
     */
    public static function beginTransaction(): bool {
        return self::getInstance()->beginTransaction();
    }
    
    /**
     * Commit transaction
     */
    public static function commit(): bool {
        return self::getInstance()->commit();
    }
    
    /**
     * Rollback transaction
     */
    public static function rollback(): bool {
        return self::getInstance()->rollBack();
    }
    
    /**
     * Get row count for last operation
     */
    public static function rowCount(string $sql, array $params = []): int {
        $stmt = self::query($sql, $params);
        return $stmt->rowCount();
    }
}

// Convenience function for direct queries
function dbQuery(string $sql, array $params = []): PDOStatement {
    return SecureDatabase::query($sql, $params);
}

function dbFetchOne(string $sql, array $params = []): ?array {
    return SecureDatabase::fetchOne($sql, $params);
}

function dbFetchAll(string $sql, array $params = []): array {
    return SecureDatabase::fetchAll($sql, $params);
}
?>
