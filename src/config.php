<?php
/**
 * Database Configuration
 */

require_once __DIR__ . '/env.php';

try {
    loadEnv(__DIR__ . '/../.env');
} catch (Exception $e) {
    header('Content-Type: application/json');
    http_response_code(500);
    die(json_encode(['error' => 'Configuration error: ' . $e->getMessage()]));
}

// Set timezone
date_default_timezone_set(env('TIMEZONE', 'UTC'));

// Database connection with improved error handling
function getDbConnection() {
    static $pdo = null;
    
    // Return existing connection if available
    if ($pdo !== null) {
        return $pdo;
    }
    
    // Get database configuration from .env or use defaults
    $host = env('DB_HOST', 'localhost');
    $port = env('DB_PORT', '3307');
    $dbname = env('DB_NAME', 'hawk_eye');
    $username = env('DB_USER', 'root');
    $password = env('DB_PASS', '');
    
    // Construct DSN with proper error checking
    if (empty($host)) {
        throw new Exception('Database host not configured');
    }

    $dsn = "mysql:host=$host;port=$port;dbname=$dbname;charset=utf8mb4";
    
    try {
        // Create PDO connection with strict error mode
        $pdo = new PDO($dsn, $username, $password, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_TIMEOUT => 5, // Set connection timeout
        ]);
        
        // Test connection with a simple query
        $pdo->query('SELECT 1');
        
    } catch (PDOException $e) {
        // Log detailed error for administrators
        $errorDetails = $e->getMessage();
        error_log("Database connection failed: $errorDetails");
        
        // Check if headers already sent (prevent header errors)
        if (!headers_sent()) {
            header('Content-Type: application/json');
            http_response_code(500);
        }
        
        // Return user-friendly error message as JSON
        die(json_encode([
            'error' => 'Database connection failed', 
            'status' => 500,
            // Don't include technical details in production
            'details' => env('APP_ENV', 'production') === 'development' ? $errorDetails : null
        ], JSON_THROW_ON_ERROR));
    }
    
    return $pdo;
}
