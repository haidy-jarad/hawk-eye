<?php
/**
 * Alert Details API
 * GET /api/alert-details.php?id=123
 * 
 * Returns full alert details for modal display
 */

// Prevent display of PHP errors/warnings in output
ini_set('display_errors', 0);
error_reporting(E_ALL);

// Ensure we're always returning JSON
header('Content-Type: application/json');

// Wrap entire script in a try-catch to capture any possible errors
try {
    require_once __DIR__ . '/../../src/config.php';
    require_once __DIR__ . '/../../src/functions.php';
    
    // Only accept GET requests
    if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
        http_response_code(405);
        throw new Exception('Method not allowed');
    }
    
    // Get and validate alert ID
    $alertId = isset($_GET['id']) ? filter_var($_GET['id'], FILTER_VALIDATE_INT) : 0;
    
    if ($alertId <= 0) {
        http_response_code(400);
        throw new Exception('Invalid alert ID');
    }
    
    // Get alert type (default to regular alerts)
    $alertType = isset($_GET['type']) ? strtolower($_GET['type']) : 'falco';
    
    // Determine which table to query based on alert type
    $table = ($alertType === 'firewall') ? 'firewall_alerts' : 'alerts';
    
    // Fetch alert from database
    $pdo = getDbConnection();
    $stmt = $pdo->prepare("SELECT * FROM $table WHERE id = :id");
    $stmt->execute([':id' => $alertId]);
    $alert = $stmt->fetch(PDO::FETCH_ASSOC);
    
    if (!$alert) {
        http_response_code(404);
        throw new Exception('Alert not found');
    }
    
    // Ensure raw_data exists to prevent JavaScript errors
    if (!isset($alert['raw_data'])) {
        $alert['raw_data'] = '{}';
    }
    
    // Return alert data as JSON
    echo json_encode(['alert' => $alert, 'success' => true], JSON_THROW_ON_ERROR);
    
} catch (Throwable $e) { // Catch any exception or error
    // Log the actual error for server logs
    error_log("Alert details API error: {$e->getMessage()}");
    
    // Send a clean JSON error response to client
    $status = http_response_code();
    if ($status < 400) {
        http_response_code(500); // Set error status if not already set
    }
    
    // Return structured JSON error
    echo json_encode([
        'error' => $e->getMessage(),
        'status' => http_response_code()
    ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
}
