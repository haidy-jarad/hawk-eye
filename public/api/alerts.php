<?php
/**
 * Falco Alerts API Endpoint
 * POST /api/alerts
 * 
 * Receives alerts from Falco Sidekick with HMAC signature verification
 */

header('Content-Type: application/json');

require_once __DIR__ . '/../../src/config.php';
require_once __DIR__ . '/../../src/functions.php';

// Only accept POST requests
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    die(json_encode(['error' => 'Method not allowed']));
}

// Check IP allowlist
$clientIp = getClientIp();
if (!isIpAllowed($clientIp)) {
    error_log("Alert rejected from unauthorized IP: $clientIp");
    http_response_code(403);
    die(json_encode(['error' => 'Forbidden']));
}

// Get raw POST body
$body = file_get_contents('php://input');
if (empty($body)) {
    http_response_code(400);
    die(json_encode(['error' => 'Empty request body']));
}

// Verify HMAC signature
$signature = $_SERVER['HTTP_X_SIGNATURE'] ?? '';
if (!empty(env('SHARED_SECRET'))) {
    if (empty($signature)) {
        error_log("Alert rejected: Missing X-Signature header");
        http_response_code(401);
        die(json_encode(['error' => 'Missing signature']));
    }

    if (!verifySignature($body, $signature)) {
        error_log("Alert rejected: Invalid signature from IP $clientIp");
        http_response_code(401);
        die(json_encode(['error' => 'Invalid signature']));
    }
}

// Parse and validate alert
$alert = parseFalcoAlert($body);
if ($alert === null) {
    error_log("Alert rejected: Invalid JSON payload");
    http_response_code(400);
    die(json_encode(['error' => 'Invalid JSON payload']));
}

// Insert alert into database
try {
    $alertId = insertAlert($alert);
    
    http_response_code(201);
    echo json_encode([
        'success' => true,
        'id' => $alertId,
        'message' => 'Alert received and stored'
    ]);
    
    error_log("Alert stored successfully (ID: $alertId, Priority: {$alert['priority']}, Rule: {$alert['rule']})");
    
} catch (Exception $e) {
    error_log("Failed to store alert: " . $e->getMessage());
    http_response_code(500);
    die(json_encode(['error' => 'Failed to store alert']));
}
