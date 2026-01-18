<?php
/**
 * Hawk Eye - UFW Firewall Events API Endpoint
 * POST /api/firewall_events.php
 * 
 * Receives firewall events from Debian UFW agent with HMAC signature verification
 * 
 * Expected JSON format:
 * {
 *   "timestamp": "2023-12-25T16:45:12.000Z", // ISO8601 format (optional, will use current time if missing)
 *   "action": "DENY",                        // ALLOW, DENY, LIMIT, REMOVE, SKIPPED
 *   "source_ip": "192.168.1.100",            // Source IP address
 *   "destination_ip": "10.0.0.5",            // Destination IP (optional)
 *   "source_port": "45892",                  // Source port (optional)
 *   "destination_port": "443",               // Destination port (optional)
 *   "protocol": "tcp",                       // tcp, udp, etc. (optional)
 *   "interface": "eth0",                     // Network interface (optional)
 *   "rule_id": "ufw-2-5",                    // UFW rule identifier (optional)
 *   "packets": 5,                            // Packet count (optional)
 *   "bytes": 1024,                           // Byte count (optional)
 *   "description": "Block web traffic",      // Rule description (optional)
 *   "priority": "Warning"                    // Alert severity (optional)
 * }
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
    error_log("Firewall event rejected from unauthorized IP: $clientIp");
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
        error_log("Firewall event rejected: Missing X-Signature header");
        http_response_code(401);
        die(json_encode(['error' => 'Missing signature']));
    }

    if (!verifySignature($body, $signature)) {
        error_log("Firewall event rejected: Invalid signature from IP $clientIp");
        http_response_code(401);
        die(json_encode(['error' => 'Invalid signature']));
    }
}

// Parse and validate firewall event
$event = parseFirewallEvent($body);
if ($event === null) {
    error_log("Firewall event rejected: Invalid JSON payload");
    http_response_code(400);
    die(json_encode(['error' => 'Invalid JSON payload']));
}

// Insert event into database
try {
    $eventId = insertFirewallEvent($event);
    
    http_response_code(201);
    echo json_encode([
        'success' => true,
        'id' => $eventId,
        'message' => 'Firewall event received and stored'
    ]);
    
    error_log("Firewall event stored successfully (ID: $eventId, Action: {$event['action']}, IP: {$event['ip']})");
    
} catch (Exception $e) {
    error_log("Failed to store firewall event: " . $e->getMessage());
    http_response_code(500);
    die(json_encode(['error' => 'Failed to store firewall event']));
}

/**
 * Parse firewall event payload
 * @param string $json JSON payload from UFW agent
 * @return array|null Parsed event data or null if invalid
 */
function parseFirewallEvent($json) {
    $data = json_decode($json, true);
    if (json_last_error() !== JSON_ERROR_NONE) {
        return null;
    }

    // Validate required fields
    if (empty($data['action'])) {
        return null;
    }

    // Normalize action to match database enum
    $action = strtoupper($data['action']);
    $validActions = ['ALLOW', 'DENY', 'LIMIT', 'REMOVE', 'SKIPPED'];
    if (!in_array($action, $validActions)) {
        $action = 'DENY'; // Default to DENY if action is invalid
    }

    // Extract source IP (required for storage)
    $ip = $data['source_ip'] ?? '';
    if (empty($ip)) {
        $ip = '0.0.0.0'; // Use placeholder if IP is missing
    }

    // Map fields to database structure
    $event = [
        'timestamp' => date('Y-m-d H:i:s'), // Default to current time
        'action' => $action,
        'ip' => $ip,
        'port' => $data['destination_port'] ?? null,
        'protocol' => $data['protocol'] ?? null,
        'rule' => $data['description'] ?? 'UFW Rule',
        'severity' => mapSeverity($data['priority'] ?? null),
        'status' => 'Active',
        'source' => 'Agent',
        'raw_data' => $json
    ];

    // Process timestamp if provided
    if (!empty($data['timestamp'])) {
        try {
            $dt = new DateTime($data['timestamp']);
            $event['timestamp'] = $dt->format('Y-m-d H:i:s');
        } catch (Exception $e) {
            // Keep default timestamp if parsing fails
        }
    }

    return $event;
}

/**
 * Map priority string to standard severity level
 * @param string|null $priority Priority from event data
 * @return string Standardized severity level
 */
function mapSeverity($priority) {
    if (empty($priority)) {
        return 'Informational';
    }

    $priority = strtolower($priority);
    switch ($priority) {
        case 'critical':
            return 'Critical';
        case 'error':
            return 'Error';
        case 'warning':
            return 'Warning';
        case 'notice':
            return 'Notice';
        case 'informational':
        case 'info':
            return 'Informational';
        case 'debug':
            return 'Debug';
        default:
            return 'Informational';
    }
}

/**
 * Insert firewall event into database
 * @param array $event Parsed event data
 * @return int ID of inserted record
 */
function insertFirewallEvent($event) {
    $pdo = getDbConnection();
    
    $sql = "INSERT INTO firewall_alerts (timestamp, action, ip, port, protocol, rule, severity, status, source, raw_data)
            VALUES (:timestamp, :action, :ip, :port, :protocol, :rule, :severity, :status, :source, :raw_data)";
    
    $stmt = $pdo->prepare($sql);
    $stmt->execute([
        ':timestamp' => $event['timestamp'],
        ':action' => $event['action'],
        ':ip' => $event['ip'],
        ':port' => $event['port'],
        ':protocol' => $event['protocol'],
        ':rule' => $event['rule'],
        ':severity' => $event['severity'],
        ':status' => $event['status'],
        ':source' => $event['source'],
        ':raw_data' => $event['raw_data']
    ]);
    
    return $pdo->lastInsertId();
}
