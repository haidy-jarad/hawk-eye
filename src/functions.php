<?php
/**
 * Helper Functions
 */

/**
 * Verify HMAC signature from Falco Sidekick
 */
function verifySignature($body, $signature) {
    $secret = env('SHARED_SECRET');
    if (!$secret) {
        return false;
    }

    $expectedSignature = 'sha256=' . hash_hmac('sha256', $body, $secret);
    return hash_equals($expectedSignature, $signature);
}

/**
 * Check if IP is in allowlist
 */
function isIpAllowed($ip) {
    $allowedIps = env('ALLOWED_IPS', '');
    if (empty($allowedIps)) {
        return true; // No restriction if not set
    }

    $allowlist = array_map('trim', explode(',', $allowedIps));
    return in_array($ip, $allowlist);
}

/**
 * Get client IP address
 */
function getClientIp() {
    $headers = [
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_REAL_IP',
        'REMOTE_ADDR'
    ];

    foreach ($headers as $header) {
        if (!empty($_SERVER[$header])) {
            $ips = explode(',', $_SERVER[$header]);
            return trim($ips[0]);
        }
    }

    return '0.0.0.0';
}

/**
 * Parse Falco alert payload
 */
function parseFalcoAlert($json) {
    $data = json_decode($json, true);
    if (json_last_error() !== JSON_ERROR_NONE) {
        return null;
    }

    // Extract fields from Falco payload
    $alert = [
        'ts' => $data['time'] ?? date('Y-m-d H:i:s'),
        'priority' => $data['priority'] ?? 'Notice',
        'rule' => $data['rule'] ?? 'Unknown',
        'container' => $data['output_fields']['container.name'] ?? null,
        'user' => $data['output_fields']['user.name'] ?? null,
        'file' => $data['output_fields']['fd.name'] ?? null,
        'cmdline' => $data['output_fields']['proc.cmdline'] ?? null,
        'raw_json' => $json
    ];

    // Convert ISO8601 timestamp to MySQL datetime
    if (isset($data['time'])) {
        try {
            $dt = new DateTime($data['time']);
            $alert['ts'] = $dt->format('Y-m-d H:i:s');
        } catch (Exception $e) {
            $alert['ts'] = date('Y-m-d H:i:s');
        }
    }

    return $alert;
}

/**
 * Insert alert into database
 */
function insertAlert($alert) {
    $pdo = getDbConnection();
    
    $sql = "INSERT INTO alerts (ts, priority, rule, container, user, file, cmdline, raw_json) 
            VALUES (:ts, :priority, :rule, :container, :user, :file, :cmdline, :raw_json)";
    
    $stmt = $pdo->prepare($sql);
    $stmt->execute([
        ':ts' => $alert['ts'],
        ':priority' => $alert['priority'],
        ':rule' => $alert['rule'],
        ':container' => $alert['container'],
        ':user' => $alert['user'],
        ':file' => $alert['file'],
        ':cmdline' => $alert['cmdline'],
        ':raw_json' => $alert['raw_json']
    ]);
    
    return $pdo->lastInsertId();
}

/**
 * Get priority badge color
 */
function getPriorityColor($priority) {
    $colors = [
        'Emergency' => 'bg-red-900 text-red-100',
        'Alert' => 'bg-red-800 text-red-100',
        'Critical' => 'bg-red-700 text-white',
        'Error' => 'bg-orange-600 text-white',
        'Warning' => 'bg-yellow-600 text-white',
        'Notice' => 'bg-blue-600 text-white',
        'Informational' => 'bg-gray-600 text-white',
        'Debug' => 'bg-gray-500 text-white'
    ];
    
    return $colors[$priority] ?? 'bg-gray-600 text-white';
}

/**
 * Sanitize output - safely handle UTF-8 and null values
 */
function e($string) {
    // Handle null/empty values safely
    if ($string === null || $string === '') {
        return '';
    }
    
    // Convert to UTF-8 if needed to avoid encoding issues
    if (!mb_check_encoding($string, 'UTF-8')) {
        $string = mb_convert_encoding($string, 'UTF-8', 'auto');
    }
    
    // Apply HTML special chars escaping with UTF-8 encoding
    return htmlspecialchars($string, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
