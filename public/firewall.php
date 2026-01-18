<?php
/**
 * Hawk Eye Firewall Dashboard
 * UFW Dashboard for viewing and managing firewall rules
 */

require_once __DIR__ . '/../src/config.php';
require_once __DIR__ . '/../src/functions.php';

/**
 * Returns CSS classes for action badges
 * @param string $action The firewall action (ALLOW, DENY, LIMIT, REMOVE)
 * @return string CSS classes
 */
function getActionColor($action) {
    switch ($action) {
        case 'ALLOW':
            return 'bg-green-600/30 text-green-200';
        case 'DENY':
            return 'bg-red-600/30 text-red-200';
        case 'LIMIT':
            return 'bg-yellow-600/30 text-yellow-200';
        case 'REMOVE':
            return 'bg-gray-600/30 text-gray-200';
        default:
            return 'bg-blue-600/30 text-blue-200';
    }
}

/**
 * Returns CSS classes for severity badges
 * @param string $severity The alert severity level
 * @return string CSS classes
 */
function getSeverityColor($severity) {
    switch ($severity) {
        case 'Critical':
            return 'bg-red-600/30 text-red-200';
        case 'Error':
            return 'bg-red-500/30 text-red-300';
        case 'Warning':
            return 'bg-yellow-600/30 text-yellow-200';
        case 'Notice':
            return 'bg-blue-600/30 text-blue-200';
        case 'Informational':
            return 'bg-green-600/30 text-green-200';
        case 'Debug':
            return 'bg-gray-600/30 text-gray-200';
        default:
            return 'bg-secondary/30 text-secondary';
    }
}

// Get real statistics from database
$pdo = getDbConnection();

// Get total rules count
$totalRulesQuery = "SELECT COUNT(*) as count FROM firewall_alerts";
$totalRulesStmt = $pdo->query($totalRulesQuery);
$totalRules = $totalRulesStmt->fetchColumn();

// Get active rules count
$activeRulesQuery = "SELECT COUNT(*) as count FROM firewall_alerts WHERE status = 'Active'";
$activeRulesStmt = $pdo->query($activeRulesQuery);
$activeRules = $activeRulesStmt->fetchColumn();

// Get blocked IPs count (unique IPs with DENY action)
$blockedIpsQuery = "SELECT COUNT(DISTINCT ip) as count FROM firewall_alerts WHERE action = 'DENY' AND status = 'Active'";
$blockedIpsStmt = $pdo->query($blockedIpsQuery);
$blockedIps = $blockedIpsStmt->fetchColumn();

// Get actions in last 24 hours
$actions24hQuery = "SELECT COUNT(*) as count FROM firewall_alerts WHERE timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)";
$actions24hStmt = $pdo->query($actions24hQuery);
$actions24h = $actions24hStmt->fetchColumn();

$stats = [
    'total_rules' => $totalRules,
    'active_rules' => $activeRules,
    'blocked_ips' => $blockedIps,
    'actions_24h' => $actions24h
];

// Pagination setup
$page = isset($_GET['page']) ? max(1, intval($_GET['page'])) : 1;
$perPage = 20;
$offset = ($page - 1) * $perPage;

// Build where clause based on filters
$where = [];
$params = [];

// Filter by action if provided
$actionFilter = isset($_GET['action']) ? trim($_GET['action']) : '';
if (!empty($actionFilter)) {
    $where[] = "action = :action";
    $params[':action'] = $actionFilter;
}

// Filter by IP if provided
$ipFilter = isset($_GET['ip']) ? trim($_GET['ip']) : '';
if (!empty($ipFilter)) {
    $where[] = "ip LIKE :ip";
    $params[':ip'] = "%$ipFilter%";
}

// Filter by port if provided
$portFilter = isset($_GET['port']) ? trim($_GET['port']) : '';
if (!empty($portFilter)) {
    $where[] = "port = :port";
    $params[':port'] = $portFilter;
}

// Filter by protocol if provided
$protocolFilter = isset($_GET['protocol']) ? trim($_GET['protocol']) : '';
if (!empty($protocolFilter)) {
    $where[] = "protocol = :protocol";
    $params[':protocol'] = $protocolFilter;
}

// Filter by date range if provided
$dateFrom = isset($_GET['date_from']) && !empty($_GET['date_from']) ? $_GET['date_from'] : '';
if (!empty($dateFrom)) {
    $where[] = "timestamp >= :date_from";
    $params[':date_from'] = $dateFrom . ' 00:00:00';
}

$dateTo = isset($_GET['date_to']) && !empty($_GET['date_to']) ? $_GET['date_to'] : '';
if (!empty($dateTo)) {
    $where[] = "timestamp <= :date_to";
    $params[':date_to'] = $dateTo . ' 23:59:59';
}

// Build the final WHERE clause
$whereClause = '';
if (!empty($where)) {
    $whereClause = 'WHERE ' . implode(' AND ', $where);
}

// Get total count for pagination
$countSql = "SELECT COUNT(*) FROM firewall_alerts $whereClause";
$countStmt = $pdo->prepare($countSql);
foreach ($params as $key => $value) {
    $countStmt->bindValue($key, $value);
}
$countStmt->execute();
$totalRecords = $countStmt->fetchColumn();
$totalPages = ceil($totalRecords / $perPage);

// Get alerts with pagination
$sql = "SELECT * FROM firewall_alerts $whereClause ORDER BY timestamp DESC LIMIT :limit OFFSET :offset";
$stmt = $pdo->prepare($sql);
foreach ($params as $key => $value) {
    $stmt->bindValue($key, $value);
}
$stmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
$stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
$stmt->execute();
$alerts = $stmt->fetchAll(PDO::FETCH_ASSOC);

?>
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Hawk Eye - Firewall Dashboard</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script>
        tailwind.config = {
            darkMode: 'class',
            theme: {
                extend: {
                    colors: {
                        primary: '#099f5471',
                        secondary: '#b9c8c1ff',
                        dark: '#00000064',
                    }
                }
            }
        }
    </script>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body class="bg-black text-gray-100 min-h-screen">
    <!-- Header -->
    <header class="sticky top-0 z-50 bg-gradient-to-b from-black via-primary/95 to-primary/80 border-b border-secondary/20 backdrop-blur-sm">
        <div class="container mx-auto px-6 py-2">
            <div class="flex items-center justify-between">
                <div class="flex items-center space-x-5 py-0.5 px-4">
                    <div>
                        <img src="/hawk-eye/public/assets/images/hawk-eye-logo.png" alt="Hawk Eye Logo" style="height: 105px; width: auto; display: block;">
                    </div>
                    <div>
                        <h1 class="text-2xl font-bold text-white tracking-tight">Hawk-Eye</h1>
                        <p class="text-secondary text-sm">Firewall Dashboard</p>
                    </div>
                </div>
                
                <div class="flex items-center space-x-4">
                    <div class="text-right">
                        <div class="text-sm text-secondary">Last Updated</div>
                        <div class="text-white font-medium" id="lastUpdate"><?= date('H:i:s') ?></div>
                    </div>
                    <button onclick="location.reload()" class="px-4 py-2 bg-secondary/20 hover:bg-secondary/30 border border-secondary/30 rounded-lg transition-all duration-300 hover-scale text-secondary font-medium">
                        <svg class="w-5 h-5 inline-block mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"/>
                        </svg>
                        Refresh
                    </button>
                </div>
            </div>
        </div>
        
        <!-- Navigation Tabs -->
        <div class="container mx-auto px-6">
            <div class="flex border-b border-secondary/20">
                <a href="/hawk-eye/public/index.php" class="px-5 py-3 text-secondary hover:text-white transition-colors">
                    Falco Alerts
                </a>
                <a href="firewall.php" class="px-5 py-3 text-white border-b-2 border-secondary font-medium">
                    Firewall Rules
                </a>
            </div>
        </div>
    </header>

    <!-- Statistics Cards -->
    <section class="container mx-auto px-6 py-8">
        <div class="grid grid-cols-1 md:grid-cols-4 gap-6">
            <!-- Total Rules -->
            <div class="stat-card bg-gradient-to-br from-primary/40 to-primary/20 border border-secondary/20 rounded-xl p-6 hover-lift">
                <div class="flex items-center justify-between">
                    <div>
                        <p class="text-secondary text-sm uppercase tracking-wide mb-1">Total Rules</p>
                        <p class="text-3xl font-bold text-white counter" data-target="<?= $stats['total_rules'] ?>">0</p>
                    </div>
                    <div class="w-14 h-14 bg-secondary/20 rounded-lg flex items-center justify-center">
                        <svg class="w-8 h-8 text-secondary" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
                        </svg>
                    </div>
                </div>
            </div>

            <!-- Active Rules -->
            <div class="stat-card bg-gradient-to-br from-green-900/40 to-green-800/20 border border-green-500/30 rounded-xl p-6 hover-lift">
                <div class="flex items-center justify-between">
                    <div>
                        <p class="text-green-200 text-sm uppercase tracking-wide mb-1">Active Rules</p>
                        <p class="text-3xl font-bold text-white counter" data-target="<?= $stats['active_rules'] ?>">0</p>
                    </div>
                    <div class="w-14 h-14 bg-green-500/20 rounded-lg flex items-center justify-center">
                        <svg class="w-8 h-8 text-green-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                        </svg>
                    </div>
                </div>
            </div>

            <!-- Blocked IPs -->
            <div class="stat-card bg-gradient-to-br from-red-900/40 to-red-800/20 border border-red-500/30 rounded-xl p-6 hover-lift">
                <div class="flex items-center justify-between">
                    <div>
                        <p class="text-red-200 text-sm uppercase tracking-wide mb-1">Blocked IPs</p>
                        <p class="text-3xl font-bold text-white counter" data-target="<?= $stats['blocked_ips'] ?>">0</p>
                    </div>
                    <div class="w-14 h-14 bg-red-500/20 rounded-lg flex items-center justify-center pulse-danger">
                        <svg class="w-8 h-8 text-red-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                        </svg>
                    </div>
                </div>
            </div>

            <!-- Last 24h Actions -->
            <div class="stat-card bg-gradient-to-br from-blue-900/40 to-blue-800/20 border border-blue-500/30 rounded-xl p-6 hover-lift">
                <div class="flex items-center justify-between">
                    <div>
                        <p class="text-blue-200 text-sm uppercase tracking-wide mb-1">Last 24h Actions</p>
                        <p class="text-3xl font-bold text-white counter" data-target="<?= $stats['actions_24h'] ?>">0</p>
                    </div>
                    <div class="w-14 h-14 bg-blue-500/20 rounded-lg flex items-center justify-center">
                        <svg class="w-8 h-8 text-blue-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
                        </svg>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <!-- Filters -->
    <section class="container mx-auto px-6 pb-6">
        <div class="bg-gradient-to-br from-primary/30 to-primary/10 border border-secondary/20 rounded-xl p-6">
            <form method="GET" action="" class="space-y-4" id="filterForm">
                <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
                    <!-- Action Filter -->
                    <div>
                        <label class="block text-secondary text-sm font-medium mb-2">Action</label>
                        <select name="action" class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                            <option value="">All Actions</option>
                            <option value="ALLOW">ALLOW</option>
                            <option value="DENY">DENY</option>
                            <option value="LIMIT">LIMIT</option>
                            <option value="REMOVE">REMOVE</option>
                        </select>
                    </div>

                    <!-- IP Filter -->
                    <div>
                        <label class="block text-secondary text-sm font-medium mb-2">IP Address</label>
                        <input type="text" name="ip" placeholder="IP address" 
                               class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                    </div>

                    <!-- Port Filter -->
                    <div>
                        <label class="block text-secondary text-sm font-medium mb-2">Port</label>
                        <input type="text" name="port" placeholder="Port number" 
                               class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                    </div>

                    <!-- Protocol Filter -->
                    <div>
                        <label class="block text-secondary text-sm font-medium mb-2">Protocol</label>
                        <select name="protocol" class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                            <option value="">All Protocols</option>
                            <option value="tcp">TCP</option>
                            <option value="udp">UDP</option>
                            <option value="icmp">ICMP</option>
                        </select>
                    </div>

                    <!-- Date From -->
                    <div>
                        <label class="block text-secondary text-sm font-medium mb-2">From Date</label>
                        <input type="date" name="date_from" 
                               class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                    </div>
                </div>

                <div class="flex items-center justify-between">
                    <div class="flex-1 max-w-xs">
                        <label class="block text-secondary text-sm font-medium mb-2">To Date</label>
                        <input type="date" name="date_to" 
                               class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                    </div>

                    <div class="flex space-x-3 mt-7">
                        <button type="submit" class="px-6 py-2.5 bg-secondary hover:bg-secondary/80 text-primary font-semibold rounded-lg transition-all duration-300 hover-scale shadow-lg shadow-secondary/20">
                            Apply Filters
                        </button>
                        <a href="firewall.php" class="px-6 py-2.5 bg-black/50 hover:bg-black border border-secondary/30 text-secondary font-semibold rounded-lg transition-all duration-300 hover-scale">
                            Clear
                        </a>
                    </div>
                </div>
            </form>
        </div>
    </section>

    <!-- Alerts Table -->
    <section class="container mx-auto px-6 pb-8">
        <div class="bg-gradient-to-br from-primary/30 to-primary/10 border border-secondary/20 rounded-xl overflow-hidden">
            <div class="overflow-x-auto">
                <table class="w-full">
                    <thead>
                        <tr class="bg-primary/50 border-b border-secondary/20">
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Timestamp</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Action</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">IP</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Port</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Protocol</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Rule</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Severity</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Status</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Source</th>
                            <th class="px-6 py-4 text-center text-xs font-bold text-secondary uppercase tracking-wider">Actions</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-secondary/10">
                        <?php if (empty($alerts)): ?>
                            <tr>
                                <td colspan="10" class="px-6 py-12 text-center text-gray-400">
                                    <svg class="w-16 h-16 mx-auto mb-4 text-secondary/30" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/>
                                    </svg>
                                    <p class="text-lg">No firewall alerts found</p>
                                    <p class="text-sm text-gray-500 mt-2">Try adjusting your filters</p>
                                </td>
                            </tr>
                        <?php else: ?>
                            <?php foreach ($alerts as $alert): ?>
                                <tr class="alert-row hover:bg-primary/20 transition-all duration-200">
                                    <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-300">
                                        <?= $alert['timestamp'] ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap">
                                        <span class="px-3 py-1 inline-flex text-xs leading-5 font-semibold rounded-full <?= getActionColor($alert['action']) ?> hover-scale-sm">
                                            <?= $alert['action'] ?>
                                        </span>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-white font-medium">
                                        <?= $alert['ip'] ?>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-gray-300">
                                        <?= $alert['port'] ?: '<span class="text-gray-600">—</span>' ?>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-gray-300">
                                        <?= $alert['protocol'] ?: '<span class="text-gray-600">—</span>' ?>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-white max-w-xs truncate" title="<?= e($alert['rule']) ?>">
                                        <?= e($alert['rule']) ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap">
                                        <span class="px-3 py-1 inline-flex text-xs leading-5 font-semibold rounded-full <?= getSeverityColor($alert['severity']) ?> hover-scale-sm">
                                            <?= $alert['severity'] ?>
                                        </span>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-gray-300">
                                        <?= $alert['status'] ?>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-gray-300">
                                        <?= $alert['source'] ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap text-center">
                                        <div class="flex space-x-3 justify-center">
                                            <button onclick="viewFirewallAlert(<?= $alert['id'] ?>)" class="text-secondary hover:text-white transition-colors duration-200 hover-scale-sm" title="View Details">
                                                <svg class="w-5 h-5 inline-block" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/>
                                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/>
                                                </svg>
                                            </button>
                                            <?php if ($alert['status'] === 'Active'): ?>
                                            <button onclick="disableRule(<?= $alert['id'] ?>)" class="text-secondary hover:text-white transition-colors duration-200 hover-scale-sm" title="Disable Rule">
                                                <svg class="w-5 h-5 inline-block" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
                                                </svg>
                                            </button>
                                            <?php endif; ?>
                                        </div>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>

            <!-- Pagination -->
            <?php if ($totalPages > 1): ?>
                <div class="bg-primary/30 px-6 py-4 flex items-center justify-between border-t border-secondary/20">
                    <div class="text-sm text-gray-400">
                        Showing <span class="font-medium text-white"><?= $offset + 1 ?></span> to 
                        <span class="font-medium text-white"><?= min($offset + $perPage, $totalRecords) ?></span> of 
                        <span class="font-medium text-white"><?= $totalRecords ?></span> results
                    </div>
                    <div class="flex space-x-2">
                        <?php if ($page > 1): ?>
                            <a href="?<?= http_build_query(array_merge($_GET, ['page' => $page - 1])) ?>" 
                               class="px-4 py-2 bg-black/50 hover:bg-secondary/20 border border-secondary/30 rounded-lg text-secondary transition-all duration-300 hover-scale-sm">
                                Previous
                            </a>
                        <?php endif; ?>
                        
                        <?php for ($i = max(1, $page - 2); $i <= min($totalPages, $page + 2); $i++): ?>
                            <a href="?<?= http_build_query(array_merge($_GET, ['page' => $i])) ?>" 
                               class="px-4 py-2 rounded-lg transition-all duration-300 hover-scale-sm <?= $i === $page ? 'bg-secondary text-primary font-bold' : 'bg-black/50 hover:bg-secondary/20 border border-secondary/30 text-secondary' ?>">
                                <?= $i ?>
                            </a>
                        <?php endfor; ?>
                        
                        <?php if ($page < $totalPages): ?>
                            <a href="?<?= http_build_query(array_merge($_GET, ['page' => $page + 1])) ?>" 
                               class="px-4 py-2 bg-black/50 hover:bg-secondary/20 border border-secondary/30 rounded-lg text-secondary transition-all duration-300 hover-scale-sm">
                                Next
                            </a>
                        <?php endif; ?>
                    </div>
                </div>
            <?php endif; ?>
        </div>
    </section>
    
    <!-- Firewall Alert Detail Modal -->
    <div id="alertModal" class="hidden fixed inset-0 z-50 overflow-y-auto">
        <div class="flex items-center justify-center min-h-screen px-4 pt-4 pb-20 text-center sm:p-0">
            <div class="fixed inset-0 transition-opacity bg-black bg-opacity-75 backdrop-blur-sm" onclick="closeModal()"></div>
            
            <div class="modal-content inline-block align-bottom bg-gradient-to-br from-primary/90 to-black border-2 border-secondary/30 rounded-2xl text-left overflow-hidden shadow-2xl transform transition-all sm:my-8 sm:align-middle sm:max-w-3xl sm:w-full">
                <div class="bg-gradient-to-r from-primary to-primary/80 px-6 py-4 border-b border-secondary/30">
                    <div class="flex items-center justify-between">
                        <h3 class="text-xl font-bold text-white">Firewall Rule Details</h3>
                        <button onclick="closeModal()" class="text-secondary hover:text-white transition-colors">
                            <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/>
                            </svg>
                        </button>
                    </div>
                </div>
                <div id="modalContent" class="px-6 py-6">
                    <!-- Content loaded via JavaScript -->
                </div>
                <div class="bg-black/50 px-6 py-4 border-t border-secondary/30 flex justify-end space-x-3">
                    <button id="allowRuleBtn" class="px-4 py-2 bg-green-600/30 hover:bg-green-600/50 text-green-200 border border-green-500/30 rounded-lg transition-all duration-300 hover-scale">
                        <svg class="w-5 h-5 inline-block mr-1" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                        </svg>
                        Allow
                    </button>
                    <button id="denyRuleBtn" class="px-4 py-2 bg-red-600/30 hover:bg-red-600/50 text-red-200 border border-red-500/30 rounded-lg transition-all duration-300 hover-scale">
                        <svg class="w-5 h-5 inline-block mr-1" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 14l2-2m0 0l2-2m-2 2l-2-2m2 2l2 2m7-2a9 9 0 11-18 0 9 9 0 0118 0z" />
                        </svg>
                        Deny
                    </button>
                    <button id="removeRuleBtn" class="px-4 py-2 bg-gray-600/30 hover:bg-gray-600/50 text-gray-200 border border-gray-500/30 rounded-lg transition-all duration-300 hover-scale">
                        <svg class="w-5 h-5 inline-block mr-1" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                        </svg>
                        Remove
                    </button>
                </div>
            </div>
        </div>
    </div>

    <script>
    // Add firewall dashboard specific JavaScript
    document.addEventListener('DOMContentLoaded', function() {
        animateCounters();
        updateTimestamp();
        setInterval(updateTimestamp, 1000);
    });

    /**
     * Animate counter numbers
     */
    function animateCounters() {
        const counters = document.querySelectorAll('.counter');
        
        counters.forEach(counter => {
            const target = parseInt(counter.getAttribute('data-target'));
            const duration = 1000; // 1 second
            const increment = target / (duration / 16); // 60fps
            let current = 0;
            
            const timer = setInterval(() => {
                current += increment;
                if (current >= target) {
                    counter.textContent = target;
                    clearInterval(timer);
                } else {
                    counter.textContent = Math.floor(current);
                }
            }, 16);
        });
    }

    /**
     * Update timestamp
     */
    function updateTimestamp() {
        const now = new Date();
        const hours = String(now.getHours()).padStart(2, '0');
        const minutes = String(now.getMinutes()).padStart(2, '0');
        const seconds = String(now.getSeconds()).padStart(2, '0');
        document.getElementById('lastUpdate').innerText = `${hours}:${minutes}:${seconds}`;
    }

    /**
     * View firewall alert details
     */
    function viewFirewallAlert(id) {
        // This function opens a read-only view of the firewall alert
        const modalContent = document.getElementById('modalContent');
        modalContent.innerHTML = '<div class="text-center py-8"><div class="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-secondary mx-auto"></div><p class="mt-4 text-secondary">Loading rule details...</p></div>';
        
        document.getElementById('alertModal').classList.remove('hidden');
        document.body.classList.add('overflow-hidden');
        
        // Store the current alert ID for action buttons
        window.currentAlertId = id;
        
        // AJAX call to fetch alert details
        fetch(`/hawk-eye/public/api/alert-details.php?id=${id}&type=firewall`)
            .then(response => {
                // Check if the response is JSON
                const contentType = response.headers.get('content-type');
                if (contentType && contentType.indexOf('application/json') !== -1) {
                    return response.json();
                } else {
                    throw new Error('Response is not JSON');
                }
            })
            .then(data => {
                if (data.error) {
                    throw new Error(data.error);
                }
                // Display the retrieved alert details
                displayFirewallAlertDetails(data.alert);
                
                // Configure action buttons based on alert status
                setupActionButtons(data.alert);
            })
            .catch(error => {
                modalContent.innerHTML = `
                    <div class="text-center py-8 text-red-400">
                        <svg class="w-16 h-16 mx-auto mb-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>
                        </svg>
                        <p class="text-lg">Error loading alert details</p>
                        <p class="text-sm mt-2">${error.message}</p>
                    </div>
                `;
                
                // Hide action buttons on error
                document.getElementById('allowRuleBtn').classList.add('hidden');
                document.getElementById('denyRuleBtn').classList.add('hidden');
                document.getElementById('removeRuleBtn').classList.add('hidden');
            });
    }
    
    /**
     * Display firewall alert details
     */
    function displayFirewallAlertDetails(alert) {
        // Validate alert object to prevent JS errors
        if (!alert || typeof alert !== 'object') {
            const modalContent = document.getElementById('modalContent');
            modalContent.innerHTML = `
                <div class="text-center py-8 text-red-400">
                    <svg class="w-16 h-16 mx-auto mb-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>
                    </svg>
                    <p class="text-lg">Invalid alert data</p>
                    <p class="text-sm mt-2">The alert data is missing or malformed</p>
                </div>
            `;
            return;
        }
        
        // Ensure all required fields exist with defaults
        const safeAlert = {
            id: alert.id || 0,
            timestamp: alert.timestamp || new Date().toISOString(),
            action: alert.action || 'UNKNOWN',
            ip: alert.ip || '0.0.0.0',
            port: alert.port || '',
            protocol: alert.protocol || '',
            rule: alert.rule || 'No description available',
            severity: alert.severity || 'Informational',
            status: alert.status || 'Unknown',
            source: alert.source || 'Unknown',
            raw_data: alert.raw_data || '{}'
        };
        
        // Parse raw_data if it's a string
        let rawData = safeAlert.raw_data;
        if (typeof rawData === 'string') {
            try {
                rawData = JSON.parse(rawData);
                rawData = JSON.stringify(rawData, null, 2);
            } catch (e) {
                // If parsing fails, use as-is or provide a default
                rawData = safeAlert.raw_data || '{}';
            }
        } else if (typeof rawData === 'object') {
            rawData = JSON.stringify(rawData, null, 2);
        } else {
            // Fallback for any other type
            rawData = '{}';
        }
        
        const modalContent = document.getElementById('modalContent');
        modalContent.innerHTML = `
            <div class="space-y-6">
                <div class="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-4">
                    <div>
                        <p class="text-secondary text-sm">Timestamp</p>
                        <p class="text-white">${safeAlert.timestamp}</p>
                    </div>
                    <div>
                        <p class="text-secondary text-sm">Action</p>
                        <p>
                            <span class="px-3 py-1 inline-flex text-xs leading-5 font-semibold rounded-full ${getActionColorClass(safeAlert.action)}">
                                ${safeAlert.action}
                            </span>
                        </p>
                    </div>
                    <div>
                        <p class="text-secondary text-sm">IP Address</p>
                        <p class="text-white">${safeAlert.ip}</p>
                    </div>
                    <div>
                        <p class="text-secondary text-sm">Port</p>
                        <p class="text-white">${safeAlert.port ? safeAlert.port : '<span class="text-gray-600">—</span>'}</p>
                    </div>
                    <div>
                        <p class="text-secondary text-sm">Protocol</p>
                        <p class="text-white">${safeAlert.protocol ? safeAlert.protocol : '<span class="text-gray-600">—</span>'}</p>
                    </div>
                    <div>
                        <p class="text-secondary text-sm">Severity</p>
                        <p>
                            <span class="px-3 py-1 inline-flex text-xs leading-5 font-semibold rounded-full ${getSeverityColorClass(safeAlert.severity)}">
                                ${safeAlert.severity}
                            </span>
                        </p>
                    </div>
                    <div>
                        <p class="text-secondary text-sm">Status</p>
                        <p class="text-white">${safeAlert.status}</p>
                    </div>
                    <div>
                        <p class="text-secondary text-sm">Source</p>
                        <p class="text-white">${safeAlert.source}</p>
                    </div>
                </div>
                
                <div>
                    <p class="text-secondary text-sm mb-2">Rule Description</p>
                    <p class="text-white bg-black/40 p-3 rounded-lg">${safeAlert.rule}</p>
                </div>
                
                <!-- Collapsible Raw JSON Section -->
                <div class="border border-secondary/30 rounded-lg overflow-hidden">
                    <button type="button" 
                            onclick="toggleRawData()"
                            class="w-full px-4 py-3 bg-primary/30 hover:bg-primary/40 text-left flex justify-between items-center">
                        <span class="text-secondary text-sm font-medium">Raw JSON Data</span>
                        <svg id="rawDataIcon" class="w-5 h-5 text-secondary transform transition-transform duration-200" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
                        </svg>
                    </button>
                    <div id="rawDataContent" class="hidden">
                        <pre class="text-xs text-gray-300 bg-black/40 p-4 overflow-auto max-h-48 font-mono">${rawData}</pre>
                    </div>
                </div>
            </div>
        `;
    }
    
    /**
     * Toggle raw data visibility
     */
    function toggleRawData() {
        const content = document.getElementById('rawDataContent');
        const icon = document.getElementById('rawDataIcon');
        
        if (content.classList.contains('hidden')) {
            content.classList.remove('hidden');
            icon.classList.add('rotate-180');
        } else {
            content.classList.add('hidden');
            icon.classList.remove('rotate-180');
        }
    }
    
    /**
     * Close modal
     */
    function closeModal() {
        document.getElementById('alertModal').classList.add('hidden');
        document.body.classList.remove('overflow-hidden');
        
        // Hide action buttons
        document.getElementById('allowRuleBtn').classList.add('hidden');
        document.getElementById('denyRuleBtn').classList.add('hidden');
        document.getElementById('removeRuleBtn').classList.add('hidden');
    }
    
    /**
     * Setup action buttons based on alert details
     */
    function setupActionButtons(alert) {
        // Ensure all required fields exist with defaults
        const safeAlert = {
            id: alert.id || 0,
            ip: alert.ip || '0.0.0.0',
            port: alert.port || '',
            protocol: alert.protocol || '',
            status: alert.status || 'Unknown'
        };
        
        // Configure the Allow button
        const allowBtn = document.getElementById('allowRuleBtn');
        allowBtn.onclick = () => executeAction('ALLOW', safeAlert.ip, safeAlert.port, safeAlert.protocol);
        
        // Configure the Deny button
        const denyBtn = document.getElementById('denyRuleBtn');
        denyBtn.onclick = () => executeAction('DENY', safeAlert.ip, safeAlert.port, safeAlert.protocol);
        
        // Configure the Remove button
        const removeBtn = document.getElementById('removeRuleBtn');
        removeBtn.onclick = () => executeAction('REMOVE', safeAlert.ip, safeAlert.port, safeAlert.protocol);
        
        // Show all buttons
        allowBtn.classList.remove('hidden');
        denyBtn.classList.remove('hidden');
        removeBtn.classList.remove('hidden');
    }

    /**
     * Execute firewall action via API
     */
    function executeAction(action, ip, port, protocol) {
        // Create the request payload
        const payload = {
            action: action,
            ip: ip,
            port: port || '',
            protocol: protocol || '',
            description: `Manual ${action.toLowerCase()} from dashboard`
        };
        
        // Show loading state
        const modalContent = document.getElementById('modalContent');
        const currentContent = modalContent.innerHTML;
        modalContent.innerHTML = `
            <div class="text-center py-8">
                <div class="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-secondary mx-auto"></div>
                <p class="mt-4 text-secondary">Executing ${action} action...</p>
            </div>
        `;
        
        // Make the API call to firewall_action.php
        fetch('/hawk-eye/public/api/firewall_action.php', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(payload)
        })
        .then(response => response.json())
        .then(data => {
            // Check if action was successful
            if (data.success) {
                // Show success message
                modalContent.innerHTML = `
                    <div class="text-center py-8">
                        <svg class="w-16 h-16 text-green-400 mx-auto mb-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                        </svg>
                        <p class="text-lg text-white">${action} action executed successfully</p>
                        <p class="text-sm text-gray-400 mt-2">${data.message || ''}</p>
                        <button onclick="location.reload()" class="mt-6 px-6 py-2.5 bg-secondary hover:bg-secondary/80 text-primary font-semibold rounded-lg transition-all duration-300 hover-scale shadow-lg shadow-secondary/20">
                            Reload Dashboard
                        </button>
                    </div>
                `;
                
                // Hide action buttons after successful execution
                document.getElementById('allowRuleBtn').classList.add('hidden');
                document.getElementById('denyRuleBtn').classList.add('hidden');
                document.getElementById('removeRuleBtn').classList.add('hidden');
            } else {
                // Show error message
                modalContent.innerHTML = `
                    <div class="text-center py-8">
                        <svg class="w-16 h-16 text-red-400 mx-auto mb-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                        </svg>
                        <p class="text-lg text-white">Action failed</p>
                        <p class="text-sm text-red-400 mt-2">${data.error || 'Unknown error occurred'}</p>
                        <button onclick="closeModal()" class="mt-4 px-4 py-2 bg-black/50 hover:bg-black border border-secondary/30 text-secondary font-semibold rounded-lg transition-all duration-300 hover-scale">
                            Close
                        </button>
                    </div>
                `;
            }
        })
        .catch(error => {
            // Show error message
            modalContent.innerHTML = `
                <div class="text-center py-8">
                    <svg class="w-16 h-16 text-red-400 mx-auto mb-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                    </svg>
                    <p class="text-lg text-white">Communication error</p>
                    <p class="text-sm text-red-400 mt-2">${error.message}</p>
                    <button onclick="modalContent.innerHTML = currentContent" class="mt-4 px-4 py-2 bg-black/50 hover:bg-black border border-secondary/30 text-secondary font-semibold rounded-lg transition-all duration-300 hover-scale">
                        Go Back
                    </button>
                </div>
            `;
        });
    }

    /**
     * Disable rule
     */
    function disableRule(id) {
        // Load the alert details first
        fetch(`/hawk-eye/public/api/alert-details.php?id=${id}&type=firewall`)
            .then(response => response.json())
            .then(data => {
                if (data.error) {
                    throw new Error(data.error);
                }
                // Execute REMOVE action based on the alert details
                executeAction('REMOVE', data.alert.ip, data.alert.port, data.alert.protocol);
            })
            .catch(error => {
                alert(`Error disabling rule: ${error.message}`);
            });
    }
    
    /**
     * Get action color class for UI display
     */
    function getActionColorClass(action) {
        switch (action) {
            case 'ALLOW':
                return 'bg-green-600/30 text-green-200';
            case 'DENY':
                return 'bg-red-600/30 text-red-200';
            case 'LIMIT':
                return 'bg-yellow-600/30 text-yellow-200';
            case 'REMOVE':
                return 'bg-gray-600/30 text-gray-200';
            default:
                return 'bg-blue-600/30 text-blue-200';
        }
    }
    
    /**
     * Get severity color class for UI display
     */
    function getSeverityColorClass(severity) {
        switch (severity) {
            case 'Critical':
                return 'bg-red-600/30 text-red-200';
            case 'Error':
                return 'bg-red-500/30 text-red-300';
            case 'Warning':
                return 'bg-yellow-600/30 text-yellow-200';
            case 'Notice':
                return 'bg-blue-600/30 text-blue-200';
            case 'Informational':
                return 'bg-green-600/30 text-green-200';
            case 'Debug':
                return 'bg-gray-600/30 text-gray-200';
            default:
                return 'bg-secondary/30 text-secondary';
        }
    }
    </script>
</body>
</html>
