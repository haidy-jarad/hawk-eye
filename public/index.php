<?php
/**
 * Hawk Eye Security Dashboard
 * Main dashboard page for viewing Falco alerts
 */

require_once __DIR__ . '/../src/config.php';
require_once __DIR__ . '/../src/functions.php';

// Pagination
$page = isset($_GET['page']) ? max(1, intval($_GET['page'])) : 1;
$perPage = 20;
$offset = ($page - 1) * $perPage;

// Filters - sanitize and validate all inputs
$searchQuery = isset($_GET['search']) ? trim(filter_var($_GET['search'], FILTER_SANITIZE_FULL_SPECIAL_CHARS)) : '';
$priorityFilter = isset($_GET['priority']) ? trim(filter_var($_GET['priority'], FILTER_SANITIZE_FULL_SPECIAL_CHARS)) : '';
$containerFilter = isset($_GET['container']) ? trim(filter_var($_GET['container'], FILTER_SANITIZE_FULL_SPECIAL_CHARS)) : '';
$dateFrom = isset($_GET['date_from']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $_GET['date_from']) ? $_GET['date_from'] : '';
$dateTo = isset($_GET['date_to']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $_GET['date_to']) ? $_GET['date_to'] : '';

// Build query
$pdo = getDbConnection();
$where = [];
$params = [];

// Add each non-empty filter to WHERE clause with proper binding
if (!empty($searchQuery)) {
    $where[] = "(rule LIKE :search OR cmdline LIKE :search OR file LIKE :search)";
    $params[':search'] = "%$searchQuery%";
}

// Priority exact match filter
if (!empty($priorityFilter)) {
    $validPriorities = ['Critical', 'Error', 'Warning', 'Notice', 'Informational', 'Debug', 'Emergency', 'Alert'];
    if (in_array($priorityFilter, $validPriorities)) {
        $where[] = "priority = :priority";
        $params[':priority'] = $priorityFilter;
    }
}

// Container name contains filter
if (!empty($containerFilter)) {
    $where[] = "container LIKE :container";
    $params[':container'] = "%$containerFilter%";
}

// Date range filters
if (!empty($dateFrom)) {
    try {
        $fromDate = new DateTime($dateFrom);
        $where[] = "ts >= :date_from";
        $params[':date_from'] = $fromDate->format('Y-m-d 00:00:00');
    } catch (Exception $e) {
        // Silently ignore invalid date format
        error_log("Invalid date_from format: $dateFrom");
    }
}

if (!empty($dateTo)) {
    try {
        $toDate = new DateTime($dateTo);
        $where[] = "ts <= :date_to";
        $params[':date_to'] = $toDate->format('Y-m-d 23:59:59');
    } catch (Exception $e) {
        // Silently ignore invalid date format
        error_log("Invalid date_to format: $dateTo");
    }
}

$whereClause = !empty($where) ? 'WHERE ' . implode(' AND ', $where) : '';

// Get total count
$countSql = "SELECT COUNT(*) as total FROM alerts $whereClause";
$countStmt = $pdo->prepare($countSql);
$countStmt->execute($params);
$totalRecords = $countStmt->fetch()['total'];
$totalPages = ceil($totalRecords / $perPage);

// Get alerts
$sql = "SELECT * FROM alerts $whereClause ORDER BY ts DESC LIMIT :limit OFFSET :offset";
$stmt = $pdo->prepare($sql);
foreach ($params as $key => $value) {
    $stmt->bindValue($key, $value);
}
$stmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
$stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
$stmt->execute();
$alerts = $stmt->fetchAll();

// Get statistics
$statsSql = "SELECT 
    COUNT(*) as total,
    SUM(CASE WHEN priority IN ('Critical', 'Emergency', 'Alert') THEN 1 ELSE 0 END) as critical,
    SUM(CASE WHEN priority IN ('Error', 'Warning') THEN 1 ELSE 0 END) as warnings,
    SUM(CASE WHEN ts >= DATE_SUB(NOW(), INTERVAL 24 HOUR) THEN 1 ELSE 0 END) as last_24h
FROM alerts";
$statsStmt = $pdo->query($statsSql);
$stats = $statsStmt->fetch();
?>
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Hawk Eye - Security Dashboard</title>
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
                        <img src="assets/images/hawk-eye-logo.png" alt="Hawk Eye Logo" style="height: 105px; width: auto; display: block;">
                    </div>
                    <div>
                        <h1 class="text-2xl font-bold text-white tracking-tight">Hawk-Eye</h1>
                        <p class="text-secondary text-sm">Security Alert Dashboard</p>
                    </div>
                </div>
                
                <div class="flex items-center space-x-4">
                    <div class="text-right">
                        <div class="text-sm text-secondary">Last Updated</div>
                        <div class="text-white font-medium" id="lastUpdate"><?= date('H:i:s') ?></div>
                    </div>
                    <button onclick="location.href='/hawk-eye/public/firewall.php'" class="px-4 py-2 bg-secondary/20 hover:bg-secondary/30 border border-secondary/30 rounded-lg transition-all duration-300 hover-scale text-secondary font-medium">
                        <svg class="w-5 h-5 inline-block mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/>
                        </svg>
                        Firewall Dashboard
                    </button>
                    <button onclick="location.reload()" class="ml-3 px-4 py-2 bg-secondary/20 hover:bg-secondary/30 border border-secondary/30 rounded-lg transition-all duration-300 hover-scale text-secondary font-medium">
                        <svg class="w-5 h-5 inline-block mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"/>
                        </svg>
                        Refresh
                    </button>
                </div>
            </div>
        </div>
    </header>

    <!-- Statistics Cards -->
    <section class="container mx-auto px-6 py-8">
        <div class="grid grid-cols-1 md:grid-cols-4 gap-6">
            <!-- Total Alerts -->
            <div class="stat-card bg-gradient-to-br from-primary/40 to-primary/20 border border-secondary/20 rounded-xl p-6 hover-lift">
                <div class="flex items-center justify-between">
                    <div>
                        <p class="text-secondary text-sm uppercase tracking-wide mb-1">Total Alerts</p>
                        <p class="text-3xl font-bold text-white counter" data-target="<?= $stats['total'] ?>">0</p>
                    </div>
                    <div class="w-14 h-14 bg-secondary/20 rounded-lg flex items-center justify-center">
                        <svg class="w-8 h-8 text-secondary" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"/>
                        </svg>
                    </div>
                </div>
            </div>

            <!-- Critical Alerts -->
            <div class="stat-card bg-gradient-to-br from-red-900/40 to-red-800/20 border border-red-500/30 rounded-xl p-6 hover-lift">
                <div class="flex items-center justify-between">
                    <div>
                        <p class="text-red-200 text-sm uppercase tracking-wide mb-1">Critical</p>
                        <p class="text-3xl font-bold text-white counter" data-target="<?= $stats['critical'] ?>">0</p>
                    </div>
                    <div class="w-14 h-14 bg-red-500/20 rounded-lg flex items-center justify-center pulse-danger">
                        <svg class="w-8 h-8 text-red-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>
                        </svg>
                    </div>
                </div>
            </div>

            <!-- Warnings -->
            <div class="stat-card bg-gradient-to-br from-yellow-900/40 to-yellow-800/20 border border-yellow-500/30 rounded-xl p-6 hover-lift">
                <div class="flex items-center justify-between">
                    <div>
                        <p class="text-yellow-200 text-sm uppercase tracking-wide mb-1">Warnings</p>
                        <p class="text-3xl font-bold text-white counter" data-target="<?= $stats['warnings'] ?>">0</p>
                    </div>
                    <div class="w-14 h-14 bg-yellow-500/20 rounded-lg flex items-center justify-center">
                        <svg class="w-8 h-8 text-yellow-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9"/>
                        </svg>
                    </div>
                </div>
            </div>

            <!-- Last 24h -->
            <div class="stat-card bg-gradient-to-br from-blue-900/40 to-blue-800/20 border border-blue-500/30 rounded-xl p-6 hover-lift">
                <div class="flex items-center justify-between">
                    <div>
                        <p class="text-blue-200 text-sm uppercase tracking-wide mb-1">Last 24 Hours</p>
                        <p class="text-3xl font-bold text-white counter" data-target="<?= $stats['last_24h'] ?>">0</p>
                    </div>
                    <div class="w-14 h-14 bg-blue-500/20 rounded-lg flex items-center justify-center">
                        <svg class="w-8 h-8 text-blue-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"/>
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
                    <!-- Search -->
                    <div class="lg:col-span-2">
                        <label class="block text-secondary text-sm font-medium mb-2">Search</label>
                        <input type="text" name="search" value="<?= e($searchQuery) ?>" 
                               placeholder="Rule, command, file..." 
                               class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                    </div>

                    <!-- Priority Filter -->
                    <div>
                        <label class="block text-secondary text-sm font-medium mb-2">Priority</label>
                        <select name="priority" class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                            <option value="">All Priorities</option>
                            <option value="Critical" <?= $priorityFilter === 'Critical' ? 'selected' : '' ?>>Critical</option>
                            <option value="Error" <?= $priorityFilter === 'Error' ? 'selected' : '' ?>>Error</option>
                            <option value="Warning" <?= $priorityFilter === 'Warning' ? 'selected' : '' ?>>Warning</option>
                            <option value="Notice" <?= $priorityFilter === 'Notice' ? 'selected' : '' ?>>Notice</option>
                        </select>
                    </div>

                    <!-- Container Filter -->
                    <div>
                        <label class="block text-secondary text-sm font-medium mb-2">Container</label>
                        <input type="text" name="container" value="<?= e($containerFilter) ?>" 
                               placeholder="Container name" 
                               class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                    </div>

                    <!-- Date From -->
                    <div>
                        <label class="block text-secondary text-sm font-medium mb-2">From Date</label>
                        <input type="date" name="date_from" value="<?= e($dateFrom) ?>" 
                               class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                    </div>
                </div>

                <div class="flex items-center justify-between">
                    <div class="flex-1 max-w-xs">
                        <label class="block text-secondary text-sm font-medium mb-2">To Date</label>
                        <input type="date" name="date_to" value="<?= e($dateTo) ?>" 
                               class="w-full px-4 py-2.5 bg-black/50 border border-secondary/30 rounded-lg text-white focus:outline-none focus:border-secondary focus:ring-1 focus:ring-secondary transition-all duration-300">
                    </div>

                    <div class="flex space-x-3 mt-7">
                        <button type="submit" class="px-6 py-2.5 bg-secondary hover:bg-secondary/80 text-primary font-semibold rounded-lg transition-all duration-300 hover-scale shadow-lg shadow-secondary/20">
                            Apply Filters
                        </button>
                        <a href="index.php" class="px-6 py-2.5 bg-black/50 hover:bg-black border border-secondary/30 text-secondary font-semibold rounded-lg transition-all duration-300 hover-scale">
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
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Priority</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Rule</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Container</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">User</th>
                            <th class="px-6 py-4 text-left text-xs font-bold text-secondary uppercase tracking-wider">Command</th>
                            <th class="px-6 py-4 text-center text-xs font-bold text-secondary uppercase tracking-wider">Actions</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-secondary/10">
                        <?php if (empty($alerts)): ?>
                            <tr>
                                <td colspan="7" class="px-6 py-12 text-center text-gray-400">
                                    <svg class="w-16 h-16 mx-auto mb-4 text-secondary/30" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M20 13V6a2 2 0 00-2-2H6a2 2 0 00-2 2v7m16 0v5a2 2 0 01-2 2H6a2 2 0 01-2-2v-5m16 0h-2.586a1 1 0 00-.707.293l-2.414 2.414a1 1 0 01-.707.293h-3.172a1 1 0 01-.707-.293l-2.414-2.414A1 1 0 006.586 13H4"/>
                                    </svg>
                                    <p class="text-lg">No alerts found</p>
                                    <p class="text-sm text-gray-500 mt-2">Try adjusting your filters</p>
                                </td>
                            </tr>
                        <?php else: ?>
                            <?php foreach ($alerts as $alert): ?>
                                <tr class="alert-row hover:bg-primary/20 transition-all duration-200">
                                    <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-300">
                                        <?= date('Y-m-d H:i:s', strtotime($alert['ts'])) ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap">
                                        <span class="px-3 py-1 inline-flex text-xs leading-5 font-semibold rounded-full <?= getPriorityColor($alert['priority']) ?> hover-scale-sm">
                                            <?= e($alert['priority']) ?>
                                        </span>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-white font-medium max-w-xs truncate" title="<?= e($alert['rule']) ?>">
                                        <?= e($alert['rule']) ?>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-gray-300 max-w-xs truncate" title="<?= e($alert['container']) ?>">
                                        <?= $alert['container'] ? e($alert['container']) : '<span class="text-gray-600">—</span>' ?>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-gray-300">
                                        <?= $alert['user'] ? e($alert['user']) : '<span class="text-gray-600">—</span>' ?>
                                    </td>
                                    <td class="px-6 py-4 text-sm text-gray-400 max-w-md truncate font-mono" title="<?= e($alert['cmdline']) ?>">
                                        <?= $alert['cmdline'] ? e($alert['cmdline']) : '<span class="text-gray-600">—</span>' ?>
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap text-center">
                                        <button onclick="viewAlert(<?= $alert['id'] ?>)" class="text-secondary hover:text-white transition-colors duration-200 hover-scale-sm" title="View Details">
                                            <svg class="w-5 h-5 inline-block" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/>
                                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/>
                                            </svg>
                                        </button>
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

    <!-- Alert Detail Modal -->
    <div id="alertModal" class="hidden fixed inset-0 z-50 overflow-y-auto">
        <div class="flex items-center justify-center min-h-screen px-4 pt-4 pb-20 text-center sm:p-0">
            <div class="fixed inset-0 transition-opacity bg-black bg-opacity-75 backdrop-blur-sm" onclick="closeModal()"></div>
            
            <div class="modal-content inline-block align-bottom bg-gradient-to-br from-primary/90 to-black border-2 border-secondary/30 rounded-2xl text-left overflow-hidden shadow-2xl transform transition-all sm:my-8 sm:align-middle sm:max-w-3xl sm:w-full">
                <div class="bg-gradient-to-r from-primary to-primary/80 px-6 py-4 border-b border-secondary/30">
                    <div class="flex items-center justify-between">
                        <h3 class="text-xl font-bold text-white">Alert Details</h3>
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
            </div>
        </div>
    </div>

    <script src="assets/js/dashboard.js"></script>
</body>
</html>
