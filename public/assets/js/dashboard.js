/**
 * Hawk Eye Dashboard - JavaScript
 * Handles interactions, modal, auto-refresh, and animations
 */

// Counter Animation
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
    const timeString = now.toLocaleTimeString('en-US', { hour12: false });
    const timestampElement = document.getElementById('lastUpdate');
    if (timestampElement) {
        timestampElement.textContent = timeString;
    }
}

/**
 * View alert details in modal
 */
async function viewAlert(alertId) {
    const modal = document.getElementById('alertModal');
    const modalContent = document.getElementById('modalContent');
    
    // Show modal with loading state
    modal.classList.remove('hidden');
    modalContent.innerHTML = `
        <div class="flex items-center justify-center py-12">
            <div class="spinner w-12 h-12 border-4 border-secondary/30 border-t-secondary rounded-full"></div>
        </div>
    `;
    
    try {
        // Fetch the alert details
        const response = await fetch(`/api/alert-details.php?id=${alertId}`);
        
        // Check if response is ok before trying to parse JSON
        if (!response.ok) {
            const errorText = await response.text();
            let errorMessage = `Server error: ${response.status}`;
            
            // Try to extract error from JSON response if possible
            try {
                const errorData = JSON.parse(errorText);
                errorMessage = errorData.error || errorMessage;
            } catch (parseError) {
                // If response is not JSON, use a generic message
                console.error('Non-JSON error response:', errorText);
            }
            
            throw new Error(errorMessage);
        }
        
        // Try to parse the JSON response
        let data;
        try {
            data = await response.json();
        } catch (jsonError) {
            console.error('Invalid JSON response:', jsonError);
            throw new Error('Invalid response format from server');
        }
        
        // Check for API error in the JSON response
        if (data.error) {
            throw new Error(data.error);
        }
        
        // Display the alert details
        displayAlertDetails(data);
    } catch (error) {
        // Show user-friendly error message
        modalContent.innerHTML = `
            <div class="text-center py-12">
                <svg class="w-16 h-16 mx-auto mb-4 text-red-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/>
                </svg>
                <p class="text-red-400 text-lg font-semibold">Error Loading Alert</p>
                <p class="text-gray-400 mt-2">${escapeHtml(error.message)}</p>
                <button onclick="closeModal()" class="mt-4 px-6 py-2 bg-secondary hover:bg-secondary/80 text-primary font-bold rounded-lg transition-all duration-300 hover-scale-sm">
                    Close
                </button>
            </div>
        `;
        console.error('Alert details error:', error);
    }
}

/**
 * Display alert details in modal
 */
function displayAlertDetails(alert) {
    const modalContent = document.getElementById('modalContent');
    const priorityColor = getPriorityColorClass(alert.priority);
    
    let rawJson = '';
    
    // Check if raw_json exists and is a string
    if (alert.raw_json) {
        if (typeof alert.raw_json === 'string') {
            // Try to parse if it seems to be JSON
            if (alert.raw_json.trim().startsWith('{') || alert.raw_json.trim().startsWith('[')) {
                try {
                    const jsonObj = JSON.parse(alert.raw_json);
                    // Pretty print the JSON
                    rawJson = JSON.stringify(jsonObj, null, 2);
                } catch (e) {
                    // If parsing fails, use as plain text
                    console.log('JSON parse error:', e);
                    rawJson = alert.raw_json;
                }
            } else {
                // Not JSON format, use as is
                rawJson = alert.raw_json;
            }
        } else if (typeof alert.raw_json === 'object') {
            // Already an object, stringify it
            rawJson = JSON.stringify(alert.raw_json, null, 2);
        } else {
            // Convert to string
            rawJson = String(alert.raw_json);
        }
    }
    
    modalContent.innerHTML = `
        <div class="space-y-6">
            <!-- Priority Badge -->
            <div class="flex items-center space-x-4">
                <span class="px-4 py-2 ${priorityColor} rounded-lg font-bold text-lg">
                    ${escapeHtml(alert.priority)}
                </span>
                <span class="text-sm text-gray-400">${escapeHtml(alert.ts)}</span>
            </div>
            
            <!-- Rule -->
            <div>
                <label class="block text-secondary text-sm font-bold mb-2 uppercase tracking-wide">Rule</label>
                <p class="text-white text-lg font-medium bg-black/50 rounded-lg p-4 border border-secondary/20">
                    ${escapeHtml(alert.rule)}
                </p>
            </div>
            
            <!-- Container & User -->
            <div class="grid grid-cols-2 gap-4">
                <div>
                    <label class="block text-secondary text-sm font-bold mb-2 uppercase tracking-wide">Container</label>
                    <p class="text-white bg-black/50 rounded-lg p-3 border border-secondary/20">
                        ${alert.container ? escapeHtml(alert.container) : '<span class="text-gray-600">—</span>'}
                    </p>
                </div>
                <div>
                    <label class="block text-secondary text-sm font-bold mb-2 uppercase tracking-wide">User</label>
                    <p class="text-white bg-black/50 rounded-lg p-3 border border-secondary/20">
                        ${alert.user ? escapeHtml(alert.user) : '<span class="text-gray-600">—</span>'}
                    </p>
                </div>
            </div>
            
            <!-- File -->
            ${alert.file ? `
                <div>
                    <label class="block text-secondary text-sm font-bold mb-2 uppercase tracking-wide">File</label>
                    <p class="text-white font-mono text-sm bg-black/50 rounded-lg p-3 border border-secondary/20 break-all">
                        ${escapeHtml(alert.file)}
                    </p>
                </div>
            ` : ''}
            
            <!-- Command Line -->
            ${alert.cmdline ? `
                <div>
                    <label class="block text-secondary text-sm font-bold mb-2 uppercase tracking-wide">Command Line</label>
                    <pre class="text-white font-mono text-sm bg-black/50 rounded-lg p-4 border border-secondary/20 overflow-x-auto">${escapeHtml(alert.cmdline)}</pre>
                </div>
            ` : ''}
            
            <!-- Raw JSON -->
            <div>
                <label class="block text-secondary text-sm font-bold mb-2 uppercase tracking-wide">Raw JSON Payload</label>
                <pre class="text-gray-300 font-mono text-xs bg-black/70 rounded-lg p-4 border border-secondary/20 overflow-x-auto max-h-96">${escapeHtml(rawJson)}</pre>
            </div>
            
            <!-- Actions -->
            <div class="flex justify-end space-x-3 pt-4 border-t border-secondary/20">
                <button onclick="copyToClipboard('${escapeHtml(rawJson).replace(/'/g, "\\'")}', this)" 
                        class="px-4 py-2 bg-secondary/20 hover:bg-secondary/30 border border-secondary/30 rounded-lg text-secondary font-medium transition-all duration-300 hover-scale-sm">
                    <svg class="w-4 h-4 inline-block mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                    </svg>
                    Copy JSON
                </button>
                <button onclick="closeModal()" 
                        class="px-6 py-2 bg-secondary hover:bg-secondary/80 text-primary font-bold rounded-lg transition-all duration-300 hover-scale-sm">
                    Close
                </button>
            </div>
        </div>
    `;
}

/**
 * Close modal
 */
function closeModal() {
    const modal = document.getElementById('alertModal');
    modal.classList.add('hidden');
}

/**
 * Copy text to clipboard
 */
async function copyToClipboard(text, button) {
    try {
        await navigator.clipboard.writeText(text);
        const originalText = button.innerHTML;
        button.innerHTML = `
            <svg class="w-4 h-4 inline-block mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/>
            </svg>
            Copied!
        `;
        button.classList.add('bg-green-600', 'border-green-500');
        
        setTimeout(() => {
            button.innerHTML = originalText;
            button.classList.remove('bg-green-600', 'border-green-500');
        }, 2000);
    } catch (err) {
        console.error('Failed to copy:', err);
    }
}

/**
 * Get priority color class
 */
function getPriorityColorClass(priority) {
    const colors = {
        'Emergency': 'bg-red-900 text-red-100',
        'Alert': 'bg-red-800 text-red-100',
        'Critical': 'bg-red-700 text-white',
        'Error': 'bg-orange-600 text-white',
        'Warning': 'bg-yellow-600 text-white',
        'Notice': 'bg-blue-600 text-white',
        'Informational': 'bg-gray-600 text-white',
        'Debug': 'bg-gray-500 text-white'
    };
    return colors[priority] || 'bg-gray-600 text-white';
}

/**
 * Escape HTML to prevent XSS
 */
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

/**
 * Auto-refresh functionality
 */
let autoRefreshInterval = null;

function enableAutoRefresh(seconds = 30) {
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
    }
    
    autoRefreshInterval = setInterval(() => {
        location.reload();
    }, seconds * 1000);
}

// Optional: Enable auto-refresh (uncomment to activate)
// enableAutoRefresh(30); // Refresh every 30 seconds

/**
 * Keyboard shortcuts
 */
document.addEventListener('keydown', function(e) {
    // ESC to close modal
    if (e.key === 'Escape') {
        closeModal();
    }
    
    // R to refresh
    if (e.key === 'r' && !e.ctrlKey && !e.metaKey) {
        const activeElement = document.activeElement;
        if (activeElement.tagName !== 'INPUT' && activeElement.tagName !== 'SELECT') {
            location.reload();
        }
    }
});

/**
 * Close modal when clicking outside
 */
document.getElementById('alertModal')?.addEventListener('click', function(e) {
    if (e.target === this) {
        closeModal();
    }
});
