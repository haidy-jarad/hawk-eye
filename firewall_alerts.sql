-- Hawk Eye Firewall Alerts Table
-- This table stores UFW firewall alerts and actions

CREATE TABLE IF NOT EXISTS `firewall_alerts` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `timestamp` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `action` enum('ALLOW', 'DENY', 'LIMIT', 'REMOVE') NOT NULL,
  `ip` varchar(45) NOT NULL, -- IPv4/IPv6 address
  `port` varchar(10) DEFAULT NULL, -- Port or port range
  `protocol` varchar(10) DEFAULT NULL, -- tcp, udp, etc.
  `rule` varchar(255) DEFAULT NULL, -- Rule description
  `severity` enum('Critical', 'Error', 'Warning', 'Notice', 'Informational', 'Debug') NOT NULL DEFAULT 'Informational',
  `status` enum('Active', 'Inactive', 'Expired') NOT NULL DEFAULT 'Active',
  `source` enum('Falco', 'Manual', 'Agent') NOT NULL DEFAULT 'Agent',
  `raw_data` text, -- JSON data containing complete alert information
  PRIMARY KEY (`id`),
  KEY `idx_timestamp` (`timestamp`),
  KEY `idx_action` (`action`),
  KEY `idx_ip` (`ip`),
  KEY `idx_port` (`port`),
  KEY `idx_protocol` (`protocol`),
  KEY `idx_severity` (`severity`),
  KEY `idx_status` (`status`),
  KEY `idx_source` (`source`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Insert sample data
INSERT INTO `firewall_alerts` (`timestamp`, `action`, `ip`, `port`, `protocol`, `rule`, `severity`, `status`, `source`, `raw_data`)
VALUES
  (NOW() - INTERVAL 1 HOUR, 'ALLOW', '192.168.1.100', '22', 'tcp', 'Allow SSH access', 'Notice', 'Active', 'Manual', '{"user":"admin","reason":"SSH access for developers"}'),
  (NOW() - INTERVAL 2 HOUR, 'DENY', '10.0.0.5', '3306', 'tcp', 'Block unauthorized database access', 'Warning', 'Active', 'Agent', '{"attempts":3,"user":null}'),
  (NOW() - INTERVAL 3 HOUR, 'DENY', '172.16.0.10', '80', 'tcp', 'Block web access', 'Error', 'Active', 'Falco', '{"container":"web-app","process":"nginx"}'),
  (NOW() - INTERVAL 4 HOUR, 'ALLOW', '192.168.1.50', '443', 'tcp', 'Allow HTTPS access', 'Informational', 'Active', 'Manual', '{"user":"admin","reason":"HTTPS for web services"}'),
  (NOW() - INTERVAL 5 HOUR, 'DENY', '203.0.113.10', '53', 'udp', 'Block external DNS', 'Critical', 'Active', 'Agent', '{"attempts":10,"reason":"Suspicious DNS queries"}'),
  (NOW() - INTERVAL 6 HOUR, 'REMOVE', '192.168.1.200', '5432', 'tcp', 'Remove PostgreSQL rule', 'Notice', 'Inactive', 'Manual', '{"user":"admin","reason":"No longer needed"}'),
  (NOW() - INTERVAL 7 HOUR, 'LIMIT', '192.168.1.150', '25', 'tcp', 'Rate limit SMTP', 'Warning', 'Active', 'Agent', '{"rate":"5/minute","reason":"Prevent spam"}'),
  (NOW() - INTERVAL 8 HOUR, 'DENY', '10.0.0.100', '21', 'tcp', 'Block FTP access', 'Warning', 'Active', 'Falco', '{"container":"storage","process":"vsftpd"}'),
  (NOW() - INTERVAL 9 HOUR, 'ALLOW', '172.16.0.5', '8080', 'tcp', 'Allow API server', 'Informational', 'Active', 'Manual', '{"user":"admin","reason":"Internal API access"}'),
  (NOW() - INTERVAL 10 HOUR, 'DENY', '192.168.1.75', '23', 'tcp', 'Block Telnet', 'Error', 'Active', 'Agent', '{"attempts":5,"reason":"Insecure protocol"}');
