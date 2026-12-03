<?php
session_start();

// Ensure only authenticated users can access the data feed
if (!isset($_SESSION['logged_in'])) {
    http_response_code(403);
    exit(json_encode(["error" => "Unauthorized"]));
}

header('Content-Type: application/json');

// Connect to MySQL
$conn = new mysqli("localhost", "root", "", "iot_compliance");

if ($conn->connect_error) {
    http_response_code(500);
    exit(json_encode(["error" => "Database connection failed"]));
}

// 1. Get Live Statistics & NHS Score
$stats_query = "
    SELECT 
        COUNT(DISTINCT d.mac_address) as total,
        SUM(CASE WHEN a.mac_address IS NOT NULL THEN 1 ELSE 0 END) as authorized,
        SUM(CASE WHEN a.mac_address IS NULL THEN 1 ELSE 0 END) as shadow,
        ROUND(AVG(r.nhs_score), 1) as avg_nhs
    FROM detected_devices d
    LEFT JOIN authorized_devices a ON d.mac_address = a.mac_address
    LEFT JOIN risk_logs r ON r.id = (
        SELECT MAX(r2.id) FROM risk_logs r2 WHERE r2.device_mac = d.mac_address
    )
";
$stats_result = $conn->query($stats_query);
$stats = $stats_result ? $stats_result->fetch_assoc() : [];

// 2. Get Unresolved Security Alerts
$alerts_query = "
    SELECT * FROM alerts 
    WHERE is_resolved = FALSE 
    ORDER BY FIELD(severity, 'Critical', 'Warning', 'Info'), created_at DESC 
    LIMIT 10
";
$alerts_result = $conn->query($alerts_query);
$alerts = [];
if ($alerts_result) {
    while ($row = $alerts_result->fetch_assoc()) {
        $alerts[] = $row;
    }
}

// 3. Get Detected Network Devices
$devices_query = "
    SELECT 
        d.mac_address,
        d.ip_address,
        d.ssid,
        d.signal_strength,
        CASE 
            WHEN a.mac_address IS NOT NULL THEN 'Authorized'
            ELSE COALESCE(d.status, 'Shadow IoT')
        END as status,
        d.last_seen,
        d.detection_count,
        d.open_ports,
        a.device_name,
        a.device_type,
        COALESCE(r.nhs_score, 0) as nhs_score,
        COALESCE(r.risk_level, 'Unknown') as risk_level
    FROM detected_devices d
    LEFT JOIN authorized_devices a ON d.mac_address = a.mac_address
    LEFT JOIN risk_logs r ON r.id = (
        SELECT MAX(r2.id) FROM risk_logs r2 WHERE r2.device_mac = d.mac_address
    )
    ORDER BY d.last_seen DESC
    LIMIT 50
";
$devices_result = $conn->query($devices_query);
$devices = [];
if ($devices_result) {
    while ($row = $devices_result->fetch_assoc()) {
        $devices[] = $row;
    }
}

$conn->close();

// Return structured JSON response for index.php JavaScript poller
echo json_encode([
    "stats" => [
        "total" => (int)($stats['total'] ?? 0),
        "authorized" => (int)($stats['authorized'] ?? 0),
        "shadow" => (int)($stats['shadow'] ?? 0),
        "avg_nhs" => round($stats['avg_nhs'] ?? 0)
    ],
    "alerts" => $alerts,
    "devices" => $devices
]);