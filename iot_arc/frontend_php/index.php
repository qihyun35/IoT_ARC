<?php
session_start();

if (!isset($_SESSION['logged_in'])) {
    header("Location: login.php");
    exit();
}

$conn = new mysqli("localhost", "root", "", "iot_compliance");

if ($conn->connect_error) {
    die("Database connection failed: " . $conn->connect_error);
}

// Get statistics from db
$stats_query = "
    SELECT 
      
        COUNT(DISTINCT d.mac_address) as total,                                            /*total number of devices*/
        SUM(CASE WHEN a.mac_address IS NOT NULL THEN 1 ELSE 0 END) as authorized,         /*devices in whitelist*/
        SUM(CASE WHEN a.mac_address IS NULL THEN 1 ELSE 0 END) as shadow,                /*shadow iot devices*/
        ROUND(AVG(r.nhs_score), 1) as avg_nhs           
    FROM detected_devices d
    LEFT JOIN authorized_devices a ON d.mac_address = a.mac_address
    LEFT JOIN risk_logs r ON r.id = (
        SELECT MAX(r2.id) FROM risk_logs r2 WHERE r2.device_mac = d.mac_address
    )
          WHERE d.last_seen > NOW() - INTERVAL 5 MINUTE         /*dashboard shows devices observed within the last 5mins (to show current states)*/
"; 
$stats_result = $conn->query($stats_query);      // send the query to db
$stats = $stats_result->fetch_assoc();          // take results from db, send back here

// Get unresolved alerts
$alerts_query = "
    SELECT a.*, d.last_seen FROM alerts a                                    /* get all columns from the alerts table*/
    JOIN detected_devices d ON d.mac_address = a.device_mac     /* match each alert to its device by MAC address */
    WHERE a.is_resolved = FALSE                                 /* only show alerts that are still open*/
      AND d.last_seen > NOW() - INTERVAL 5 MINUTE
    ORDER BY FIELD(a.severity, 'Critical', 'Warning', 'Info'), d.last_seen DESC
    LIMIT 10
";
$alerts_result = $conn->query($alerts_query);   //send to db    

// Get all detected devices with correct status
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
        COALESCE(r.nhs_score, 0) as nhs_score,                   /*shows 0 if null*/
        COALESCE(r.risk_level, 'Unknown') as risk_level          /*shows unknown if null*/
    FROM detected_devices d
    LEFT JOIN authorized_devices a ON d.mac_address = a.mac_address
    LEFT JOIN risk_logs r ON r.id = (
        SELECT MAX(r2.id) FROM risk_logs r2 WHERE r2.device_mac = d.mac_address
    )
        WHERE d.last_seen > NOW() - INTERVAL 5 MINUTE
    ORDER BY d.last_seen DESC
    LIMIT 50
";
$devices_result = $conn->query($devices_query);
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>IoT Compliance Framework | Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <link rel="stylesheet" href="style.css">
</head>

<body class="page-index">
    <div class="container">
        <div class="header">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <h1>IoT Compliance Framework</h1>
                    <p>NIST SP 800-100 Aligned | Network Health Score (NHS)</p>
                </div>
                <div>
                    <span style="background: #667eea; color: white; padding: 5px 12px; border-radius: 20px; font-size: 12px; margin-right: 10px;">
                        User: <?= htmlspecialchars($_SESSION['username']) ?>
                    </span>
                    <a href="logout.php" style="background: #f44336; color: white; text-decoration: none; padding: 5px 15px; border-radius: 5px; font-size: 12px;">Logout</a>
                </div>
            </div>
        </div>

        <div class="nav-buttons">
            <a href="index.php" class="nav-btn">Dashboard</a>
            <a href="whitelist.php" class="nav-btn">Whitelist</a>
            <a href="reports.php" class="nav-btn">Reports</a>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <h3>Total Devices</h3>
                <div class="stat-number" style="color: #667eea;"><?= $stats['total'] ?? 0 ?></div>
            </div>
            <div class="stat-card">
                <h3>Authorized</h3>
                <div class="stat-number" style="color: #4CAF50;"><?= $stats['authorized'] ?? 0 ?></div>
            </div>
            <div class="stat-card">
                <h3>Shadow IoT</h3>
                <div class="stat-number" style="color: #ff9800;"><?= $stats['shadow'] ?? 0 ?></div>
            </div>
            <div class="stat-card">
                <h3>Avg NHS</h3>
                <div class="stat-number" style="color: #667eea;"><?= round($stats['avg_nhs'] ?? 0) ?>%</div>
            </div>
        </div>

        <div class="gauge-container">
            <h2>Network Health Score (NHS)</h2>
                        <div class="gauge-wrapper">
                <canvas id="nhsGauge" width="320" height="200"></canvas>
                <div class="nhs-value" id="nhsValue"><?= round($stats['avg_nhs'] ?? 0) ?><span style="font-size:22px">%</span></div>
                <div class="nhs-label" id="nhsLabel">
                    <?php
                    $n = round($stats['avg_nhs'] ?? 0);
                    echo $n >= 80 ? 'Low Risk' : ($n >= 60 ? 'Moderate' : ($n >= 40 ? 'High Risk' : 'Critical'));
                    ?>
                </div>
            </div>
            <div class="gauge-scale"><span>0</span><span>50</span><span>100</span></div>
            <p style="color: #7d93b2; margin-top: 14px; font-size: 14px;">
                NHS measures overall network compliance (Higher is Better)
            </p>
        </div>

        <?php if ($alerts_result && $alerts_result->num_rows > 0): ?>
        <div class="alerts-section">
            <h2>Security Alerts</h2>
            <?php while($alert = $alerts_result->fetch_assoc()): ?>
            <div class="alert alert-<?= $alert['severity'] ?>">
                <strong><?= $alert['alert_type'] ?></strong><br>
                <?= htmlspecialchars($alert['message']) ?><br>
                <small><?= $alert['last_seen'] ?></small>
            </div>
            <?php endwhile; ?>
        </div>
        <?php endif; ?>

        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
            <h2>Detected Network Devices</h2>
            <button class="refresh-btn" onclick="location.reload()">Refresh Data</button>
        </div>

        <div class="devices-table">
            <table>
                <thead>
                    <tr>
                        <th>MAC Address</th>
                        <th>IP Address</th>
                        <th>SSID</th>
                        <th>Signal</th>
                        <th>Device Name</th>
                        <th>Open Ports</th>
                        <th>Status</th>
                        <th>NHS</th>
                        <th>Risk Level</th>
                        <th>Last Seen</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if ($devices_result && $devices_result->num_rows > 0): ?>
                        <?php while($device = $devices_result->fetch_assoc()): ?>
                            <tr>
                                <td><code><?= htmlspecialchars($device['mac_address']) ?></code></td>
                                <td><?= htmlspecialchars($device['ip_address'] ?? 'N/A') ?></td>
                                <td><?= htmlspecialchars($device['ssid'] ?? 'N/A') ?></td>
                                <td><?= $device['signal_strength'] === null ? 'N/A' : $device['signal_strength'] . ' dBm' ?></td>
                                <td><?= htmlspecialchars($device['device_name'] ?? 'Unknown') ?></td>
                                <td><?= htmlspecialchars($device['open_ports'] ?: '-') ?></td>
                                <td class="status-<?= $device['status'] ?>">
                                    <?= $device['status'] ?>
                                </td>
                                <td><?= $device['nhs_score'] ?>%</td>
                                <td class="risk-<?= strtok($device['risk_level'], ' ') ?>">
                                    <?= $device['risk_level'] ?>
                                    <?php if ($device['risk_level'] == 'High Risk' || $device['risk_level'] == 'Critical Risk'): ?>
                                        <span class="badge badge-high">Critical</span>
                                    <?php elseif ($device['risk_level'] == 'Moderate Risk'): ?>
                                        <span class="badge badge-medium">Warning</span>
                                    <?php endif; ?>
                                </td>
                                <td><?= date('H:i:s', strtotime($device['last_seen'])) ?></td>
                            </tr>
                        <?php endwhile; ?>
                    <?php else: ?>
                        <tr>
                            <td colspan="10" style="text-align: center; padding: 40px;">
                                No devices detected yet. Make sure your ESP32 is running and sending data to the Python backend.
                            </td>
                        </tr>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>

        <div class="footer">
            <p>IoT Compliance Framework | NIST SP 800-100 Aligned </p>
        </div>
    </div>

    <script>
        const nhsValue = <?= round($stats['avg_nhs'] ?? 0) ?>;
        const gaugeColor = nhsValue >= 80 ? '#16a34a'
                         : nhsValue >= 60 ? '#d97706'
                         : nhsValue >= 40 ? '#dc2626' : '#9333ea';

        new Chart(document.getElementById('nhsGauge'), {
            type: 'doughnut',
            data: {
                datasets: [{
                    data: [nhsValue, 100 - nhsValue],
                    backgroundColor: [gaugeColor, '#1b3454'],
                    borderWidth: 0,
                    circumference: 180,
                    rotation: 270,
                    borderRadius: [6, 0]
                }]
            },
            options: {
                cutout: '78%',
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    tooltip: { enabled: false },
                    legend: { display: false }
                }
            }
        });

        document.getElementById('nhsValue').style.color = gaugeColor;
        document.getElementById('nhsLabel').style.color = gaugeColor;

        setInterval(function () {
            location.reload();
        }, 10000);
    </script>
</body>
</html>

<?php $conn->close(); ?>
