<?php
session_start();
// ============================================
// IoT COMPLIANCE FRAMEWORK - REPORTS
// ============================================

if (!isset($_SESSION['logged_in'])) {
    header("Location: login.php");
    exit();
}

$conn = new mysqli("localhost", "root", "", "iot_compliance");

if ($conn->connect_error) {
    die("Database connection failed: " . $conn->connect_error);
}

// Get scan logs history
$scan_logs = $conn->query("
    SELECT * FROM scan_logs 
    ORDER BY created_at DESC 
    LIMIT 20
");

// Get top risky devices
$risky_devices = $conn->query("
    SELECT 
        d.mac_address,
        d.ssid,
        d.status,
        r.nhs_score,
        r.risk_level,
        r.remarks,
        (SELECT GROUP_CONCAT(a.message SEPARATOR '\n')
         FROM alerts a
         WHERE a.device_mac = d.mac_address AND a.is_resolved = FALSE) AS alert_remarks,
        d.last_seen
    FROM detected_devices d
    JOIN risk_logs r ON d.mac_address = r.device_mac
    WHERE r.id = (
        SELECT MAX(r2.id)
        FROM risk_logs r2
        WHERE r2.device_mac = d.mac_address
    )
    AND r.nhs_score < 60
    AND d.last_seen > NOW() - INTERVAL 5 MINUTE
    ORDER BY r.nhs_score ASC
    LIMIT 10
");

// Get compliance summary
$compliance = $conn->query("
    SELECT 
        COUNT(DISTINCT mac_address) as total,
        SUM(CASE WHEN status = 'Authorized' THEN 1 ELSE 0 END) as compliant,
        SUM(CASE WHEN status = 'Shadow IoT' THEN 1 ELSE 0 END) as non_compliant,
        ROUND(SUM(CASE WHEN status = 'Authorized' THEN 1 ELSE 0 END) * 100.0 / COUNT(DISTINCT mac_address), 1) as compliance_rate
    FROM detected_devices
        WHERE last_seen > NOW() - INTERVAL 5 MINUTE
");
$compliance_data = $compliance->fetch_assoc();
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Reports | IoT Compliance Framework</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <link rel="stylesheet" href="style.css">
</head>

<body class= "page-reports">
    <div class="container">
        <div class="header">
            <h1>Compliance Reports</h1>
            <p>NIST SP 800-100 Aligned | Network Health Score (NHS)</p>
        </div>

        <div class="nav-buttons">
            <a href="index.php" class="nav-btn">Dashboard</a>
            <a href="whitelist.php" class="nav-btn">Whitelist</a>
            <a href="reports.php" class="nav-btn">Reports</a>
        </div>

        <!-- Compliance Summary -->
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-number"><?= $compliance_data['compliance_rate'] ?? 0 ?>%</div>
                <div class="stat-label">Overall Compliance Rate</div>
            </div>
            <div class="stat-card">
                <div class="stat-number"><?= $compliance_data['compliant'] ?? 0 ?></div>
                <div class="stat-label">Compliant Devices</div>
            </div>
            <div class="stat-card">
                <div class="stat-number"><?= $compliance_data['non_compliant'] ?? 0 ?></div>
                <div class="stat-label">Non-Compliant (Shadow IoT)</div>
            </div>
            <div class="stat-card">
                <div class="stat-number"><?= $compliance_data['total'] ?? 0 ?></div>
                <div class="stat-label">Total Assets Inventoried</div>
            </div>
        </div>

        <!-- High Risk Devices -->
        <div class="card">
            <h2>High Risk Devices (NHS < 60%)</h2>
            <?php if ($risky_devices && $risky_devices->num_rows > 0): ?>
                <table>
                    <thead>
                        <tr>
                            <th>MAC Address</th>
                            <th>SSID</th>
                            <th>Status</th>
                            <th>NHS Score</th>
                            <th>Risk Level</th>
                            <th>Remarks</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php while($row = $risky_devices->fetch_assoc()): ?>
                        <tr>
                            <td><code><?= $row['mac_address'] ?></code></td>
                            <td><?= htmlspecialchars($row['ssid'] ?? 'N/A') ?></td>
                            <td><?= $row['status'] ?></td>
                            <td style="color: #f44336; font-weight: bold;"><?= $row['nhs_score'] ?>%</td>
                            <td class="risk-<?= strtok($row['risk_level'], ' ') ?>"><?= $row['risk_level'] ?></td>
<td><?= nl2br(htmlspecialchars($row['alert_remarks'] ?? $row['remarks'] ?? '-')) ?></td>                        </tr>
                        <?php endwhile; ?>
                    </tbody>
                </table>
            <?php else: ?>
                <p>No high risk devices detected.</p>
            <?php endif; ?>
        </div>


        <!-- NIST SP 800-100 Mapping & Support Status -->
           <div class="card">
            <h2>NIST SP 800-100 Mapping &amp; Support Status</h2>
            <table>
                <thead>
                    <tr>
                        <th>Reference</th>
                        <th>Section / Process</th>
                        <th>Support</th>
                        <th>How the system addresses it</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td><strong>SP 800-100 Section 2.2.6</strong></td>
                        <td>Ongoing Monitoring</td>
                        <td style="color: #4CAF50;">Supported</td>
                        <td>Dashboard continuously tracks detected devices.</td>
                    </tr>
                    <tr>
                        <td><strong>SP 800-100 Section 8.4.5</strong></td>
                        <td>Common Security Controls</td>
                        <td style="color: #4CAF50;">Supported</td>
                        <td>Whitelist and automated NHS applied to every detected device.</td>
                    </tr>
                    <tr>
                        <td><strong>SP 800-100 Section 10.1</strong></td>
                        <td>Risk Assessment</td>
                        <td style="color: #ff9800;">Partially Supported</td>
                        <td>Threat and vulnerability identification plus NHS scoring; no full likelihood-and-impact analysis.</td>
                    </tr>
                    <tr>
                        <td><strong>SP 800-100 Section 11.6</strong></td>
                        <td>Continuous Monitoring</td>
                        <td style="color: #4CAF50;">Supported</td>
                        <td>ESP32 scans the network every 60 seconds and reports to the dashboard.</td>
                    </tr>
                    <tr>
                        <td><strong>SP 800-100 Section 13.1.3</strong></td>
                        <td>Preventing Incidents</td>
                        <td style="color: #ff9800;">Partially Supported</td>
                        <td>Detects and alerts on unauthorized devices; automatic blocking is future work.</td>
                    </tr>
                    <tr>
                        <td><strong>SP 800-100 Ch.14</strong></td>
                        <td>Configuration Management</td>
                        <td style="color: #ff9800;">Partially Supported</td>
                        <td>Detects new or unknown devices; formal CM process is out of scope.</td>
                    </tr>
                </tbody>
            </table>
        </div>
    </div>

    </script>
</body>
</html>

<?php $conn->close(); ?>