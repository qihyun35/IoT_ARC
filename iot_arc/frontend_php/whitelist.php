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

// Handle add to whitelist
if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['action']) && $_POST['action'] == 'add') {
    $stmt = $conn->prepare("INSERT INTO authorized_devices (device_name, mac_address, device_type, owner, location) VALUES (?, ?, ?, ?, ?)");
    $stmt->bind_param("sssss", $_POST['device_name'], $_POST['mac_address'], $_POST['device_type'], $_POST['owner'], $_POST['location']);
    
       try {
        $added = $stmt->execute();
    } catch (mysqli_sql_exception $e) {
        $added = false;   // MAC already in the whitelist
    }

    if ($added) {
        $mac = $_POST['mac_address'];
        
        // Check if device exists in detected_devices
        $check = $conn->query("SELECT id FROM detected_devices WHERE mac_address = '$mac'");
        
        if ($check->num_rows > 0) {
            // Update existing record
            $conn->query("UPDATE detected_devices SET status = 'Authorized' WHERE mac_address = '$mac'");
        } else {
            // Insert new record for manually added devices
            $conn->query("INSERT INTO detected_devices (mac_address, status, last_seen) VALUES ('$mac', 'Authorized', NOW())");
        }
        
        $success = "Device added to whitelist successfully";
    } else {
        $error = "Failed to add device. MAC address may already exist.";
    }
    $stmt->close();
}

// Handle remove from whitelist
if (isset($_GET['remove'])) {
    $mac = $conn->real_escape_string($_GET['remove']);
    $conn->query("DELETE FROM authorized_devices WHERE mac_address = '$mac'");
    $conn->query("UPDATE detected_devices SET status = 'Shadow IoT' WHERE mac_address = '$mac'");
    header("Location: whitelist.php");
    exit();
}

// Get all authorized devices
$authorized = $conn->query("
    SELECT a.*, d.ip_address
    FROM authorized_devices a
    LEFT JOIN detected_devices d ON d.mac_address = a.mac_address
    ORDER BY a.created_at DESC
");
// Get detected devices not in whitelist
$detected = $conn->query("
    SELECT mac_address, ip_address, ssid, signal_strength, last_seen
    FROM detected_devices 
    WHERE mac_address NOT IN (SELECT mac_address FROM authorized_devices)
    AND last_seen > NOW() - INTERVAL 5 MINUTE
    ORDER BY last_seen DESC
");
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Whitelist Management | IoT Compliance Framework</title>
    <link rel="stylesheet" href="style.css">
</head>

<body class="page-whitelist">
    <div class="container">
        <div class="header">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <h1>Whitelist Management</h1>
                    <p>NIST SP 800-100 Aligned | Network Health Score (NHS)</p>
                </div>
                <div>
                    <span style="background: #667eea; color: white; padding: 5px 12px; border-radius: 5px; margin-right: 10px;">
                        User: <?= htmlspecialchars($_SESSION['username']) ?>
                    </span>
                    <a href="logout.php" style="background: #f44336; color: white; padding: 5px 15px; text-decoration: none; border-radius: 5px;">Logout</a>
                </div>
            </div>
        </div>

        <div class="nav-buttons">
            <a href="index.php" class="nav-btn">Dashboard</a>
            <a href="whitelist.php" class="nav-btn">Whitelist</a>
            <a href="reports.php" class="nav-btn">Reports</a>
        </div>

        <?php if (isset($success)): ?>
            <div class="success"><?= $success ?></div>
        <?php endif; ?>
        
        <?php if (isset($error)): ?>
            <div class="error"><?= $error ?></div>
        <?php endif; ?>

        <!-- Add Device Form -->
        <div class="card">
            <h2>Add Authorized Device</h2>
            <form method="POST">
                <input type="hidden" name="action" value="add">
                <div class="form-group">
                    <label>Device Name</label>
                    <input type="text" name="device_name" required placeholder="e.g., John's iPhone">
                </div>
                <div class="form-group">
                    <label>MAC Address</label>
                    <input type="text" name="mac_address" required placeholder="XX:XX:XX:XX:XX:XX">
                </div>
                <div class="form-group">
                    <label>Device Type</label>
                    <select name="device_type">
                        <option>Laptop</option>
                        <option>Phone</option>
                        <option>IoT Sensor</option>
                        <option>ESP32</option>
                        <option>Smart Plug</option>
                        <option>IP Camera</option>
                        <option>Other</option>
                    </select>
                </div>
                <div class="form-group">
                    <label>Owner</label>
                    <input type="text" name="owner" placeholder="Who owns this device?">
                </div>
                <div class="form-group">
                    <label>Location</label>
                    <input type="text" name="location" placeholder="Where is this device?">
                </div>
                <button type="submit">Add to Whitelist</button>
            </form>
        </div>

        <!-- Authorized Devices List -->
        <div class="card">
            <h2>Authorized Devices (Whitelist)</h2>
            <?php if ($authorized && $authorized->num_rows > 0): ?>
                <table>
                    <thead>
                        <tr>
                            <th>Device Name</th>
                            <th>MAC Address</th>
                            <th>IP Address</th>
                            <th>Type</th>
                            <th>Owner</th>
                            <th>Location</th>
                            <th>Added</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php while($row = $authorized->fetch_assoc()): ?>
                            <tr>
                                <td><?= htmlspecialchars($row['device_name']) ?></td>
                                <td><code><?= $row['mac_address'] ?></code></td>
                                <td><?= htmlspecialchars($row['ip_address'] ?? 'N/A') ?></td>
                                <td><?= $row['device_type'] ?></td>
                                <td><?= htmlspecialchars($row['owner'] ?? '-') ?></td>
                                <td><?= htmlspecialchars($row['location'] ?? '-') ?></td>
                                <td><?= $row['created_at'] ?></td>
                                <td class="action-buttons">
                                    <a href="edit_device.php?mac=<?= urlencode($row['mac_address']) ?>" class="edit-btn">Edit</a>
                                    <a href="?remove=<?= urlencode($row['mac_address']) ?>" class="remove-btn" onclick="return confirm('Remove this device from whitelist?')">Remove</a>
                                </td>
                            </tr>
                        <?php endwhile; ?>
                    </tbody>
                </table>
            <?php else: ?>
                <p>No devices in whitelist yet. Add your first authorized device above.</p>
            <?php endif; ?>
        </div>

        <!-- Detected Devices (Not Whitelisted) -->
        <div class="card">
            <h2>Detected Devices  (Shadow IoT)</h2>
            <?php if ($detected && $detected->num_rows > 0): ?>
                <table>
                    <thead>
                        <tr>
                            <th>MAC Address</th>
                            <th>IP Address</th>
                            <th>SSID</th>
                            <th>Signal</th>
                            <th>Last Seen</th>
                            <th>Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php while($row = $detected->fetch_assoc()): ?>
                            <tr>
                                <td><code><?= $row['mac_address'] ?></code></td>
                                <td><?= htmlspecialchars($row['ip_address'] ?? 'N/A') ?></td>
                                <td><?= htmlspecialchars($row['ssid'] ?? 'N/A') ?></td>
<td><?= $row['signal_strength'] === null ? 'N/A' : $row['signal_strength'] . ' dBm' ?></td>                                <td><?= $row['last_seen'] ?></td>
                                <td>
                                    <form method="POST" style="display:inline;">
                                        <input type="hidden" name="action" value="add">
                                        <input type="hidden" name="device_name" value="Unknown Device">
                                        <input type="hidden" name="mac_address" value="<?= $row['mac_address'] ?>">
                                        <input type="hidden" name="device_type" value="Other">
                                        <input type="hidden" name="owner" value="Pending">
                                        <input type="hidden" name="location" value="Unknown">
                                        <button type="submit" style="background: #4CAF50; padding: 5px 10px; margin: 0; font-size: 12px;">Add to Whitelist</button>
                                    </form>
                                </td>
                            </tr>
                        <?php endwhile; ?>
                    </tbody>
                </table>
            <?php else: ?>
                <p>No Shadow IoT devices detected. All devices are authorized.</p>
            <?php endif; ?>
        </div>
    </div>
</body>
</html>

<?php $conn->close(); ?>