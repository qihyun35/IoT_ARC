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

$mac = isset($_GET['mac']) ? $_GET['mac'] : '';
$error = '';
$success = '';

$result = $conn->query("SELECT * FROM authorized_devices WHERE mac_address = '$mac'");
$device = $result->fetch_assoc();

if (!$device) {
    header("Location: whitelist.php");
    exit();
}

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $device_name = $conn->real_escape_string($_POST['device_name']);
    $mac_address = $conn->real_escape_string($_POST['mac_address']);
    $device_type = $conn->real_escape_string($_POST['device_type']);
    $owner = $conn->real_escape_string($_POST['owner']);
    $location = $conn->real_escape_string($_POST['location']);
    
    $update = $conn->query("UPDATE authorized_devices SET 
                            device_name = '$device_name',
                            mac_address = '$mac_address',
                            device_type = '$device_type',
                            owner = '$owner',
                            location = '$location'
                            WHERE mac_address = '$mac'");
    
    if ($update) {
        if ($mac != $mac_address) {
            $conn->query("UPDATE detected_devices SET mac_address = '$mac_address' WHERE mac_address = '$mac'");
        }
        $success = "Device updated successfully";
        $result = $conn->query("SELECT * FROM authorized_devices WHERE mac_address = '$mac_address'");
        $device = $result->fetch_assoc();
    } else {
        $error = "Update failed";
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Edit Device | IoT Compliance</title>
    <link rel="stylesheet" href="style.css">
</head>    

<body class="page-edit-device">
    <div class="container">
        <div class="card">
            <h1>Edit Authorized Device</h1>
            
            <?php if ($success): ?>
                <div class="success"><?= $success ?></div>
            <?php endif; ?>
            
            <?php if ($error): ?>
                <div class="error"><?= $error ?></div>
            <?php endif; ?>
            
            <form method="POST">
                <div class="form-group">
                    <label>Device Name</label>
                    <input type="text" name="device_name" value="<?= htmlspecialchars($device['device_name']) ?>" required>
                </div>
                <div class="form-group">
                    <label>MAC Address</label>
                    <input type="text" name="mac_address" value="<?= $device['mac_address'] ?>" required placeholder="XX:XX:XX:XX:XX:XX">
                </div>
                <div class="form-group">
                    <label>Device Type</label>
                    <select name="device_type">
                        <option value="Laptop" <?= $device['device_type'] == 'Laptop' ? 'selected' : '' ?>>Laptop</option>
                        <option value="Phone" <?= $device['device_type'] == 'Phone' ? 'selected' : '' ?>>Phone</option>
                        <option value="IoT Sensor" <?= $device['device_type'] == 'IoT Sensor' ? 'selected' : '' ?>>IoT Sensor</option>
                        <option value="ESP32" <?= $device['device_type'] == 'ESP32' ? 'selected' : '' ?>>ESP32</option>
                        <option value="Smart Plug" <?= $device['device_type'] == 'Smart Plug' ? 'selected' : '' ?>>Smart Plug</option>
                        <option value="IP Camera" <?= $device['device_type'] == 'IP Camera' ? 'selected' : '' ?>>IP Camera</option>
                        <option value="Other" <?= $device['device_type'] == 'Other' ? 'selected' : '' ?>>Other</option>
                    </select>
                </div>
                <div class="form-group">
                    <label>Owner</label>
                    <input type="text" name="owner" value="<?= htmlspecialchars($device['owner'] ?? '') ?>" placeholder="Who owns this device?">
                </div>
                <div class="form-group">
                    <label>Location</label>
                    <input type="text" name="location" value="<?= htmlspecialchars($device['location'] ?? '') ?>" placeholder="Where is this device?">
                </div>
                <button type="submit">Save Changes</button>
            <a href="whitelist.php" class="cancel-btn">Cancel</a>
            </form>
            
            <a href="whitelist.php" class="back-link">Back to Whitelist</a>
        </div>
    </div>
</body>
</html>

<?php $conn->close(); ?>