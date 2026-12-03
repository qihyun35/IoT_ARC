<?php
session_start();

// If already logged in, go to dashboard
if (isset($_SESSION['logged_in'])) {
    header("Location: index.php");
    exit();
}

$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $conn = new mysqli("localhost", "root", "", "iot_compliance");
    
    if ($conn->connect_error) {
        die("Database connection failed: " . $conn->connect_error);
    }
    
    $full_name = $conn->real_escape_string($_POST['full_name']);
    $username = $conn->real_escape_string($_POST['username']);
    $password = $_POST['password'];  // Plain text (matching your login)
    $role = 'viewer';  // Default role for new users
    
    // Check if username already exists
    $check = $conn->query("SELECT id FROM users WHERE username = '$username'");
    
    if ($check && $check->num_rows > 0) {
        $error = "Username already exists! Please choose another.";
    } else {
        // Insert new user (plain text password - matching your login system)
        $insert = $conn->query("INSERT INTO users (full_name, username, password, role) 
                                VALUES ('$full_name', '$username', '$password', '$role')");
        
        if ($insert) {
            $success = "Registration successful! You can now login.";
        } else {
            $error = "Registration failed. Please try again.";
        }
    }
    
    $conn->close();
}
?>

<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Register | IoT Compliance</title>
    <link rel="stylesheet" href="style.css">
</head>


<body class="page-register">
    <div class="register-box">
        <h2> Register</h2>
        
        <?php if ($error): ?>
            <div class="error"> <?= $error ?></div>
        <?php endif; ?>
        
        <?php if ($success): ?>
            <div class="success"> <?= $success ?></div>
        <?php endif; ?>
        
        <form method="POST">
            <input type="text" name="full_name" placeholder="Full Name" required>
            <input type="text" name="username" placeholder="Username" required>
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit">Register</button>
        </form>
        
        <div class="login-link">
            Already have an account? <a href="login.php">Login here</a>
        </div>
    </div>
</body>
</html>