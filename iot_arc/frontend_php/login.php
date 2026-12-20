<?php
session_start();

// If already logged in, go to dashboard
if (isset($_SESSION['logged_in'])) {
    header("Location: index.php");
    exit();
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $username = $_POST['username'];
    $password = $_POST['password'];

    $conn = new mysqli("localhost", "root", "", "iot_compliance");
    $stmt = $conn->prepare("SELECT * FROM users WHERE username = ? AND password = ?");    // ? stops SQL injection (separate input from sql)
    $stmt->bind_param("ss", $username, $password);      //? will be replaced with input name &passw (both ss-strings)
    $stmt->execute();
    $result = $stmt->get_result();

    if ($result && $result->num_rows === 1) {
        $user = $result->fetch_assoc();
        $_SESSION['logged_in'] = true;
        $_SESSION['username'] = $user['username'];
        $stmt->close();
        header("Location: index.php");
        exit();
    } else {
        $error = "Invalid username or password!";
    }
    $stmt->close();
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Login | IoT Compliance</title>
    <link rel="stylesheet" href="style.css">
</head>

<body class="page-login">
    <div class="login-box">
        <h2> IoT Compliance</h2>
        
        <?php if ($error): ?>
            <div class="error"> <?= $error ?></div>
        <?php endif; ?>
        
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required>
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit">Login</button>
        </form>
        
        <div class="register-link">
            Don't have an account? <a href="register.php">Register here</a>
        </div>
    </div>
</body>
</html>
