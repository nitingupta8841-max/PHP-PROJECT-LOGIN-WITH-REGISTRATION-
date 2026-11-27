
<?php
session_start();

// Database connection
$db = mysqli_connect("localhost", "root", "", "project");

if (!$db) {
    die("Database Connection Failed: " . mysqli_connect_error());
}

$username = "";
$email = "";
$errors = array();


// ============ REGISTER USER ============

if (isset($_POST['reg_user'])) {

    $username = trim($_POST['username']);
    $email = trim($_POST['email']);
    $password_1 = $_POST['password_1'];
    $password_2 = $_POST['password_2'];

    // Validation
    if (empty($username)) {
        $errors[] = "Username is required";
    }

    if (empty($email)) {
        $errors[] = "Email is required";
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = "Invalid email";
    }

    if (empty($password_1)) {
        $errors[] = "Password is required";
    }

    if ($password_1 !== $password_2) {
        $errors[] = "Passwords do not match";
    }

    if (strlen($password_1) < 8) {
        $errors[] = "Password must be at least 8 characters";
    }

    // Check duplicate username/email
    if (count($errors) == 0) {

        $check = mysqli_prepare(
            $db,
            "SELECT id FROM users WHERE username=? OR email=?"
        );

        mysqli_stmt_bind_param($check, "ss", $username, $email);
        mysqli_stmt_execute($check);

        $result = mysqli_stmt_get_result($check);

        if (mysqli_num_rows($result) > 0) {
            $errors[] = "Username or Email already exists";
        }

        mysqli_stmt_close($check);
    }

    // Register user
    if (count($errors) == 0) {

        // LOCAL PRACTICE ONLY: Plain text password
        $password = $password_1;

        $query = mysqli_prepare(
            $db,
            "INSERT INTO users (username, email, password)
             VALUES (?, ?, ?)"
        );

        mysqli_stmt_bind_param(
            $query,
            "sss",
            $username,
            $email,
            $password
        );

        if (mysqli_stmt_execute($query)) {

            $_SESSION['username'] = $username;
            $_SESSION['success'] = "Registration successful";

            header("Location: index.php");
            exit();

        } else {
            $errors[] = "Registration failed";
        }

        mysqli_stmt_close($query);
    }
}


// ============ LOGIN USER ============

if (isset($_POST['login_user'])) {

    $username = trim($_POST['username']);
    $password = $_POST['password'];

    if (empty($username)) {
        $errors[] = "Username is required";
    }

    if (empty($password)) {
        $errors[] = "Password is required";
    }

    if (count($errors) == 0) {

        $query = mysqli_prepare(
            $db,
            "SELECT username, password FROM users WHERE username=?"
        );

        mysqli_stmt_bind_param($query, "s", $username);
        mysqli_stmt_execute($query);

        $result = mysqli_stmt_get_result($query);

        if (mysqli_num_rows($result) == 1) {

            $user = mysqli_fetch_assoc($result);

            // Compare local practice password
            if ($password === $user['password']) {

                $_SESSION['username'] = $user['username'];
                $_SESSION['success'] = "Login successful";

                header("Location: index.php");
                exit();

            } else {
                $errors[] = "Wrong Password";
            }

        } else {
            $errors[] = "Username not found";
        }

        mysqli_stmt_close($query);
    }
}

?>
