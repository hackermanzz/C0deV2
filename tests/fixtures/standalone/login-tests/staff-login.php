<?php
// The login of the staff. The application has no registration for this account.
session_start();
include 'config.php';
if (isset($_POST['login'])) {
    $name = mysqli_real_escape_string($con, $_POST['username']);
    $secret = md5($_POST['password']);
    $row = mysqli_fetch_array(mysqli_query($con, "SELECT * FROM staff WHERE username='$name' AND secret='$secret'"));
    if ($row) {
        $_SESSION['staff'] = $row['username'];
        header('Location: staff.php');
        exit;
    }
}
?>
<form method="post"><input type="text" name="username"><input type="password" name="password">
<button type="submit" name="login">Log in</button></form>
