<?php
// The login of a member. A new session id is made at the login.
session_start();
include 'config.php';
if (isset($_POST['login'])) {
    $mail = mysqli_real_escape_string($con, $_POST['email']);
    $secret = md5($_POST['password']);
    $found = mysqli_query($con, "SELECT * FROM accounts WHERE mail='$mail' AND secret='$secret'");
    $row = mysqli_fetch_array($found);
    if ($row) {
        session_regenerate_id(true);
        $_SESSION['member'] = $row['mail'];
        $_SESSION['member_id'] = $row['id'];
        header('Location: account.php');
        exit;
    }
    echo 'Wrong address or password.';
}
?>
<form action="search.php"><input type="text" name="q"></form>
<form method="post"><input type="email" name="email"><input type="password" name="password">
<button type="submit" name="login">Log in</button></form>
