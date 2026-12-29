<?php
// Registration. No page prints the name or the address.
include 'config.php';
if (isset($_POST['create'])) {
    $name = mysqli_real_escape_string($con, $_POST['fullname']);
    $mail = mysqli_real_escape_string($con, $_POST['email']);
    $secret = md5($_POST['password']);
    $same = mysqli_query($con, "SELECT id FROM accounts WHERE mail='$mail'");
    if (mysqli_num_rows($same) == 0) {
        mysqli_query($con, "INSERT INTO accounts(fullname, mail, secret) VALUES ('$name', '$mail', '$secret')");
        echo 'The account is ready.';
    } else {
        echo 'This address has an account.';
    }
}
?>
<form method="post"><input type="text" name="fullname"><input type="email" name="email">
<input type="password" name="password"><button type="submit" name="create">Create account</button></form>
