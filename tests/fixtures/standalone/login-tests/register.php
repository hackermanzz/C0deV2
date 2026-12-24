<?php
// Registration on its own page. The form has a token, as many applications do.
session_start();
include 'config.php';
if (isset($_POST['create'])) {
    if (!hash_equals($_SESSION['token'] ?? '', $_POST['token'] ?? '')) {
        die('The form is too old.');
    }
    $name = mysqli_real_escape_string($con, $_POST['fullname']);
    $mail = mysqli_real_escape_string($con, $_POST['emailid']);
    $phone = intval($_POST['contactno']);
    $secret = md5($_POST['userpassword']);
    $same = mysqli_query($con, "SELECT id FROM accounts WHERE mail='$mail'");
    if (mysqli_num_rows($same) == 0) {
        mysqli_query($con, "INSERT INTO accounts(fullname, mail, phone, secret) VALUES ('$name', '$mail', '$phone', '$secret')");
        echo 'The account is ready.';
    } else {
        echo 'This address has an account.';
    }
}
$_SESSION['token'] = bin2hex(random_bytes(16));
?>
<form method="post">
<input type="hidden" name="token" value="<?php echo $_SESSION['token']; ?>">
<input type="text" name="fullname"><input type="email" name="emailid"><input type="text" name="contactno">
<input type="password" name="userpassword"><button type="submit" name="create">Create account</button>
</form>
