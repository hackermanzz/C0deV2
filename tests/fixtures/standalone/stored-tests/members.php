<?php
// Vulnerable, only with a login: every member sees the values of all members.
include 'auth.php';
if (isset($_POST['save'])) {
    $value = mysqli_real_escape_string($con, $_POST['motto']);
    mysqli_query($con, "UPDATE accounts SET motto='$value' WHERE id='" . $_SESSION['member_id'] . "'");
}
$found = mysqli_query($con, "SELECT motto FROM accounts");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . $row['motto'] . '</p>';
}
?>
<form method="post"><input type="text" name="motto"><button type="submit" name="save">Save</button></form>
