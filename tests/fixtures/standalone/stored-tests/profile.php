<?php
// Vulnerable, only with a login: a member sees the own value.
include 'auth.php';
if (isset($_POST['save'])) {
    $value = mysqli_real_escape_string($con, $_POST['about']);
    mysqli_query($con, "UPDATE accounts SET about='$value' WHERE id='" . $_SESSION['member_id'] . "'");
}
$found = mysqli_query($con, "SELECT about FROM accounts WHERE id='" . $_SESSION['member_id'] . "'");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . $row['about'] . '</p>';
}
?>
<form method="post"><input type="text" name="about"><button type="submit" name="save">Save</button></form>
