<?php
// Safe copy of profile.php: an HTML escape at the output.
include 'auth.php';
if (isset($_POST['save'])) {
    $value = mysqli_real_escape_string($con, $_POST['about_safe']);
    mysqli_query($con, "UPDATE accounts SET about_safe='$value' WHERE id='" . $_SESSION['member_id'] . "'");
}
$found = mysqli_query($con, "SELECT about_safe FROM accounts WHERE id='" . $_SESSION['member_id'] . "'");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . htmlentities($row['about_safe'], ENT_QUOTES) . '</p>';
}
?>
<form method="post"><input type="text" name="about_safe"><button type="submit" name="save">Save</button></form>
