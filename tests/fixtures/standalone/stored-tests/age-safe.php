<?php
// Safe copy of age.php: a number, not text.
include 'auth.php';
if (isset($_POST['save'])) {
    $value = intval($_POST['age_safe']);
    mysqli_query($con, "UPDATE accounts SET age_safe='$value' WHERE id='" . $_SESSION['member_id'] . "'");
}
$found = mysqli_query($con, "SELECT age_safe FROM accounts WHERE id='" . $_SESSION['member_id'] . "'");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . $row['age_safe'] . '</p>';
}
?>
<form method="post"><input type="text" name="age_safe"><button type="submit" name="save">Save</button></form>
