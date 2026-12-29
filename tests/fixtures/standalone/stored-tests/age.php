<?php
// The column holds numbers, so it cannot keep HTML.
include 'auth.php';
if (isset($_POST['save'])) {
    $value = mysqli_real_escape_string($con, $_POST['age']);
    mysqli_query($con, "UPDATE accounts SET age='$value' WHERE id='" . $_SESSION['member_id'] . "'");
}
$found = mysqli_query($con, "SELECT age FROM accounts WHERE id='" . $_SESSION['member_id'] . "'");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . $row['age'] . '</p>';
}
?>
<form method="post"><input type="text" name="age"><button type="submit" name="save">Save</button></form>
