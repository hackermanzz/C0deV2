<?php
// Safe copy of members.php: an HTML escape at the output.
include 'auth.php';
if (isset($_POST['save'])) {
    $value = mysqli_real_escape_string($con, $_POST['motto_safe']);
    mysqli_query($con, "UPDATE accounts SET motto_safe='$value' WHERE id='" . $_SESSION['member_id'] . "'");
}
$found = mysqli_query($con, "SELECT motto_safe FROM accounts");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . htmlentities($row['motto_safe'], ENT_QUOTES) . '</p>';
}
?>
<form method="post"><input type="text" name="motto_safe"><button type="submit" name="save">Save</button></form>
