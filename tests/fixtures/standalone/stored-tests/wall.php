<?php
// Vulnerable without a login: it only prints what guestbook.php stored, and reads no request value.
include 'config.php';
$found = mysqli_query($con, "SELECT message FROM guestbook");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . $row['message'] . '</p>';
}
