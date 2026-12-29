<?php
// Safe copy of wall.php: an HTML escape at the output.
include 'config.php';
$found = mysqli_query($con, "SELECT message FROM guestbook_escaped");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . htmlentities($row['message'], ENT_QUOTES) . '</p>';
}
