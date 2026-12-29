<?php
// Vulnerable, only with a login: it prints the motto of all members, which members.php stored.
include 'auth.php';
$found = mysqli_query($con, "SELECT fullname, motto AS words FROM accounts");
while ($row = mysqli_fetch_assoc($found)) {
    echo '<p>' . htmlentities($row['fullname'], ENT_QUOTES) . ': ' . $row['words'] . '</p>';
}
