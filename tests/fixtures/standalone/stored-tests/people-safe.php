<?php
// Safe copy of people.php: an HTML escape at the output.
include 'auth.php';
$found = mysqli_query($con, "SELECT fullname, motto_safe AS words FROM accounts");
while ($row = mysqli_fetch_assoc($found)) {
    echo '<p>' . htmlentities($row['fullname'], ENT_QUOTES) . ': ' . htmlentities($row['words'], ENT_QUOTES) . '</p>';
}
