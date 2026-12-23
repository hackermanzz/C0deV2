<?php
// Vulnerable on the supplied database.
include 'config.php';
$found = mysqli_query($con, "SELECT id, label FROM items WHERE label='" . $_GET['q'] . "'");
echo 'rows: ' . ($found ? mysqli_num_rows($found) : 'refused');
