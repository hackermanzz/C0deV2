<?php
// Vulnerable, only with a login. The guard is in an included file.
include 'auth.php';
$found = mysqli_query($con, "SELECT label FROM items WHERE label='" . $_GET['q'] . "'");
echo mysqli_num_rows($found);
