<?php
// Vulnerable: GET value in a string of the statement.
include 'config.php';
$found = mysqli_query($con, "SELECT id, label FROM items WHERE label='" . $_GET['q'] . "'");
echo 'rows: ' . mysqli_num_rows($found);
