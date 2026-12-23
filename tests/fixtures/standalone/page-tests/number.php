<?php
// Vulnerable: GET value outside a string of the statement.
include 'config.php';
$id = $_GET['id'];
$found = mysqli_query($con, "SELECT label FROM items WHERE id=$id");
echo 'rows: ' . mysqli_num_rows($found);
