<?php
// Safe copy of number.php: intval.
include 'config.php';
$id = intval($_GET['id']);
$found = mysqli_query($con, "SELECT label FROM items WHERE id=$id");
echo 'rows: ' . mysqli_num_rows($found);
