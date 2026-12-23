<?php
// The value leaves its string only in the first statement. The second one escapes it.
include 'config.php';
$raw = $_GET['q'];
$one = mysqli_query($con, "SELECT id FROM items WHERE label='$raw'");
$safe = mysqli_real_escape_string($con, $raw);
$two = mysqli_query($con, "SELECT label FROM items WHERE label='$safe'");
echo 'rows: ' . mysqli_num_rows($one) . mysqli_num_rows($two);
