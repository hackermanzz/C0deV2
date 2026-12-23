<?php
// Safe copy of wish.php.
include 'config.php';
$wish = mysqli_real_escape_string($con, $_POST['wish']);
mysqli_query($con, "INSERT INTO wishes(member, wish) VALUES ('1', '$wish')");
echo 'stored';
