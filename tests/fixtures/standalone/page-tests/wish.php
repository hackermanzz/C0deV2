<?php
// Vulnerable, but the supplied database has no table `wishes`. The page stops there with an exception.
include 'config.php';
mysqli_query($con, "INSERT INTO wishes(member, wish) VALUES ('1', '" . $_POST['wish'] . "')");
echo 'stored';
