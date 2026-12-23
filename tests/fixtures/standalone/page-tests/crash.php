<?php
// The page stops with a PHP fatal error before it uses the value.
error_reporting(0);
include 'config.php';
missing_function_of_this_fixture();
$found = mysqli_query($con, "SELECT id FROM items WHERE label='" . $_GET['q'] . "'");
