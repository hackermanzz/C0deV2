<?php
// Safe copy of profile.php: escaped values.
session_start();
error_reporting(0);
include 'config.php';
if (isset($_POST['save'])) {
    $city = mysqli_real_escape_string($con, $_POST['city']);
    $code = intval($_POST['code']);
    $stored = mysqli_query($con, "update members set city='$city',code='$code' where id='" . $_SESSION['id'] . "'");
    if ($stored) {
        echo 'saved';
    }
}
