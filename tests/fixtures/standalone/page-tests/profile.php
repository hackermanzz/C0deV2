<?php
// Vulnerable: the statement runs only for a form with the field `save`. Without a login it matches no row.
session_start();
error_reporting(0);
include 'config.php';
if (isset($_POST['save'])) {
    $city = $_POST['city'];
    $code = $_POST['code'];
    $stored = mysqli_query($con, "update members set city='$city',code='$code' where id='" . $_SESSION['id'] . "'");
    if ($stored) {
        echo 'saved';
    }
}
