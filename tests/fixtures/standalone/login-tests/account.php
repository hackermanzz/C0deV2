<?php
// Vulnerable, only with a login. The guard has no exit, and the code is in the else branch.
session_start();
include 'config.php';
if (strlen($_SESSION['member']) == 0) {
    header('Location: login.php');
} else {
    if (isset($_POST['save'])) {
        $city = $_POST['city'];
        mysqli_query($con, "UPDATE accounts SET city='$city' WHERE id='" . $_SESSION['member_id'] . "'");
        echo 'saved';
    }
}
