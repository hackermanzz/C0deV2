<?php
// Safe copy of account.php: an escaped value.
session_start();
include 'config.php';
if (strlen($_SESSION['member']) == 0) {
    header('Location: login.php');
} else {
    if (isset($_POST['save'])) {
        $city = mysqli_real_escape_string($con, $_POST['city']);
        mysqli_query($con, "UPDATE accounts SET city='$city' WHERE id='" . $_SESSION['member_id'] . "'");
        echo 'saved';
    }
}
