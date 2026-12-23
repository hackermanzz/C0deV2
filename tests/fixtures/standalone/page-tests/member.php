<?php
// The statement needs a login, so a test without login cannot run it.
session_start();
include 'config.php';
if (strlen($_SESSION['login']) == 0) {
    header('location: index.php');
} else {
    $city = $_POST['city'];
    mysqli_query($con, "update members set city='$city' where id='" . $_SESSION['id'] . "'");
}
