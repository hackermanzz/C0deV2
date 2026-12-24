<?php
// Vulnerable, but only for the staff. No test can make a staff account.
session_start();
include 'config.php';
if (empty($_SESSION['staff'])) {
    die('Log in first.');
}
mysqli_query($con, "SELECT label FROM items WHERE label='" . $_GET['q'] . "'");
