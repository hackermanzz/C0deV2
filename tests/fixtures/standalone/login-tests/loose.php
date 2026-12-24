<?php
// Vulnerable without a login: the check sends a header, but the code after it still runs.
session_start();
include 'config.php';
if (!isset($_SESSION['member_id'])) {
    header('Location: login.php');
}
mysqli_query($con, "SELECT label FROM items WHERE label='" . $_GET['q'] . "'");
