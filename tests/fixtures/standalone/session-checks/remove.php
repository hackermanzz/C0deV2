<?php
// The empty string is on the left side, in single quotes.
session_start();
if ('' == strlen($_SESSION['staff'])) {
    header('Location: login.php');
    exit;
}
echo 'Removed ' . intval($_GET['id']);
