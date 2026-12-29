<?php
// A working check follows the one that stops nobody.
session_start();
include 'auth-open.php';
if (!isset($_SESSION['staff'])) {
    exit;
}
echo 'Staff only';
