<?php
session_start();
if (strlen($_SESSION['staff'])==0) {
    header('Location: login.php');
} else {
    echo 'Staff only';
}
