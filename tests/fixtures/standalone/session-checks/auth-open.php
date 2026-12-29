<?php
if (strlen($_SESSION['staff']) == '') {
    header('Location: login.php');
    exit;
}
