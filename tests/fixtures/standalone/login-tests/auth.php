<?php
// Included by the pages of a member.
session_start();
include 'config.php';
if (!isset($_SESSION['member_id'])) {
    header('Location: login.php');
    exit;
}
