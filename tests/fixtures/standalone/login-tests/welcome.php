<?php
// Vulnerable to XSS, only with a login.
include 'auth.php';
echo '<p>Hello ' . $_GET['name'] . '</p>';
