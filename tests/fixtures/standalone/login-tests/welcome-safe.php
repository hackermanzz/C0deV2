<?php
// Safe copy of welcome.php: an encoded value.
include 'auth.php';
echo '<p>Hello ' . htmlspecialchars($_GET['name'], ENT_QUOTES) . '</p>';
