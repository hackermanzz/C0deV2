<?php
// Safe copy of hello.php.
if (!empty($_GET['name'])) {
    echo '<p>Hello ' . htmlentities($_GET['name']) . '</p>';
}
