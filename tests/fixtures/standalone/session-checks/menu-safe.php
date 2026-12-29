<?php
// Only the link depends on the session. The page is for everyone.
session_start();
if (strlen($_SESSION['staff']) == '') {
    echo '<a href="login.php">Log in</a>';
} else {
    echo '<a href="list.php">List</a>';
}
