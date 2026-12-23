<?php
// Vulnerable: the value is HTML of the page.
if (!empty($_GET['name'])) {
    echo '<p>Hello ' . $_GET['name'] . '</p>';
}
