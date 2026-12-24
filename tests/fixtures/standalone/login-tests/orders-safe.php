<?php
// Safe copy of orders.php: a prepared statement.
include 'auth.php';
$found = $con->prepare('SELECT label FROM items WHERE label=?');
$found->bind_param('s', $_GET['q']);
$found->execute();
echo $found->get_result()->num_rows;
