<?php
require __DIR__ . '/config.php';
$con = mysqli_connect(DB_HOST, DB_USER, DB_PASS, DB_NAME);
if (!$con) {
    die('connection failed: ' . mysqli_connect_error());
}
$id = isset($_GET['id']) ? intval($_GET['id']) : 1;
$result = mysqli_query($con, "SELECT label FROM items WHERE id = $id");
$row = mysqli_fetch_assoc($result);
echo htmlentities($row ? $row['label'] : 'no row');
