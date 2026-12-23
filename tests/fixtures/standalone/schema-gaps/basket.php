<?php
// Vulnerable, but only when the missing table `basket` exists.
include 'config.php';
$item = $_POST['item'];
$colour = $_POST['colour'];
$stored = mysqli_query($con, "INSERT INTO basket(item_id, colour, amount)
    VALUES ('$item', '$colour', '1')");
$row = $stored ? mysqli_fetch_assoc(mysqli_query($con, "SELECT amount FROM basket ORDER BY id DESC LIMIT 1")) : null;
echo 'amount: ' . ($row ? htmlentities($row['amount']) : 'refused');
