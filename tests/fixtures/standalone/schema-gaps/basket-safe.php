<?php
// Safe copy of basket.php.
include 'config.php';
$statement = mysqli_prepare($con, "INSERT INTO basket(item_id, colour, amount) VALUES (?, ?, '1')");
$row = null;
if ($statement) {
    mysqli_stmt_bind_param($statement, 'ss', $_POST['item'], $_POST['colour']);
    mysqli_stmt_execute($statement);
    $row = mysqli_fetch_assoc(mysqli_query($con, "SELECT amount FROM basket ORDER BY id DESC LIMIT 1"));
}
echo 'amount: ' . ($row ? htmlentities($row['amount']) : 'refused');
