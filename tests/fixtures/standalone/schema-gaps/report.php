<?php
include 'config.php';
$name = $_GET['name'];
$table = $_GET['table'];
$sql = "SELECT items.label, basket.amount, basket.gift FROM items";
$sql .= " JOIN basket ON basket.item_id = items.id";
$sql .= " WHERE items.label = '$name'";
mysqli_query($con, $sql);
mysqli_query($con, 'UPDATE ' . NOTES . " SET author='" . $name . "' WHERE id=1");
mysqli_query($con, "INSERT INTO notes VALUES (NULL, 'positional')");
mysqli_query($con, "SELECT id FROM $table");
mysqli_query($con, "SELECT label, price FROM item_view");
mysqli_query($con, "SELECT id FROM Items");
