<?php
// Owned benign fixture: direct request data in SQL strings.
$id = $_GET['id'];
$res = mysqli_query($link, "SELECT * FROM items WHERE id = " . $id); // expect: sqli
$name = $_POST['name'];
mysql_query("SELECT * FROM users WHERE name = '$name'"); // expect: sqli
pg_query($conn, "DELETE FROM logs WHERE tag = '" . $_REQUEST['tag'] . "'"); // expect: sqli
$stmt = $pdo->query('SELECT * FROM t ORDER BY ' . $_GET['order']); // expect: sqli
