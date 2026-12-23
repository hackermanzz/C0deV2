<?php
// Safe copy of search.php.
include 'config.php';
$statement = mysqli_prepare($con, "SELECT id, label FROM items WHERE label=?");
mysqli_stmt_bind_param($statement, 's', $_GET['q']);
mysqli_stmt_execute($statement);
echo 'rows: ' . mysqli_num_rows(mysqli_stmt_get_result($statement));
