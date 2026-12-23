<?php
// Vulnerable: a page in a subfolder with spaces in its name, and an array field.
include '../config.php';
$found = mysqli_query($con, 'SELECT id FROM items WHERE label="' . $_REQUEST['filter']['label'] . '"');
echo 'rows: ' . mysqli_num_rows($found);
