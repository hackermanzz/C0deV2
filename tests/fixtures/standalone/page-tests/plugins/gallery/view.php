<?php
// Vulnerable file of a bundled library. It gets no automatic test.
include '../../config.php';
$found = mysqli_query($con, "SELECT id FROM items WHERE label='" . $_GET['pic'] . "'");
echo 'rows: ' . mysqli_num_rows($found);
