<?php
include 'config.php';
echo 'page tests ready: ' . mysqli_num_rows(mysqli_query($con, "SELECT id FROM items"));
