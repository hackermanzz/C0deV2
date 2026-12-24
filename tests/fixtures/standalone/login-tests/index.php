<?php
include 'config.php';
echo mysqli_fetch_array(mysqli_query($con, 'SELECT label FROM items LIMIT 1'))['label'];
