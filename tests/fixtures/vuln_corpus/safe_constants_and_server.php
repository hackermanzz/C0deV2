<?php
// expect-none
// Owned benign fixture: constants, server-controlled values and unmodelled calls.
$sql = "SELECT * FROM t WHERE flag = 1";
mysqli_query($link, $sql);
echo $_SERVER['SERVER_NAME'];
echo $_SERVER['DOCUMENT_ROOT'];
echo $_SERVER['SCRIPT_FILENAME'];
$raw = file_get_contents('php://input');
$len = strlen($raw);
echo $len;
echo some_helper_defined_elsewhere($_GET['x']);
if ($_GET['mode'] == 'edit') {
    echo 'editing';
}
$count = count($_POST);
echo "items: $count";
include __DIR__ . '/partials/header.php';
echo $_FILES['f']['tmp_name'];
