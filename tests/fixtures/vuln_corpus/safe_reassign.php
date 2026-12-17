<?php
// expect-none
// Owned benign fixture: taint is killed by reassignment or by sanitizing every branch.
$v = $_GET['v'];
$v = 'constant';
echo $v;
$w = $_POST['w'];
if ($flag) {
    $w = intval($w);
} else {
    $w = absint($w);
}
mysqli_query($link, "SELECT $w");
function safe_reassign_param($p) {
    $p = (int) $p;
    system("kill $p");
}
safe_reassign_param($_GET['pid']);
