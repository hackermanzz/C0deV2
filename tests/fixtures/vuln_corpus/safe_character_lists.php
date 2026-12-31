<?php
// expect-none
// Owned benign fixture: only harmless characters are left, or a fixed list decides.
$plugin = preg_replace('/[^a-zA-Z0-9_-]/', '', $_GET['p']);
require 'plugins/' . $plugin . '/index.php';
echo preg_replace('/\D+/', '', $_GET['n']);
$sort = $_GET['sort'];
if (!preg_match('/^[a-z_]+$/', $sort)) {
    exit;
}
mysqli_query($con, "SELECT a FROM t ORDER BY $sort");
$names = array('a' => 'first', 'b' => 'second');
if (isset($names[$_GET['name']])) {
    echo $_GET['name'];
}
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if (!$id || $id < 1) {
    exit;
}
echo $_GET['id'];
