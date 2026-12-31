<?php
// Owned benign fixture: patterns and lists that leave a dangerous value.
echo preg_replace('/[^a-z<>]/', '', $_GET['a']); // expect: xss
require 'plugins/' . preg_replace('/[^a-z.\/]/', '', $_GET['b']); // expect: file_inclusion
$c = preg_replace('/[^a-z]/', '', $_GET['c']);
call_user_func($c); // expect: code_injection
if (preg_match('/^[a-z]+/', $_GET['d'])) {
    echo $_GET['d']; // expect: xss
}
if (preg_match('/^a|b$/', $_GET['e'])) {
    echo $_GET['e']; // expect: xss
}
$rows = load_rows();
if (isset($rows[$_GET['f']])) {
    echo $_GET['f']; // expect: xss
}
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
$id = 5;
if (!$id) {
    exit;
}
echo $_GET['id']; // expect: xss
$unquoted = $con->real_escape_string($_GET['g']);
$con->query("SELECT a FROM t WHERE id = $unquoted"); // expect: sqli
$quoted = $con->real_escape_string($_GET['h']);
$con->query("SELECT a FROM t WHERE name = '$quoted'");
if (preg_match('/^\w+$/', $_GET['i'])) {
    call_user_func($_GET['i']); // expect: code_injection
}
$fields = unserialize(base64_decode($_POST['j'])); // expect: deserialization
eval('new Step' . $fields['step'] . ';'); // expect: code_injection
