<?php
// Owned benign fixture: request data reaching code evaluation.
eval($_POST['code']); // expect: code_injection
assert($_GET['check']); // expect: code_injection
$fn = create_function('', $_GET['body']); // expect: code_injection
call_user_func($_GET['cb'], 1); // expect: code_injection
$handler = $_REQUEST['handler'];
$handler(5); // expect: code_injection
preg_replace('/(.*)/e', 'strtoupper("\\1")', $_GET['text']); // expect: code_injection
