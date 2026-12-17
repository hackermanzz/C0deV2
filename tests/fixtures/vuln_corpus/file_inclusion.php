<?php
// Owned benign fixture: request-controlled include paths.
include $_GET['page'] . '.php'; // expect: file_inclusion
$tpl = $_POST['tpl'];
require_once 'views/' . $tpl; // expect: file_inclusion
require($_REQUEST['lib']); // expect: file_inclusion
