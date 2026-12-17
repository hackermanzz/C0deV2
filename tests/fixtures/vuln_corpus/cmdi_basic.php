<?php
// Owned benign fixture: request data reaching process execution.
system('ping -c 1 ' . $_GET['host']); // expect: cmdi
exec($_POST['cmd'], $out); // expect: cmdi
$r = shell_exec("ls " . $_GET['dir']); // expect: cmdi
passthru('cat ' . $_REQUEST['f']); // expect: cmdi
$h = popen('grep ' . $_GET['q'], 'r'); // expect: cmdi
$t = `whoami {$_GET['u']}`; // expect: cmdi
