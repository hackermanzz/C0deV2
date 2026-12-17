<?php
// Calls the helpers from flow_callee_lib.php with request data.
flow_lib_run('SELECT * FROM t WHERE a = ' . $_GET['a']);
flow_lib_outer($_POST['c']);
flow_lib_safe($_GET['n']);
