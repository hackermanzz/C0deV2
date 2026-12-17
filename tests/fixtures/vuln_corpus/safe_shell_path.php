<?php
// expect-none
// Owned benign fixture: shell and path values neutralized.
system('ping -c 1 ' . escapeshellarg($_GET['host']));
exec('ls ' . escapeshellarg($_POST['dir']), $out);
$file = basename($_GET['file']);
readfile('/srv/data/' . $file);
$clean = sanitize_file_name($_POST['name']);
file_put_contents('/srv/out/' . $clean, 'x');
unlink('/tmp/' . basename($_REQUEST['f']));
move_uploaded_file($_FILES['f']['tmp_name'], '/srv/up/' . sanitize_file_name($_FILES['f']['name']));
