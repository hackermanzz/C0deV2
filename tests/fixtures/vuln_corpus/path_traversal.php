<?php
// Owned benign fixture: request-controlled filesystem paths.
$data = file_get_contents('/srv/data/' . $_GET['file']); // expect: path_traversal
$fh = fopen($_POST['path'], 'r'); // expect: path_traversal
unlink('/tmp/cache/' . $_REQUEST['name']); // expect: path_traversal
readfile($_GET['download']); // expect: path_traversal
file_put_contents($_POST['target'], 'x'); // expect: path_traversal
copy('/srv/a.txt', $_GET['dest']); // expect: path_traversal
$entries = scandir($_GET['dir']); // expect: path_traversal
