<?php
// Not HTML: the browser does not run the value.
header('Content-Type: application/json');
echo '{"hello": "' . $_GET['name'] . '"}';
