<?php
// Owned benign fixture: redirect and header values from requests.
wp_redirect($_GET['next']); // expect: open_redirect
header('Location: ' . $_POST['to']); // expect: open_redirect
header('X-Custom: ' . $_GET['value']); // expect: header_injection
$target = $_REQUEST['return'];
header("Location: $target"); // expect: open_redirect
