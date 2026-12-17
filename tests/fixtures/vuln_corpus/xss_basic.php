<?php
// Owned benign fixture: reflected output of request data.
echo '<h1>' . $_GET['title'] . '</h1>'; // expect: xss
print $_POST['body']; // expect: xss
printf("<p>%s</p>", $_REQUEST['p']); // expect: xss
$msg = "Hello {$_COOKIE['user']}";
echo $msg; // expect: xss
echo $_SERVER['HTTP_REFERER']; // expect: xss
die("Error: " . $_GET['err']); // expect: xss
