<?php
// Owned benign fixture: propagation through loops, arrays and heredocs.
foreach ($_POST['items'] as $key => $value) {
    echo "<li>$key</li>"; // expect: xss
}
$rows = array('a' => $_GET['a'], 'b' => 'fixed');
foreach ($rows as $row) {
    echo $row; // expect: xss
}
$page = <<<HTML
<div>{$_GET['x']}</div>
HTML;
echo $page; // expect: xss
$buf = '';
$buf .= $_GET['part'];
echo $buf; // expect: xss
[$first, $second] = explode(',', $_GET['list']);
echo $second; // expect: xss
