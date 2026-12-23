<?php
require '../config.php';
require '../includes/db.php';
$db = new Db($config['host'], $config['user'], $config['pass'], $config['name']);
$id = isset($_GET['id']) ? intval($_GET['id']) : 1;
$row = $db->link->query("SELECT label FROM items WHERE id = $id")->fetch_assoc();
echo htmlentities($row ? $row['label'] : 'no row');
?>
<a href="/public/index.php?id=1">First item</a>
<a href="../assets/note.txt">Note</a>
