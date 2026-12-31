<?php
// expect-none
// Owned benign fixture: a list of extensions decides, or the server chooses the name.
$ext = strtolower(pathinfo($_FILES['a']['name'], PATHINFO_EXTENSION));
if (!in_array($ext, array('jpg', 'png'))) {
    exit('refused');
}
move_uploaded_file($_FILES['a']['tmp_name'], 'up/' . $_FILES['a']['name']);
$photo = $_FILES['b'];
move_uploaded_file($photo['tmp_name'], 'up/' . md5($photo['name']) . '.jpg');
readfile($photo['tmp_name']);
