<?php
// Owned benign fixture: the client chooses the extension of the stored file.
$parts = pathinfo($_FILES['a']['name']);
move_uploaded_file($_FILES['a']['tmp_name'], 'up/' . time() . '.' . $parts['extension']); // expect: file_upload
$photo = $_FILES['b'];
if ($photo['type'] == 'image/png') {
    move_uploaded_file($photo['tmp_name'], 'up/' . basename($photo['name'])); // expect: file_upload
}
$ext = strtolower(pathinfo($_FILES['c']['name'], PATHINFO_EXTENSION));
if (in_array($ext, array('php', 'phtml'))) {
    echo 'refused';
}
copy($_FILES['c']['tmp_name'], 'up/c.' . $ext); // expect: file_upload
