<?php
// Owned benign fixture: client-chosen upload name used as destination. PHP removes the folders from the name.
$dest = '/var/uploads/' . $_FILES['avatar']['name'];
move_uploaded_file($_FILES['avatar']['tmp_name'], $dest); // expect: file_upload
move_uploaded_file($_FILES['f']['tmp_name'], '/srv/up/' . sanitize_file_name($_FILES['f']['name'])); // expect: file_upload
