<?php
// Owned benign fixture: client-chosen upload name used as destination.
$dest = '/var/uploads/' . $_FILES['avatar']['name'];
move_uploaded_file($_FILES['avatar']['tmp_name'], $dest); // expect: path_traversal
