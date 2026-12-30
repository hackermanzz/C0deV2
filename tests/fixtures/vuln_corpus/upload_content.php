<?php
// Owned benign fixture: the server chooses the path of an uploaded file, and the client chooses its content.
$rows = file($_FILES['csv']['tmp_name']);
foreach ($rows as $row) {
    mysqli_query($con, "INSERT INTO t (a) VALUES ('$row')"); // expect: sqli
}
$file = $_FILES['snippet'];
eval(file_get_contents($file['tmp_name'])); // expect: code_injection
