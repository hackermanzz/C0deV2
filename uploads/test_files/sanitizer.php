<?php

function start() {
    $name = $_GET['name'];
    flow1($name);
    flow2($name);
}

function flow1($name) {
    $name = mysql_real_escape_string($name);
    $query = "SELECT * FROM foo WHERE name = '$name'";
    mysql_query($query);
}

function flow2($name) {
    $query = "SELECT * FROM foo WHERE name = '$name'";
    mysql_query($query);
}

?>