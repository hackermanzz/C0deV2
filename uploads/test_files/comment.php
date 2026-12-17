<?php

/*

function chunk_bar() {
    foo($_GET['name']);
}

*/

function orig_bar() {
    foo($_GET['name']);
}

function single_bar() {
    $test = $_GET['name'];
    // foo($test);
}

function foo($name) {
    mysql_query("SELECT * FROM foo WHERE name = '$name'");
}

?>