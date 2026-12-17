<?php

/*

$name
4
bar

mysql_query

*/

function bar() {
    foo($_GET['name']);
}

function foo($name) {
    mysql_query("SELECT * FROM foo WHERE name = '$name'");
}

?>