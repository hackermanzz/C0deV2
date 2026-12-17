<?php
function show_input() {
    $value = $_GET['name'];
    $copy = $value . ' label';
    echo $copy;
}