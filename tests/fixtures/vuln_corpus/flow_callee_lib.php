<?php
// Owned benign fixture: helpers that sink their parameters.
function flow_lib_run($sql) {
    global $wpdb;
    return $wpdb->get_results($sql); // expect: sqli
}
function flow_lib_outer($cmd) {
    flow_lib_inner($cmd);
}
function flow_lib_inner($cmd) {
    system($cmd); // expect: cmdi
}
function flow_lib_safe($v) {
    $v = intval($v);
    mysqli_query($GLOBALS['link'], "SELECT $v");
}
