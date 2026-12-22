<?php
// Array keys through an argument and a return value.
function trace_call_build($search) {
    return array('where' => "name = '" . $search . "'", 'values' => array($search));
}
function trace_call_count($filters) {
    global $wpdb;
    $parts = trace_call_build($filters['search']);
    return $wpdb->get_var('SELECT COUNT(*) FROM t WHERE ' . $parts['where']); // expect: sqli
}
trace_call_count(array('search' => $_GET['s'], 'limit' => 10));
