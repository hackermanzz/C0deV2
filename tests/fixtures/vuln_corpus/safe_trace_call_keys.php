<?php
// expect-none
// The query uses only the keys that hold fixed text; the values go to prepare().
function safe_trace_call_build($search) {
    return array('where' => 'name = %s', 'values' => array($search));
}
function safe_trace_call_count($filters) {
    global $wpdb;
    $parts = safe_trace_call_build($filters['search']);
    $sql = 'SELECT COUNT(*) FROM t WHERE ' . $parts['where'] . ' ORDER BY ' . $filters['order'];
    return $wpdb->get_var($wpdb->prepare($sql, $parts['values']));
}
safe_trace_call_count(array('search' => $_GET['s'], 'order' => 'id'));
