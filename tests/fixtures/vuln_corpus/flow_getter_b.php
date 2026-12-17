<?php
// Uses the wrapper getters from flow_getter_a.php.
function flow_getter_show() {
    global $wpdb;
    $id = flow_param_id();
    $wpdb->query("DELETE FROM t WHERE id = $id"); // expect: sqli
    $name = flow_param('name');
    echo '<b>' . $name . '</b>'; // expect: xss
}
