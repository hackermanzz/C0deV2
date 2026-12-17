<?php
/* Plugin Name: Demo REST (owned fixture) */
add_action('rest_api_init', function () {
    register_rest_route('demo/v1', '/item', array('callback' => 'demo_rest_item'));
});
function demo_rest_item($request) {
    global $wpdb;
    $id = $request->get_param('id');
    return $wpdb->get_row("SELECT * FROM {$wpdb->prefix}items WHERE id = $id"); // expect: sqli
}
function demo_rest_body($request) {
    $params = $request->get_json_params();
    echo $params['note']; // expect: xss
}
