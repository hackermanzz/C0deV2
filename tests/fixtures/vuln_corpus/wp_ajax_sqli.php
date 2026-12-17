<?php
/* Plugin Name: Demo Ajax (owned fixture) */
add_action('wp_ajax_demo_search', 'demo_ajax_search');
add_action('wp_ajax_nopriv_demo_search', 'demo_ajax_search');
function demo_ajax_search() {
    global $wpdb;
    $term = $_POST['term'];
    $rows = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}demo WHERE title LIKE '%$term%'"); // expect: sqli
    wp_send_json($rows);
}
function demo_ajax_delete() {
    global $wpdb;
    $wpdb->query("DELETE FROM {$wpdb->prefix}demo WHERE id = " . $_REQUEST['id']); // expect: sqli
    wp_die();
}
