<?php
/**
 * Plugin Name: Codevisor fixture cvm-protected-search (sanitized)
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_nopriv_cvm_search', 'cvm_search');
add_action('wp_ajax_cvm_search', 'cvm_search');
function cvm_search() {
    global $wpdb;
    $term = isset($_REQUEST['q']) ? wp_unslash($_REQUEST['q']) : '';
    $like = '%' . $wpdb->esc_like($term) . '%';
    $rows = $wpdb->get_results($wpdb->prepare(
        "SELECT post_title AS title, post_content AS content FROM {$wpdb->posts} WHERE post_status = 'publish' AND post_type = 'post' AND post_password = '' AND post_content LIKE %s LIMIT 5",
        $like), ARRAY_A);
    wp_send_json($rows);
}
