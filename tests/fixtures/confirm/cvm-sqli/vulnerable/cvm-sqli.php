<?php
/**
 * Plugin Name: Codevisor fixture cvm-sqli
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_nopriv_cvm_sqli', 'cvm_sqli');
function cvm_sqli() {
    global $wpdb;
    $q = isset($_REQUEST['q']) ? wp_unslash($_REQUEST['q']) : '';
    $rows = $wpdb->get_results("SELECT ID FROM {$wpdb->posts} WHERE post_title LIKE '%" . $q . "%' LIMIT 5");
    wp_send_json(count((array) $rows));
}
