<?php
/**
 * Plugin Name: Codevisor fixture cvm-ssrf (sanitized)
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_nopriv_cvm_fetch', 'cvm_fetch');
function cvm_fetch() {
    $url = isset($_REQUEST['url']) ? wp_unslash($_REQUEST['url']) : '';
    $host = wp_parse_url($url, PHP_URL_HOST);
    if (!in_array($host, array('wp', 'example.com'), true)) {
        wp_send_json('blocked');
    }
    $response = wp_remote_get($url, array('timeout' => 5));
    wp_send_json(is_wp_error($response) ? 'error' : 'fetched');
}
