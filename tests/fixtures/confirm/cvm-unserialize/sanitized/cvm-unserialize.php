<?php
/**
 * Plugin Name: Codevisor fixture cvm-unserialize (sanitized)
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_nopriv_cvm_import', 'cvm_import');
function cvm_import() {
    $data = isset($_REQUEST['data']) ? wp_unslash($_REQUEST['data']) : '';
    $value = json_decode($data, true);
    wp_send_json(gettype($value));
}
