<?php
/**
 * Plugin Name: Codevisor fixture cvm-file-write
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_nopriv_cvm_write', 'cvm_write');
function cvm_write() {
    $path = isset($_REQUEST['file']) ? wp_unslash($_REQUEST['file']) : '';
    $ok = $path !== '' && @file_put_contents($path, "cvm fixture\n") !== false;
    wp_send_json($ok ? 'written' : 'failed');
}
