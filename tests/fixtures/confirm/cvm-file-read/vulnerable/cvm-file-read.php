<?php
/**
 * Plugin Name: Codevisor fixture cvm-file-read
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_nopriv_cvm_read', 'cvm_read');
function cvm_read() {
    $path = isset($_REQUEST['file']) ? wp_unslash($_REQUEST['file']) : '';
    $data = @file_get_contents($path);
    echo $data === false ? 'missing' : $data;
    wp_die();
}
