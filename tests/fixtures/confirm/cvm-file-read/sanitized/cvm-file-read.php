<?php
/**
 * Plugin Name: Codevisor fixture cvm-file-read (sanitized)
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_nopriv_cvm_read', 'cvm_read');
function cvm_read() {
    $name = isset($_REQUEST['file']) ? basename(wp_unslash($_REQUEST['file'])) : '';
    $base = trailingslashit(wp_upload_dir()['basedir']);
    $path = $base . $name;
    $data = ($name !== '' && is_file($path)) ? @file_get_contents($path) : false;
    echo $data === false ? 'missing' : esc_html($data);
    wp_die();
}
