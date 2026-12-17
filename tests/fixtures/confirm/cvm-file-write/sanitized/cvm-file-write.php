<?php
/**
 * Plugin Name: Codevisor fixture cvm-file-write (sanitized)
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_nopriv_cvm_write', 'cvm_write');
function cvm_write() {
    $name = isset($_REQUEST['file']) ? basename(wp_unslash($_REQUEST['file'])) : '';
    $path = trailingslashit(wp_upload_dir()['basedir']) . $name;
    $ok = $name !== '' && @file_put_contents($path, "cvm fixture\n") !== false;
    wp_send_json($ok ? 'written' : 'failed');
}
