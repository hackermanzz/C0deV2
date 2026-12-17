<?php
/**
 * Plugin Name: Codevisor fixture cvm-redirect (sanitized)
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_nopriv_cvm_go', 'cvm_go');
function cvm_go() {
    $url = isset($_REQUEST['url']) ? wp_unslash($_REQUEST['url']) : '';
    wp_safe_redirect($url);
    exit;
}
