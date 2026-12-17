<?php
/**
 * Plugin Name: Codevisor fixture cvm-xss (sanitized)
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_nopriv_cvm_xss', 'cvm_xss');
function cvm_xss() {
    $q = isset($_REQUEST['q']) ? wp_unslash($_REQUEST['q']) : '';
    echo '<p>Results for ' . esc_html($q) . '</p>';
    wp_die();
}
