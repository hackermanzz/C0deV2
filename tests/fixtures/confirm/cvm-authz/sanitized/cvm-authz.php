<?php
/**
 * Plugin Name: Codevisor fixture cvm-authz (sanitized)
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('wp_ajax_cvm_save', 'cvm_save');
function cvm_save() {
    if (!current_user_can('manage_options')) {
        wp_send_json_error('forbidden', 403);
    }
    $value = isset($_POST['value']) ? sanitize_text_field(wp_unslash($_POST['value'])) : '';
    update_option('cvm_authz_flag', $value);
    wp_send_json('saved');
}
