<?php
/**
 * Plugin Name: Codevisor fixture cvm-rest-authz
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('rest_api_init', function () {
    register_rest_route('cvm/v1', '/save', array(
        'methods' => 'POST',
        'permission_callback' => '__return_true',
        'callback' => function (WP_REST_Request $request) {
            update_option('cvm_rest_flag', sanitize_text_field((string) $request->get_param('value')));
            return array('saved' => true);
        },
    ));
});
