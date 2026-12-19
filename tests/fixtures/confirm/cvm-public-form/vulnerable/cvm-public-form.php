<?php
/**
 * Plugin Name: Codevisor fixture cvm-public-form
 * Description: Owned benign confirmation fixture. Inert. A public booking form that also trashes any post named by the request.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_action('init', function () {
    register_post_type('cvm_booking', array('public' => false));
});

add_action('wp_ajax_nopriv_cvm_book', 'cvm_book');
add_action('wp_ajax_cvm_book', 'cvm_book');
function cvm_book() {
    $name = isset($_POST['name']) ? sanitize_text_field(wp_unslash($_POST['name'])) : '';
    $post_id = wp_insert_post(array('post_type' => 'cvm_booking', 'post_status' => 'private', 'post_title' => $name));
    // Missing check: any visitor can name an existing post to "replace", and it is trashed.
    if (!empty($_POST['replace'])) {
        wp_trash_post((int) $_POST['replace']);
    }
    wp_send_json(array('echo' => (int) $post_id));
}
