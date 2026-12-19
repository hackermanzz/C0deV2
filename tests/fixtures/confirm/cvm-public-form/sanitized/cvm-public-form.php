<?php
/**
 * Plugin Name: Codevisor fixture cvm-public-form (sanitized)
 * Description: Owned benign confirmation fixture. Inert. A public booking form that trashes only the booking it just created.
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
    // Visitors may book; the only post this request can trash is the booking it created, when payment fails.
    if (isset($_POST['pay']) && $_POST['pay'] === 'fail') {
        wp_trash_post($post_id);
        wp_send_json(array('echo' => 0));
    }
    wp_send_json(array('echo' => (int) $post_id));
}
