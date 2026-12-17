<?php
/**
 * Plugin Name: Benign Hello
 * Version: 1.0.0
 * Requires PHP: 7.4
 * Tested up to: 6.8
 * Text Domain: benign-hello
 */

add_action('wp_ajax_nopriv_cvm_hello', function () {
    echo 'cvm hello';
    wp_die();
});
