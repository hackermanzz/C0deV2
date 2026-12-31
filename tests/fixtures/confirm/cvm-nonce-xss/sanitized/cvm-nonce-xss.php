<?php
/**
 * Plugin Name: Codevisor fixture cvm-nonce-xss (sanitized)
 * Description: Owned benign confirmation fixture. Inert. The nonce is in the inline script of a shortcode.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

function cvm_nonce_xss_form() {
    $data = array( 'ajax_url' => admin_url( 'admin-ajax.php' ), 'nonce' => wp_create_nonce( 'cvm_nonce_xss' ) );
    return '<div id="cvm-nonce-xss"></div><script>var cvmNonceXss = ' . wp_json_encode( $data ) . ';</script>';
}
add_shortcode( 'cvm_nonce_form', 'cvm_nonce_xss_form' );

function cvm_nonce_xss_handler() {
    check_ajax_referer( 'cvm_nonce_xss', 'nonce' );
    $value = isset( $_POST['q'] ) ? wp_unslash( $_POST['q'] ) : '';
    header( 'Content-Type: text/html; charset=utf-8' );
    echo '<p>' . esc_html( $value ) . '</p>';
    wp_die();
}
add_action( 'wp_ajax_nopriv_cvm_nonce_xss', 'cvm_nonce_xss_handler' );
add_action( 'wp_ajax_cvm_nonce_xss', 'cvm_nonce_xss_handler' );
