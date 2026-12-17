<?php
/* Plugin Name: Entry Point Demo (owned fixture, parsed only) */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

function demo_plain_handler() {
	update_option( 'demo_plain', $_POST['value'] );
}
add_action( 'wp_ajax_nopriv_demo_plain', 'demo_plain_handler' );
add_action( 'wp_ajax_demo_plain', 'demo_plain_handler' );

add_action( 'admin_post_demo_ns', 'Demo\\Ns\\save_ns' );
add_action( 'wp_ajax_demo_static', 'Demo_Admin::static_four' );
add_action( 'wp_ajax_demo_closure', function () {
	delete_option( 'demo_closure' );
} );
add_action( 'wp_ajax_demo_arrow', fn() => wp_delete_post( 1 ) );
add_action( 'wp_ajax_demo_missing', 'no_such_function' );
add_action( 'wp_ajax_' . $dynamic_suffix, 'demo_plain_handler' );

function demo_init_handler() {
	if ( isset( $_GET['demo_reset'] ) ) {
		update_option( 'demo_reset', 1 );
	}
}
add_action( 'init', 'demo_init_handler' );
add_action( 'save_post', 'demo_plain_handler' );

function demo_version_bump() {
	update_option( 'demo_version', '1.0' );
}
add_action( 'admin_init', 'demo_version_bump' );

function demo_shortcode( $atts ) {
	return 'x';
}
add_shortcode( 'demo_tag', 'demo_shortcode' );

new Demo_Admin();
