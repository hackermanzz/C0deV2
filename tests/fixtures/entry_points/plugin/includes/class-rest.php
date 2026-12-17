<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Demo_Rest {
	public function register() {
		register_rest_route( 'demo/v1', '/open', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'open_cb' ),
			'permission_callback' => '__return_true',
		) );
		register_rest_route( 'demo/v1', '/forgotten', array(
			'methods'  => 'GET',
			'callback' => [ $this, 'forgotten_cb' ],
		) );
		register_rest_route( 'demo/v1', '/custom', array(
			'methods'             => 'POST',
			'callback'            => [ $this, 'custom_cb' ],
			'permission_callback' => [ $this, 'can_manage' ],
		) );
		register_rest_route( 'demo/v1', '/multi', array(
			array(
				'methods'             => 'GET',
				'callback'            => [ $this, 'multi_get' ],
				'permission_callback' => '__return_true',
			),
			array(
				'methods'             => 'POST',
				'callback'            => [ $this, 'multi_post' ],
				'permission_callback' => [ $this, 'can_manage' ],
			),
		) );
	}

	public function open_cb( $request ) {
		update_option( 'demo_rest_open', $request['v'] );
	}

	public function forgotten_cb( $request ) {
		return 1;
	}

	public function custom_cb( $request ) {
		update_option( 'demo_rest_custom', 1 );
	}

	public function can_manage() {
		return current_user_can( 'manage_options' );
	}

	public function multi_get( $request ) {
		return 1;
	}

	public function multi_post( $request ) {
		return 2;
	}
}
