<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Demo_Perm_Routes {
	public function register_routes() {
		register_rest_route( 'permdemo/v1', '/order', array( array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'get_order' ),
			'permission_callback' => array( $this, 'permission_check' ),
		) ) );
		register_rest_route( 'permdemo/v1', '/plain', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'get_order' ),
			'permission_callback' => array( $this, 'caps_only' ),
		) );
		add_filter( 'demo_rest_permissions', array( $this, 'filter_permission' ), 10, 2 );
	}

	public function get_order( $request ) {
		return 'order';
	}

	public function permission_check( $request ) {
		$permission = current_user_can( 'manage_options' );
		$permission = apply_filters( 'demo_rest_permissions', $permission, $request );
		apply_filters( 'demo_unregistered_hook', $permission );
		return $permission;
	}

	public function caps_only( $request ) {
		return current_user_can( 'manage_options' );
	}

	public function filter_permission( $permission, $request ) {
		$params = $request->get_params();
		$code = $params['code'];
		return lookup_order_by_code( $code );
	}
}

function lookup_order_by_code( $code ) {
	return $code;
}

function demo_perm_register_routes() {
	$routes = new Demo_Perm_Routes();
	$routes->register_routes();
}
add_action( 'rest_api_init', 'demo_perm_register_routes', 5 );
