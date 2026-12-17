<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Demo_Admin {
	public function __construct() {
		add_action( 'wp_ajax_demo_this', array( $this, 'handle_this' ) );
		add_action( 'wp_ajax_demo_short', [ $this, 'handle_short' ] );
		add_action( 'wp_ajax_demo_classname', [ __CLASS__, 'static_one' ] );
		add_action( 'wp_ajax_demo_selfclass', [ self::class, 'static_two' ] );
		add_action( 'wp_ajax_demo_literal', [ 'Demo_Admin', 'static_three' ] );
		add_action( 'wp_ajax_demo_new', [ new Demo_Admin, 'unique_new' ] );
		add_action( 'wp_ajax_demo_obj', [ $this->helper, 'unique_obj' ] );
		add_action( 'wp_ajax_demo_ambiguous', [ $this->helper, 'dup' ] );
		add_action( 'wp_ajax_demo_guarded', [ $this, 'handle_guarded' ] );
		add_action( 'wp_ajax_demo_unguarded', [ $this, 'handle_unguarded' ] );
		add_action( 'wp_ajax_demo_safe', [ $this, 'handle_safe' ] );
		add_action( 'admin_post_demo_nonce_only', [ $this, 'handle_nonce_only' ] );
	}

	public function handle_this() {
		update_option( 'demo_this', 1 );
	}

	public function handle_short() {
		update_option( 'demo_short', 1 );
	}

	public static function static_one() {
		return 1;
	}

	public static function static_two() {
		return 2;
	}

	public static function static_three() {
		return 3;
	}

	public static function static_four() {
		return 4;
	}

	public function unique_new() {
		return 5;
	}

	public function unique_obj() {
		return 6;
	}

	public function handle_guarded() {
		$this->level_one();
		update_option( 'demo_guarded', 1 );
	}

	private function level_one() {
		demo_level_two();
	}

	public function handle_unguarded() {
		$this->level_one_plain();
		update_option( 'demo_unguarded', 1 );
	}

	private function level_one_plain() {
		return 1;
	}

	public function unrelated_guard() {
		check_ajax_referer( 'demo' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die();
		}
		if ( is_user_logged_in() ) {
			return;
		}
	}

	public function handle_safe() {
		check_ajax_referer( 'demo_safe' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die();
		}
		update_option( 'demo_safe', 1 );
	}

	public function handle_nonce_only() {
		check_admin_referer( 'demo_nonce_only' );
		update_option( 'demo_nonce_only', 1 );
	}
}

function demo_level_two() {
	check_ajax_referer( 'demo_guarded' );
	current_user_can( 'manage_options' );
	is_user_logged_in();
}
