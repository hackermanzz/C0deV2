<?php
namespace Demo\Ns;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

function save_ns() {
	\update_option( 'demo_ns', 1 );
}
