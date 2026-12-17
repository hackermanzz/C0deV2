<?php
require_once dirname( __FILE__ ) . '/wp-load.php';
$name = $_GET['name'];
update_option( 'standalone', $name );
