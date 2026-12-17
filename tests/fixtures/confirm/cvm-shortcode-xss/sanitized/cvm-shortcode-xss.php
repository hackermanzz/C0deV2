<?php
/**
 * Plugin Name: Codevisor fixture cvm-shortcode-xss (sanitized)
 * Description: Owned benign confirmation fixture. Inert.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) { exit; }

add_shortcode('cvm_echo', 'cvm_echo');
function cvm_echo($atts) {
    $atts = shortcode_atts(array('text' => ''), $atts);
    return '<span class="cvm-echo">' . esc_html($atts['text']) . '</span>';
}
