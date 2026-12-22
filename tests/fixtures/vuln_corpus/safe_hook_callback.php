<?php
// expect-none
// The function with the key parameter is not registered, and each call uses a safe key.
function safe_hook_callback_field($key) {
    $data = array('title' => $_GET['title'], 'color' => 'red');
    echo '<b>' . $data[$key] . '</b>';
}
function safe_hook_callback_render() { safe_hook_callback_field('color'); }
add_action('safe_hook_callback_field', 'safe_hook_callback_render');
