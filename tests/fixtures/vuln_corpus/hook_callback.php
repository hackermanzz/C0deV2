<?php
// The direct call uses a safe key, but WordPress can call the registered function with any argument.
function hook_callback_field($key) {
    $data = array('title' => $_GET['title'], 'color' => 'red');
    echo '<b>' . $data[$key] . '</b>'; // expect: xss
}
add_action('hook_callback_render', 'hook_callback_field');
hook_callback_field('color');
