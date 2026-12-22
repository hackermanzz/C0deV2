<?php
// expect-none
// The request value is stored under another key, replaced or checked before the sink.
function safe_trace_local_keys() {
    $args = array('login' => $_COOKIE['login'], 'mode' => 'profile');
    include __DIR__ . '/css-' . $args['mode'] . '.php';
    $post = $_POST;
    $post['id'] = intval($post['id']);
    system('convert ' . $post['id']);
    if (in_array($post['size'], array('s', 'm'), true)) {
        system('resize ' . $post['size']);
    }
    unset($post['note']);
    echo $post['note'];
}
safe_trace_local_keys();
