<?php
// Array keys: only the key that holds the request value is a flow.
class Trace_Keys { const LOGIN = 'login'; }

function trace_local_keys() {
    $args = array('mode' => 'profile');
    $args[Trace_Keys::LOGIN] = $_COOKIE['login'];
    echo '<b>' . $args['login'] . '</b>'; // expect: xss
    $post = $_POST;
    $post['id'] = intval($post['id']);
    system('convert ' . $post['file']); // expect: cmdi
}
trace_local_keys();
