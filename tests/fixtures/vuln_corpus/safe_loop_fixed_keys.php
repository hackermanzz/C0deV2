<?php
// expect-none
// The loop reads only keys with fixed text, or cleans each key that the sink reads.
function safe_loop_fixed_keys() {
    $data = array('title' => $_GET['title'], 'color' => 'red', 'size' => 'big');
    foreach (array('color', 'size') as $field) {
        echo '<b>' . $data[$field] . '</b>';
    }
    $post = $_POST;
    foreach (array('dir', 'file') as $name) {
        $post[$name] = basename($post[$name]);
    }
    unlink('/srv/' . $post['dir'] . '/' . $post['file']);
}
safe_loop_fixed_keys();
