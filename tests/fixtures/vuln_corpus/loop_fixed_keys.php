<?php
// A loop over a fixed list: one key of the list holds the request value.
class Loop_Fixed_Keys { const FIELDS = array('title', 'color'); }
function loop_fixed_keys() {
    $data = array('title' => $_GET['title'], 'color' => 'red');
    foreach (Loop_Fixed_Keys::FIELDS as $field) {
        echo '<b>' . $data[$field] . '</b>'; // expect: xss
    }
    $post = $_POST;
    foreach (array('dir', 'file') as $name) {
        if (!isset($post[$name])) {
            break;
        }
        $post[$name] = basename($post[$name]);
    }
    unlink('/srv/' . $post['file']); // expect: path_traversal
}
loop_fixed_keys();
