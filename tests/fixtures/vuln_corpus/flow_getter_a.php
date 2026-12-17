<?php
// Owned benign fixture: wrapper getters returning request data.
function flow_param_id() {
    return $_GET['id'];
}
function flow_param($key) {
    return isset($_POST[$key]) ? $_POST[$key] : '';
}
