<?php
// Owned benign fixture: request data deserialized.
$state = unserialize($_COOKIE['state']); // expect: deserialization
$blob = base64_decode($_POST['blob']);
$obj = unserialize($blob); // expect: deserialization
$opt = maybe_unserialize($_REQUEST['opt']); // expect: deserialization
