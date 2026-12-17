<?php
// Owned benign fixture: closures capture taint by value.
$term = $_GET['term'];
add_action('init', function () use ($term) {
    echo '<p>' . $term . '</p>'; // expect: xss
});
$render = fn() => print($term); // expect: xss
