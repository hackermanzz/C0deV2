<?php
// Two files declare the same function. A call can reach either one.
function corpus_dup_render($value) {
    echo '<p>' . $value . '</p>'; // expect: xss
}
