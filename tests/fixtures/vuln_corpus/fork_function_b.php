<?php
function corpus_dup_render($value) {
    echo '<p>' . esc_html($value) . '</p>';
}

corpus_dup_render($_GET['text']);
