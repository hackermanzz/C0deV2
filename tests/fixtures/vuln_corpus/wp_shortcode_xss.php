<?php
/* Plugin Name: Demo Shortcode (owned fixture) */
add_shortcode('demo_banner', function ($atts) {
    $keyword = get_query_var('kw');
    return '<div>' . $keyword . '</div>';
});
function demo_render_search() {
    $kw = get_query_var('s');
    echo '<p>Results for ' . $kw . '</p>'; // expect: xss
}
function demo_render_cookie() {
    echo '<span>' . $_COOKIE['greeting'] . '</span>'; // expect: xss
}
