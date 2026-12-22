<?php
// array_map: the callback does not make the value safe for this sink, or cleans the values but not the keys.
function map_callback_names() {
    global $wpdb;
    $names = array_map('esc_html', $_POST['names']);
    $wpdb->query("DELETE FROM t WHERE name IN ('" . implode("','", $names) . "')"); // expect: sqli
    $ids = array_map(function ($id) { return trim($id); }, $_POST['ids']);
    $wpdb->query('DELETE FROM t WHERE id IN (' . implode(',', $ids) . ')'); // expect: sqli
    foreach (array_map('intval', $_POST['count']) as $label => $count) {
        echo '<li>' . $label . '</li>'; // expect: xss
    }
}
map_callback_names();
