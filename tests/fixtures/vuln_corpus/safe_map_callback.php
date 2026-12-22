<?php
// expect-none
// array_map cleans each element before the query uses it.
function safe_map_callback_ids() {
    global $wpdb;
    $ids = array_map('intval', $_POST['ids']);
    $wpdb->query('DELETE FROM t WHERE id IN (' . implode(',', $ids) . ')');
    $more = array_map(function ($id) { return absint($id); }, $_POST['more']);
    $wpdb->query('DELETE FROM t WHERE id IN (' . implode(',', $more) . ')');
    foreach ($ids as $id) {
        echo '<li>' . $id . '</li>';
    }
}
safe_map_callback_ids();
