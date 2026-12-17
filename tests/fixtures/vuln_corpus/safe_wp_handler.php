<?php
// expect-none
// Owned benign fixture: a hardened WordPress ajax handler.
add_action('wp_ajax_safe_search', 'safe_ajax_search');
function safe_ajax_search() {
    global $wpdb;
    check_ajax_referer('safe_search', 'nonce');
    $term = sanitize_text_field(wp_unslash($_POST['term']));
    $limit = absint($_POST['limit']);
    $rows = $wpdb->get_results(
        $wpdb->prepare("SELECT * FROM {$wpdb->prefix}demo WHERE title LIKE %s LIMIT %d", '%' . $wpdb->esc_like($term) . '%', $limit)
    );
    $table = $wpdb->prefix . 'demo';
    $wpdb->query($wpdb->prepare("DELETE FROM $table WHERE id = %d", $_POST['id']));
    echo esc_html($term);
    wp_send_json_success($rows);
}
