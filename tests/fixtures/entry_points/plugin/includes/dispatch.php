<?php
class Dispatch_Store {
    public function save($data) {
        global $wpdb;
        $wpdb->update('dispatch_settings', $data, array('id' => 1));
    }
}

class Dispatch_Unrelated {
    public function save($data) {
        return $data;
    }
}

class Dispatch_Admin {
    private $store;

    public function __construct() {
        $this->store = new Dispatch_Store();
    }

    public function dispatch_ajax() {
        $fn = isset($_REQUEST['function']) ? sanitize_text_field($_REQUEST['function']) : null;
        if ($fn !== null && is_callable(array($this, $fn))) {
            $this->$fn();
        }
        wp_die();
    }

    public function dispatch_save_settings() {
        $this->store->save($_POST);
    }

    public function dispatch_get_key() {
        check_ajax_referer('dispatch-nonce', 'nonce');
        $key = get_option('dispatch_key');
        wp_send_json_success(array('api_key' => $key));
    }

    public function dispatch_guarded_update() {
        if (!current_user_can('manage_options')) {
            wp_die();
        }
        update_option('dispatch_guarded', 1);
    }

    private function dispatch_private_update() {
        update_option('dispatch_private', 1);
    }
}

$dispatch_admin = new Dispatch_Admin();
add_action('wp_ajax_dispatch_ajax', array($dispatch_admin, 'dispatch_ajax'));
add_action('wp_ajax_nopriv_dispatch_ajax', array($dispatch_admin, 'dispatch_ajax'));
