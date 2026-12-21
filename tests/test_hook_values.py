"""Bounded constant evaluation of dynamic WordPress registrations (hook_values.py).

Every source here is a small owned WordPress-style snippet written for these
tests. The shapes mirror registration tables seen in public plugins, but no
third-party code is included. Sources are only parsed, never executed.
"""

import unittest

from codevisor.analysis import entry_points

REGISTRY = b"""<?php
class Demo_Ajax {
    private static $actions = array(
        "demo_search" => array("handler" => "Search", "priv" => true, "nopriv" => true),
        "demo_admin_task" => array("handler" => "Admin", "priv" => true, "nopriv" => false),
    );
    public static function registerAll( $custom = false ) {
        foreach ( self::$actions as $action => $data ) {
            self::register( $action, $data['handler'], $data['priv'], $data['nopriv'], $custom );
        }
    }
    public static function register( $action, $handler, $priv = true, $nopriv = true, $custom = false ) {
        if ( !$priv && !$nopriv ) return false;
        $class  = "Demo_" . $handler . "_Handler";
        $prefix = $custom == true ? "DEMO_" : "wp_ajax_";
        if ( !class_exists( $class ) ) return false;
        if ( $priv )
            add_action( $prefix . $action, array( call_user_func( array( $class, 'getInstance' ) ), 'handle' ) );
        if ( $nopriv )
            add_action( $prefix . 'nopriv_' . $action, array( call_user_func( array( $class, 'getInstance' ) ), 'handle' ) );
        return true;
    }
}
"""

HANDLERS = b"""<?php
class Demo_Search_Handler {
    protected static $_instance;
    public static function getInstance() {
        if ( ! ( self::$_instance instanceof self ) ) { self::$_instance = new self(); }
        return self::$_instance;
    }
    public function handle() { echo esc_html( 'results' ); die(); }
}
class Demo_Admin_Handler {
    protected static $_instance;
    public static function getInstance() {
        if ( ! ( self::$_instance instanceof self ) ) { self::$_instance = new self(); }
        return self::$_instance;
    }
    public function handle() { update_option( 'demo_flag', 1 ); }
}
"""

BOOT = b"""<?php
Demo_Ajax::registerAll();
Demo_Ajax::registerAll( true );
"""

CONSTANTS = b"""<?php
define( 'DEMO_CRON', 'demo_cron_tick' );
class Demo_Runner {
    const HOOK = 'demo_runner_tick';
    const TAG = 'demo_box';
    public static function filter_name() { return 'demo_' . 'telemetry'; }
    public function boot() {
        add_action( self::HOOK, array( $this, 'tick' ) );
        add_action( DEMO_CRON, array( $this, 'tick' ) );
        add_filter( self::filter_name(), array( $this, 'tick' ) );
        add_shortcode( self::TAG, array( $this, 'box' ) );
    }
    public function tick() {}
    public function box() { return ''; }
}
"""

HIERARCHY = b"""<?php
abstract class Demo_Async {
    protected $prefix = 'wp';
    protected $action;
    protected $identifier;
    public function __construct() {
        $this->identifier = $this->prefix . '_' . $this->action;
        add_action( 'wp_ajax_' . $this->identifier, array( $this, 'maybe_handle' ) );
        add_action( 'wp_ajax_nopriv_' . $this->identifier, array( $this, 'maybe_handle' ) );
    }
    public function maybe_handle() { update_option( 'demo_queue', time() ); }
}
class Demo_Image_Job extends Demo_Async {
    protected $action = 'demo_image_job';
}
"""

BRANCHES = b"""<?php
class Demo_Filters {
    private static $filters = array(
        array( "filter" => "the_title", "handler" => "Title" ),
        array( "filter" => "the_content", "handler" => array( "Content", "clean" ) ),
    );
    public static function registerAll() {
        foreach ( self::$filters as $data ) {
            self::register( $data['filter'], $data['handler'] );
        }
    }
    public static function register( $filter, $handler ) {
        if ( is_array( $handler ) ) {
            $class = "Demo_" . $handler[0] . "_Filter";
            $method = $handler[1];
        } else {
            $class = "Demo_" . $handler . "_Filter";
            $method = "handle";
        }
        add_filter( $filter, array( new $class(), $method ) );
    }
}
class Demo_Title_Filter { public function handle( $t ) { return $t; } }
class Demo_Content_Filter { public function clean( $c ) { return $c; } public function handle( $c ) { return $c; } }
Demo_Filters::registerAll();
"""

UNKNOWN = b"""<?php
function demo_boot() {
    $hook = get_option( 'demo_hook_name' );
    add_action( $hook, 'demo_cb' );
}
function demo_cb() {}
"""


def entries_for(sources):
    return entry_points.discover_entry_points(sources)


def by_hook(result):
    found = {}
    for entry in result["entries"]:
        found.setdefault(entry["hook"], []).append(entry)
    return found


class RegistrationTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = [("plugin/ajax.php", REGISTRY), ("plugin/handlers.php", HANDLERS),
                       ("plugin/boot.php", BOOT)]
        cls.result = entries_for(cls.sources)
        cls.hooks = by_hook(cls.result)

    def test_unauthenticated_entry_pairs_action_with_its_handler(self):
        (entry,) = self.hooks["wp_ajax_nopriv_demo_search"]
        self.assertEqual(entry["kind"], "wp_ajax_nopriv")
        self.assertIs(entry["unauthenticated"], True)
        self.assertEqual(entry["handler"]["name"], "Demo_Search_Handler::handle")
        self.assertEqual(entry["registration"]["path"], "plugin/ajax.php")
        self.assertEqual(entry["inference"]["hook_expression"], "$prefix . 'nopriv_' . $action")
        self.assertFalse(entry["inference"]["partial"])

    def test_literal_false_guard_drops_unauthenticated_admin_task(self):
        self.assertNotIn("wp_ajax_nopriv_demo_admin_task", self.hooks)
        (entry,) = self.hooks["wp_ajax_demo_admin_task"]
        self.assertEqual(entry["handler"]["name"], "Demo_Admin_Handler::handle")

    def test_caller_argument_selects_custom_prefix(self):
        self.assertIn("DEMO_nopriv_demo_search", self.hooks)
        self.assertIn("DEMO_demo_admin_task", self.hooks)
        self.assertNotIn("DEMO_nopriv_demo_admin_task", self.hooks)

    def test_no_cross_pairing_between_iterations(self):
        for hook, entries in self.hooks.items():
            for entry in entries:
                if "admin_task" in hook:
                    self.assertEqual(entry["handler"]["name"], "Demo_Admin_Handler::handle", hook)
                if "search" in hook:
                    self.assertEqual(entry["handler"]["name"], "Demo_Search_Handler::handle", hook)

    def test_registrations_are_not_diagnostics(self):
        self.assertFalse([d for d in self.result["diagnostics"] if "hook" in d])
        self.assertEqual(self.result["handlers_unresolved"], 0)

    def test_authorization_finding_explains_evaluated_hook(self):
        findings = entry_points.authorization_findings(self.sources, self.result)
        labels = {f["source"]["label"] for f in findings}
        self.assertIn("add_action('wp_ajax_demo_admin_task', …) (hook name evaluated from $prefix . $action)",
                      labels)
        self.assertFalse([f for f in findings if f["severity"] == "high"],
                         "the admin task is not registered for unauthenticated users")

    def test_ids_are_stable(self):
        again = entries_for(self.sources)
        self.assertEqual([e["id"] for e in again["entries"]], [e["id"] for e in self.result["entries"]])


class ConstantTests(unittest.TestCase):
    def test_class_constant_define_and_returned_literal(self):
        hooks = by_hook(entries_for([("c.php", CONSTANTS)]))
        for hook in ("demo_runner_tick", "demo_cron_tick", "demo_telemetry"):
            (entry,) = hooks[hook]
            self.assertEqual(entry["handler"]["name"], "Demo_Runner::tick")
        (shortcode,) = hooks["demo_box"]
        self.assertEqual(shortcode["kind"], "shortcode")
        self.assertEqual(shortcode["handler"]["name"], "Demo_Runner::box")


class PropertyHierarchyTests(unittest.TestCase):
    def test_subclass_property_names_unauthenticated_hook(self):
        sources = [("async.php", HIERARCHY)]
        result = entries_for(sources)
        hooks = by_hook(result)
        (entry,) = hooks["wp_ajax_nopriv_wp_demo_image_job"]
        self.assertIs(entry["unauthenticated"], True)
        self.assertEqual(entry["handler"]["name"], "Demo_Async::maybe_handle")
        self.assertNotIn("wp_ajax_nopriv_wp_", hooks, "a declaration without a default is a placeholder")
        self.assertNotIn("wp_ajax_nopriv_*", hooks)
        (finding,) = [f for f in entry_points.authorization_findings(sources, result) if f["severity"] == "high"]
        self.assertIn("wp_ajax_nopriv_wp_demo_image_job", finding["source"]["label"])


class BranchTests(unittest.TestCase):
    def test_branch_assignments_follow_type_checks_per_iteration(self):
        hooks = by_hook(entries_for([("f.php", BRANCHES)]))
        (title,) = hooks["the_title"]
        (content,) = hooks["the_content"]
        self.assertEqual(title["handler"]["name"], "Demo_Title_Filter::handle")
        self.assertEqual(content["handler"]["name"], "Demo_Content_Filter::clean")


class LimitTests(unittest.TestCase):
    def test_runtime_value_stays_a_diagnostic(self):
        result = entries_for([("u.php", UNKNOWN)])
        self.assertEqual([e for e in result["entries"] if e["kind"] != "script"], [])
        self.assertIn("u.php:4: add_action with non-literal hook name", result["diagnostics"])

    def test_frame_bound_falls_back_to_diagnostic(self):
        names = ", ".join(f"'demo_{i}'" for i in range(40))
        source = f"""<?php
function demo_boot() {{
    foreach ( array( {names} ) as $a ) {{
        foreach ( array( 'wp_ajax_', 'wp_ajax_nopriv_' ) as $p ) {{
            add_action( $p . $a, 'demo_cb' );
        }}
    }}
}}
function demo_cb() {{}}
""".encode()
        result = entries_for([("b.php", source)])
        self.assertEqual(result["entries"], [])
        self.assertIn("b.php:5: add_action with non-literal hook name", result["diagnostics"])


if __name__ == "__main__":
    unittest.main()
