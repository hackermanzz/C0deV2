"""Protected post content read by unauthenticated handlers (content_exposure.py).

Every source here is a small owned WordPress-style snippet written for these
tests. Sources are only parsed, never executed.
"""

import unittest

from codevisor.analysis import entry_points
from codevisor.analysis import vuln_scan
from codevisor.analysis.content_exposure import LIMITATIONS, content_findings


def scan(*files):
    sources = [(path, data) for path, data in files]
    entries = entry_points.discover_entry_points(sources)
    return content_findings(sources, entries)


def handler(body, hook="wp_ajax_nopriv_demo_lookup", extra=b""):
    return b"""<?php
add_action('""" + hook.encode() + b"""', 'demo_lookup');
function demo_lookup() {
    global $wpdb;
""" + body + b"""
}
""" + extra


QUERY = b"""    $rows = $wpdb->get_results("SELECT ID, post_title, post_content FROM {$wpdb->posts} WHERE post_status = 'publish'");
    wp_send_json($rows);"""

FILTERED = b"""    $rows = $wpdb->get_results("SELECT ID, post_content FROM {$wpdb->posts} WHERE post_password = ''");
    wp_send_json($rows);"""

CHECKED = b"""    $post = get_post((int) $_POST['id']);
    if (post_password_required($post)) wp_die();
    echo get_post_field('post_content', $post->ID);"""

FIELD = b"""    echo get_post_field('post_content', (int) $_POST['id']);"""

PROPERTY = b"""    foreach (get_posts(array('s' => $_POST['q'])) as $post) {
        echo wp_trim_words($post->post_content, 20);
    }"""

PROPERTY_ARGUMENT = b"""    foreach (get_posts(array('s' => $_POST['q'], 'has_password' => false)) as $post) {
        echo wp_trim_words($post->post_content, 20);
    }"""

PASSWORD_FIELD = b"""    $post = get_post((int) $_POST['id']);
    if (!empty($post->post_password)) wp_die();
    echo $post->post_content;"""

CAPABILITY = b"""    if (!current_user_can('read_private_posts')) wp_die();
""" + QUERY


def setting_selected(default):
    """Autocomplete-style class: a setting selects a remote lookup or a local unfiltered content query."""
    return b"""<?php
add_action('wp_ajax_nopriv_demo_suggest', array(new Demo_Suggest(), 'suggest'));
class Demo_Suggest {
    private $_defaults = array('source' => '""" + default + b"""', 'count' => 10);
    private $_settings = array();
    public function getAttr($attr) {
        if (isset($this->_settings[$attr])) { return $this->_settings[$attr]; }
        if (isset($this->_defaults[$attr])) { return $this->_defaults[$attr]; }
    }
    public function suggest() {
        if ($this->getAttr('source') == 'remote') {
            $result = $this->remote($_GET['q']);
        } else {
            $result = $this->local($_GET['q']);
        }
        wp_send_json($result);
    }
    private function remote($q) { return wp_remote_get('https://suggest.example.test/?q=' . rawurlencode($q)); }
    private function local($q) {
        global $wpdb;
        return $wpdb->get_results($wpdb->prepare("SELECT post_content FROM {$wpdb->posts} WHERE post_status = 'publish' AND post_content LIKE %s", '%' . $q . '%'));
    }
}
"""


def conditional(default_line, mapping_line):
    """A search class whose password filter depends on an option, with literal defaults."""
    return [
        ("search.php", b"""<?php
add_action('wp_ajax_nopriv_demo_search', array('Demo_Search', 'handle'));
class Demo_Search {
    public static function handle() {
        $args = Demo_Options::query_args();
        $query = new Demo_Query($args);
        wp_send_json($query->posts);
    }
}
class Demo_Query {
    public $posts = array();
    public function __construct($args) {
        $this->posts = $this->run($args);
    }
    protected function run($args) {
        global $wpdb;
        $password = '';
        if (!$args['has_password']) {
            $password = " AND ( $wpdb->posts.post_password = '' )";
        }
        return $wpdb->get_results("SELECT ID, $wpdb->posts.post_content FROM $wpdb->posts WHERE 1=1 $password");
    }
}
"""),
        ("options.php", b"""<?php
class Demo_Options {
    public static $defaults = array(
        """ + default_line + b""",
        'results_per_page' => 10,
    );
    public static function query_args() {
        $sd = get_option('demo_search', self::$defaults);
        $args = array('has_password' => false);
        """ + mapping_line + b"""
        return $args;
    }
}
"""),
    ]


DEEP = [
    ("handler.php", b"""<?php
add_action('wp_ajax_nopriv_demo_deep', array('Demo_Deep_Handler', 'handle'));
class Demo_Deep_Handler {
    public static function handle() {
        $runner = new Demo_Runner($_POST['q']);
        echo json_encode($runner->results);
    }
}
class Demo_Runner {
    public $results = array();
    public function __construct($q) {
        $this->results = $this->collect($q);
    }
    private function collect($q) {
        $search = new Demo_Post_Search();
        return $search->search($q);
    }
}
"""),
    ("search.php", b"""<?php
abstract class Demo_Base_Search {
    public function search($q) {
        return $this->do_search($q);
    }
    protected function do_search($q) {}
}
class Demo_Post_Search extends Demo_Base_Search {
    protected function do_search($q) {
        global $wpdb;
        return $wpdb->get_results($wpdb->prepare("SELECT post_content FROM $wpdb->posts WHERE post_title LIKE %s", $q));
    }
}
"""),
]


class DirectReadTests(unittest.TestCase):
    def test_unfiltered_query_in_nopriv_handler(self):
        (finding,) = scan(("a.php", handler(QUERY)))
        self.assertEqual(finding["class"], "protected_content_exposure")
        self.assertEqual(finding["rule"], "php.content.wp_ajax_nopriv")
        self.assertEqual(finding["cwe"], "CWE-862")
        self.assertEqual((finding["severity"], finding["confidence"]), ("medium", "medium"))
        self.assertEqual(finding["password_filter"], "absent")
        self.assertEqual(finding["sink"]["label"], "$wpdb->get_results(…)")
        self.assertEqual(finding["sink"]["span"]["start_line"], 5)
        self.assertEqual(finding["steps"][0]["reason"], "Handler registered via add_action('wp_ajax_nopriv_demo_lookup', …)")
        self.assertEqual(finding["reachability"]["exposure"], "unauthenticated")

    def test_get_post_field_is_a_read(self):
        (finding,) = scan(("a.php", handler(FIELD)))
        self.assertEqual(finding["sink"]["label"], "get_post_field('post_content', …)")
        self.assertEqual(finding["confidence"], "medium")

    def test_property_read_is_low_confidence(self):
        (finding,) = scan(("a.php", handler(PROPERTY)))
        self.assertEqual(finding["sink"]["label"], "$post->post_content")
        self.assertEqual((finding["severity"], finding["confidence"]), ("medium", "low"))

    def test_admin_post_nopriv_and_open_rest_route(self):
        self.assertEqual(len(scan(("a.php", handler(QUERY, hook="admin_post_nopriv_demo_lookup")))), 1)
        rest = b"""<?php
add_action('rest_api_init', function () {
    register_rest_route('demo/v1', '/posts', array('callback' => 'demo_posts', 'permission_callback' => '__return_true'));
});
function demo_posts() {
    global $wpdb;
    return $wpdb->get_results("SELECT post_content FROM {$wpdb->posts}");
}
"""
        (finding,) = scan(("r.php", rest))
        self.assertEqual(finding["rule"], "php.content.rest_route")


class ProtectionTests(unittest.TestCase):
    def test_unconditional_sql_filter(self):
        self.assertEqual(scan(("a.php", handler(FILTERED))), [])

    def test_post_password_required(self):
        self.assertEqual(scan(("a.php", handler(CHECKED))), [])

    def test_post_password_property_check(self):
        self.assertEqual(scan(("a.php", handler(PASSWORD_FIELD))), [])

    def test_literal_has_password_false_argument(self):
        self.assertEqual(scan(("a.php", handler(PROPERTY_ARGUMENT))), [])

    def test_check_in_callee_counts(self):
        extra = b"""function demo_visible($post) { return !post_password_required($post); }
"""
        body = b"""    $post = get_post((int) $_POST['id']);
    if (demo_visible($post)) echo $post->post_content;"""
        self.assertEqual(scan(("a.php", handler(body, extra=extra))), [])

    def test_authenticated_and_capability_guarded_handlers(self):
        self.assertEqual(scan(("a.php", handler(QUERY, hook="wp_ajax_demo_lookup"))), [])
        self.assertEqual(scan(("a.php", handler(CAPABILITY))), [])

    def test_rest_route_with_permission_callback(self):
        rest = b"""<?php
add_action('rest_api_init', function () {
    register_rest_route('demo/v1', '/posts', array('callback' => 'demo_posts',
        'permission_callback' => function () { return current_user_can('edit_posts'); }));
});
function demo_posts() {
    global $wpdb;
    return $wpdb->get_results("SELECT post_content FROM {$wpdb->posts}");
}
"""
        self.assertEqual(scan(("r.php", rest)), [])


class ConditionalFilterTests(unittest.TestCase):
    def test_default_includes_protected_posts(self):
        (finding,) = scan(*conditional(b"'include_protected' => 1",
                                       b"$args['has_password'] = $sd['include_protected'] == 1;"))
        self.assertEqual(finding["password_filter"], "skipped")
        self.assertEqual((finding["severity"], finding["confidence"]), ("medium", "medium"))
        self.assertTrue(finding["title"].startswith("Password-protected posts included by default"))
        reasons = [step["reason"] for step in finding["steps"]]
        self.assertIn("Password filter applied only when !$args['has_password'] holds; by default it is skipped",
                      reasons)
        self.assertIn("Default from $args['has_password'] = $sd['include_protected'] == 1", reasons)
        self.assertIn("Default from 'include_protected' => 1", reasons)
        self.assertLess(reasons.index("Default from $args['has_password'] = $sd['include_protected'] == 1"),
                        reasons.index("Default from 'include_protected' => 1"))

    def test_default_excludes_protected_posts(self):
        (finding,) = scan(*conditional(b"'show_protected' => 0",
                                       b"$args['has_password'] = $sd['show_protected'];"))
        self.assertEqual(finding["password_filter"], "applied")
        self.assertEqual((finding["severity"], finding["confidence"]), ("low", "low"))

    def test_runtime_condition_is_unknown(self):
        (finding,) = scan(*conditional(b"'results_cap' => 5",
                                       b"$args['has_password'] = get_option('demo_include_protected');"))
        self.assertEqual(finding["password_filter"], "unknown")
        self.assertEqual((finding["severity"], finding["confidence"]), ("medium", "low"))

    def test_disagreeing_defaults_are_unknown(self):
        files = conditional(b"'include_protected' => 1", b"$args['has_password'] = $sd['include_protected'];")
        files.append(("other.php", b"<?php $legacy = array('include_protected' => 0);\n"))
        (finding,) = scan(*files)
        self.assertEqual(finding["password_filter"], "unknown")


class CallGraphTests(unittest.TestCase):
    def test_constructor_typed_local_and_override(self):
        (finding,) = scan(*DEEP)
        self.assertEqual(finding["sink"]["path"], "search.php")
        calls = [step["reason"] for step in finding["steps"] if step["reason"].startswith("Calls ")]
        self.assertEqual(calls, ["Calls new Demo_Runner", "Calls $this->collect", "Calls $search->search",
                                 "Calls $this->do_search"])
        self.assertTrue(finding["interprocedural"])
        self.assertIn("The content read is 4 call hop(s) from the handler in the extended call graph.",
                      finding["limitations"])


class ScanIntegrationTests(unittest.TestCase):
    def test_run_scan_merges_findings_and_limitations(self):
        report = vuln_scan.run_scan([("a.php", handler(QUERY))])
        classes = [item["class"] for item in report["findings"]]
        self.assertIn("protected_content_exposure", classes)
        for text in LIMITATIONS:
            self.assertIn(text, report["limitations"])
        sarif = vuln_scan.to_sarif(report, tool_version="test")
        rules = {rule["id"]: rule for rule in sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(rules["php.content.wp_ajax_nopriv"]["shortDescription"]["text"],
                         "Protected content exposure (CWE-862)")

    def test_finding_ids_are_stable(self):
        first = scan(("a.php", handler(QUERY)))
        second = scan(("a.php", handler(QUERY)))
        self.assertEqual([item["id"] for item in first], [item["id"] for item in second])


class SettingSelectedReadTests(unittest.TestCase):
    def test_read_behind_non_default_setting_is_low(self):
        (finding,) = scan(("sug.php", setting_selected(b"remote")))
        self.assertEqual((finding["severity"], finding["confidence"], finding["read_path"]), ("low", "low", "disabled"))
        reasons = [step["reason"] for step in finding["steps"]]
        self.assertTrue(any("by default it is not reached" in reason for reason in reasons), reasons)
        self.assertTrue(any("'source' => 'remote'" in reason for reason in reasons), reasons)

    def test_read_on_default_path_stays_medium(self):
        (finding,) = scan(("sug.php", setting_selected(b"local")))
        self.assertEqual((finding["severity"], finding["read_path"]), ("medium", "enabled"))

    def test_other_unguarded_call_site_keeps_read_reachable(self):
        source = setting_selected(b"remote").replace(
            b"""            $result = $this->remote($_GET['q']);""",
            b"""            $result = $this->local($_GET['q']);""")
        (finding,) = scan(("sug.php", source))
        self.assertEqual((finding["severity"], finding["read_path"]), ("medium", "enabled"))

    def test_second_caller_keeps_read_reachable(self):
        source = setting_selected(b"remote").replace(
            b"""        wp_send_json($result);""",
            b"""        wp_send_json(array($result, $this->extra($_GET['q'])));
    }
    private function extra($q) {
        return $this->local($q);""")
        (finding,) = scan(("sug.php", source))
        self.assertNotEqual(finding["read_path"], "disabled")

    def test_same_key_in_another_class_does_not_decide(self):
        other = b"""<?php
class Unrelated { public function args() { return array('source' => 'local'); } }
"""
        (finding,) = scan(("sug.php", setting_selected(b"remote")), ("other.php", other))
        self.assertEqual(finding["read_path"], "disabled")


if __name__ == "__main__":
    unittest.main()
