"""Evidence bundles for triage: contents, guards, size trimming and determinism."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from codevisor.review import triage_bundle
from codevisor.analysis import vuln_scan

HANDLER = b"""<?php
add_action('wp_ajax_nopriv_demo_search', 'demo_search');
function demo_search() {
    $term = $_POST['term'];
    demo_run_query($term);
}
function demo_guarded() {
    if (!current_user_can('manage_options')) wp_die();
    global $wpdb;
    $wpdb->query("DELETE FROM t WHERE id = " . $_GET['id']);
}
add_action('wp_ajax_demo_guarded', 'demo_guarded');
function demo_inside_if() {
    global $wpdb;
    if (is_numeric($_GET['n'])) {
        $wpdb->query("DELETE FROM t WHERE id = " . $_GET['n']);
    }
}
add_action('wp_ajax_demo_inside', 'demo_inside_if');
"""

DB = b"""<?php
function demo_run_query($term) {
    global $wpdb;
    $wpdb->query("SELECT * FROM t WHERE n = '" . $term . "'");
}
"""

OTHER = b"<?php\nfunction other() { return 1; }\n"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class BundleFixture(unittest.TestCase):
    files = {"plugin/handler.php": HANDLER, "plugin/db.php": DB}

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.folder = Path(cls.tmp.name)
        for path, data in cls.files.items():
            target = cls.folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        # an on-disk file whose saved digest no longer matches
        (cls.folder / "plugin" / "changed.php").write_bytes(b"<?php // edited after the scan\n")
        report = vuln_scan.run_scan(list(cls.files.items()))
        report["sources"] = {path: digest(data) for path, data in cls.files.items()}
        report["sources"]["plugin/changed.php"] = digest(OTHER)
        cls.report = report

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def finding(self, rule, path, line):
        for item in self.report["findings"]:
            if item["rule"] == rule and item["sink"]["path"] == path and item["sink"]["span"]["start_line"] == line:
                return item
        self.fail(f"no {rule} finding at {path}:{line}")

    def bundle(self, finding):
        return triage_bundle.build_bundle(self.folder, self.report, finding["id"])


class ContentTests(BundleFixture):
    def test_interprocedural_sqli_bundle(self):
        finding = self.finding("php.sqli.wpdb_query", "plugin/db.php", 4)
        bundle = self.bundle(finding)
        self.assertEqual(bundle["schema"], 1)
        self.assertEqual(bundle["finding"], finding)
        self.assertEqual(sorted(bundle["files"]), ["plugin/db.php", "plugin/handler.php"])
        db = bundle["files"]["plugin/db.php"]
        self.assertEqual(db["text"].encode(), DB)
        self.assertEqual((db["sha256"], db["lines"], db["partial"], db["windows"]),
                         (digest(DB), 5, False, None))
        names = {f["name"]: f for f in bundle["functions"]}
        self.assertIn("demo_run_query", names)
        self.assertIn("demo_search", names)
        run = names["demo_run_query"]
        self.assertEqual((run["key"], run["path"], run["start_line"], run["end_line"], run["class"]),
                         ("plugin/db.php::demo_run_query", "plugin/db.php", 2, 5, None))
        self.assertEqual(run["signature"], "function demo_run_query($term)")
        self.assertEqual(bundle["scope_key"], run["key"])
        link = [c for c in bundle["calls"] if c["caller"] == "plugin/handler.php::demo_search"
                and c["spelling"] == "demo_run_query"]
        self.assertEqual(len(link), 1)
        self.assertEqual((link[0]["callee"], link[0]["path"], link[0]["line"]),
                         ("plugin/db.php::demo_run_query", "plugin/handler.php", 5))
        sink_call = [c for c in bundle["calls"] if c["spelling"] == "$wpdb->query" and c["path"] == "plugin/db.php"]
        self.assertEqual(sink_call[0]["callee"], None)
        kinds = [e["kind"] for e in bundle["entries"]]
        self.assertEqual(kinds, ["wp_ajax_nopriv"])
        self.assertEqual(bundle["entries"][0]["handler"]["name"], "demo_search")
        self.assertNotIn("reach", bundle["entries"][0])
        self.assertFalse(bundle["truncated"])
        self.assertEqual(bundle["guards"], [])
        json.dumps(bundle)

    def test_digest_mismatch_is_recorded_and_skipped(self):
        bundle = self.bundle(self.finding("php.sqli.wpdb_query", "plugin/db.php", 4))
        self.assertNotIn("plugin/changed.php", bundle["files"])
        self.assertTrue(any("plugin/changed.php" in text and "digest" in text for text in bundle["limitations"]))

    def test_early_exit_guard_dominates(self):
        finding = self.finding("php.sqli.wpdb_query", "plugin/handler.php", 10)
        guards = self.bundle(finding)["guards"]
        exits = [g for g in guards if g["kind"] == "early_exit"]
        self.assertEqual(len(exits), 1)
        guard = exits[0]
        self.assertEqual((guard["path"], guard["line"], guard["exits"], guard["dominates_sink"]),
                         ("plugin/handler.php", 8, True, True))
        self.assertEqual(guard["scope"], "plugin/handler.php::demo_guarded")
        self.assertIn("current_user_can('manage_options')", guard["text"])
        self.assertLessEqual(len(guard["text"]), 200)
        # the known-guard call inside the if condition is not reported a second time
        self.assertEqual(len(guards), 1)

    def test_sink_inside_condition_body(self):
        finding = next((f for f in self.report["findings"] if f["sink"]["path"] == "plugin/handler.php"
                        and f["sink"]["span"]["start_line"] == 16 and f["class"] == "sqli"), None)
        if finding is None:
            self.skipTest("the taint engine did not report the is_numeric-guarded query")
        guards = self.bundle(finding)["guards"]
        inside = [g for g in guards if g["kind"] == "condition" and g["line"] == 15]
        self.assertEqual(len(inside), 1)
        self.assertTrue(inside[0]["dominates_sink"])
        self.assertFalse(inside[0]["exits"])
        self.assertIn("is_numeric", inside[0]["text"])

    def test_authorization_finding_bundle(self):
        finding = self.finding("php.csrf.wp_ajax", "plugin/handler.php", 10)
        bundle = self.bundle(finding)
        self.assertEqual([e["kind"] for e in bundle["entries"]], ["wp_ajax"])
        self.assertEqual(bundle["entries"][0]["guards"]["capability"][0]["path"], "plugin/handler.php")

    def test_unknown_finding(self):
        with self.assertRaises(KeyError):
            triage_bundle.build_bundle(self.folder, self.report, "Fnope")

    def test_deterministic(self):
        finding = self.finding("php.sqli.wpdb_query", "plugin/db.php", 4)
        first = json.dumps(self.bundle(finding), sort_keys=False)
        second = json.dumps(self.bundle(finding), sort_keys=False)
        self.assertEqual(first, second)


class SourceCalleeTests(unittest.TestCase):
    FILES = {
        "plugin/page.php": b"""<?php
add_action('admin_menu', 'demo_page');
function demo_page() {
    $args = array('ip' => $_GET['ip']);
    $sql = Helper::build_where($args);
    Store::fetch($sql);
}
""",
        "plugin/helper.php": b"""<?php
class Helper {
    public static function build_where($args) {
        return "WHERE ip = '" . $args['ip'] . "'";
    }
}
""",
        "plugin/store.php": b"""<?php
class Store {
    public static function fetch($where) {
        global $wpdb;
        return $wpdb->get_results("SELECT * FROM t " . $where);
    }
}
""",
    }

    def test_callee_of_source_function_is_in_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            for path, data in self.FILES.items():
                target = Path(tmp) / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            report = vuln_scan.run_scan(list(self.FILES.items()))
            report["sources"] = {path: digest(data) for path, data in self.FILES.items()}
            finding = next(f for f in report["findings"]
                           if f["class"] == "sqli" and f["sink"]["path"] == "plugin/store.php")
            self.assertEqual(finding["source"]["path"], "plugin/page.php")
            bundle = triage_bundle.build_bundle(Path(tmp), report, finding["id"])
        self.assertIn("plugin/helper.php::Helper::build_where", {f["key"] for f in bundle["functions"]})
        self.assertIn("plugin/helper.php", bundle["files"])


class SizeCapTests(unittest.TestCase):
    def test_partial_windows_keep_real_line_numbers(self):
        filler = b"".join(b"// filler line %d with padding text to add weight\n" % i for i in range(1, 400))
        db = b"<?php\n" + filler + b"function big_query($term) {\n    global $wpdb;\n" \
             b"    $wpdb->query(\"SELECT * FROM t WHERE n = '\" . $term . \"'\");\n}\n" + filler
        handler = b"<?php\nadd_action('wp_ajax_nopriv_big', 'big_handler');\n" \
                  b"function big_handler() { big_query($_POST['t']); }\n"
        files = {"plugin/db.php": db, "plugin/handler.php": handler}
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "plugin").mkdir()
            for path, data in files.items():
                (folder / path).write_bytes(data)
            report = vuln_scan.run_scan(list(files.items()))
            report["sources"] = {path: digest(data) for path, data in files.items()}
            finding = next(f for f in report["findings"] if f["class"] == "sqli")
            sink_line = finding["sink"]["span"]["start_line"]
            self.assertEqual(db.split(b"\n")[sink_line - 1].strip()[:12], b"$wpdb->query")
            original = triage_bundle.MAX_BUNDLE_BYTES
            triage_bundle.MAX_BUNDLE_BYTES = 30000
            try:
                bundle = triage_bundle.build_bundle(folder, report, finding["id"])
            finally:
                triage_bundle.MAX_BUNDLE_BYTES = original
        entry = bundle["files"]["plugin/db.php"]
        self.assertTrue(entry["partial"])
        self.assertTrue(bundle["truncated"])
        self.assertEqual(entry["lines"], db.count(b"\n"))
        self.assertTrue(any(lo <= sink_line <= hi for lo, hi in entry["windows"]))
        lines = entry["text"].split("\n")
        self.assertEqual(len(lines), entry["lines"] + 1)
        self.assertIn("$wpdb->query", lines[sink_line - 1])
        self.assertEqual(lines[sink_line - 1], db.decode().split("\n")[sink_line - 1])
        outside = next(n for n in range(1, entry["lines"] + 1)
                       if not any(lo <= n <= hi for lo, hi in entry["windows"]))
        self.assertEqual(lines[outside - 1], "")
        self.assertLessEqual(len(json.dumps(bundle, separators=(",", ":")).encode()), 30000)
        self.assertTrue(any("partial" in text for text in bundle["limitations"]))
        # the small handler file still fits whole
        self.assertFalse(bundle["files"]["plugin/handler.php"]["partial"])


class BatchTests(BundleFixture):
    def test_batch_bundles_equal_single_bundles_byte_for_byte(self):
        ids = [item["id"] for item in self.report["findings"]]
        self.assertGreater(len(ids), 1)
        batch = triage_bundle.build_bundles(self.folder, self.report, ids)
        self.assertEqual(list(batch), ids)
        for ident in ids:
            single = triage_bundle.build_bundle(self.folder, self.report, ident)
            self.assertEqual(json.dumps(batch[ident], sort_keys=True), json.dumps(single, sort_keys=True))
            self.assertEqual(json.dumps(batch[ident]), json.dumps(single))

    def test_batch_rejects_unknown_id(self):
        with self.assertRaises(KeyError):
            triage_bundle.build_bundles(self.folder, self.report, ["Fffffffffffffffff"])


if __name__ == "__main__":
    unittest.main()
