"""Facade, SARIF and headless CLI checks over generated, benign sources."""

import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from zipfile import ZipFile

from codevisor.analysis import scan
from codevisor.analysis.taint_engine import describe_functions, function_id
from codevisor.analysis.vuln_rules import CLASSES
from codevisor.analysis.vuln_scan import (FINDING_TYPES, LEVELS, all_findings, finding_title, finding_type, run_scan,
                                          to_sarif)

PLUGIN = b"""<?php
add_action('wp_ajax_nopriv_cv_search', 'cv_search');
add_action('wp_ajax_nopriv_cv_save', 'cv_save');
function cv_search() {
    global $wpdb;
    $term = $_GET['term'];
    $rows = $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_title = '$term'");
    wp_send_json($rows);
}
function cv_save() {
    update_option('cv_value', $_POST['value']);
}
"""
SAFE = b"""<?php
function cv_safe() {
    check_ajax_referer('cv_safe');
    if (!current_user_can('manage_options')) { wp_die('no'); }
    global $wpdb;
    $id = (int) $_POST['id'];
    $wpdb->get_results($wpdb->prepare("SELECT * FROM t WHERE id = %d", $id));
}
add_action('wp_ajax_cv_safe', 'cv_safe');
"""
SOURCES = [("plugin.php", PLUGIN), ("includes/safe.php", SAFE)]


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = scan.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class FacadeTests(TestCase):
    def setUp(self):
        self.report = run_scan(SOURCES)

    def test_merges_engines_and_counts(self):
        report = self.report
        self.assertEqual(report["schema"], 1)
        self.assertEqual(report["engines"], {"taint": 7, "entry_points": 2})
        classes = {item["class"] for item in report["findings"]}
        self.assertIn("sqli", classes)
        self.assertIn("missing_authorization", classes)
        self.assertEqual(report["counts"]["by_class"], {
            name: sum(item["class"] == name for item in report["findings"]) for name in sorted(classes)})
        self.assertEqual(sum(report["counts"]["by_severity"].values()), len(report["findings"]))
        self.assertEqual(sum(report["counts"]["by_confidence"].values()), len(report["findings"]))
        self.assertEqual(report["entry_summary"].get("wp_ajax_nopriv"), 2)
        self.assertEqual(report["coverage"]["files"], 2)
        self.assertEqual(report["coverage"]["entries"], 3)
        self.assertIsInstance(report["elapsed_ms"], int)
        self.assertFalse(report["truncated"])
        priorities = [item["priority"] for item in report["findings"]]
        self.assertEqual(priorities, sorted(priorities, reverse=True))
        self.assertTrue(all("reachability" in item for item in report["findings"]))
        ids = [item["id"] for item in report["findings"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_guarded_handler_has_no_finding(self):
        self.assertFalse([item for item in self.report["findings"] if item["sink"]["path"] == "includes/safe.php"])

    def test_max_findings_truncates(self):
        report = run_scan(SOURCES, max_findings=1)
        self.assertEqual(len(report["findings"]), 1)
        self.assertTrue(report["truncated"])
        self.assertTrue(any("limited to 1" in text for text in report["limitations"]))


class SarifTests(TestCase):
    def setUp(self):
        self.report = run_scan(SOURCES)
        self.sarif = to_sarif(self.report, tool_version="7")

    def test_structure(self):
        sarif = self.sarif
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual((driver["name"], driver["version"]), ("code-visualizer", "7"))
        rules = {rule["id"]: rule for rule in driver["rules"]}
        self.assertEqual(len(rules), len(driver["rules"]))
        self.assertEqual(len(run["results"]), len(self.report["findings"]))
        for rule in rules.values():
            self.assertTrue(rule["shortDescription"]["text"])
            self.assertIn(rule["defaultConfiguration"]["level"], {"error", "warning", "note"})
            self.assertEqual(len(rule["properties"]["tags"]), 2)
            self.assertTrue(rule["properties"]["tags"][0].startswith("CWE-"))
        for finding, result in zip(self.report["findings"], run["results"], strict=True):
            self.assertEqual(result["ruleId"], finding["rule"])
            self.assertEqual(driver["rules"][result["ruleIndex"]]["id"], finding["rule"])
            self.assertEqual(result["level"], LEVELS[finding["severity"]])
            self.assertEqual(rules[finding["rule"]]["properties"]["tags"], [finding["cwe"], finding["class"]])
            self.assertEqual(result["partialFingerprints"], {"codeVisualizer/v1": finding["id"]})
            self.assertEqual(result["properties"], {"confidence": finding["confidence"],
                                                    "priority": finding["priority"],
                                                    "exposure": finding["reachability"]["exposure"]})
            self.assertEqual(result["message"]["text"], finding_title(finding))
            location = result["locations"][0]["physicalLocation"]
            self.assertEqual(location["artifactLocation"], {"uri": finding["sink"]["path"], "uriBaseId": "SRCROOT"})
            span = finding["sink"]["span"]
            self.assertEqual(location["region"], {
                "startLine": span["start_line"], "endLine": span["end_line"],
                "byteOffset": span["start_byte"], "byteLength": span["end_byte"] - span["start_byte"]})
            related = result["relatedLocations"][0]["physicalLocation"]
            self.assertEqual(related["artifactLocation"]["uri"], finding["source"]["path"])
            steps = result["codeFlows"][0]["threadFlows"][0]["locations"]
            self.assertEqual(len(steps), len(finding["steps"]))
            for step, saved in zip(steps, finding["steps"], strict=True):
                self.assertEqual(step["location"]["message"]["text"], saved["reason"])

    def test_level_mapping_and_json_round_trip(self):
        self.assertEqual(LEVELS, {"high": "error", "medium": "warning", "low": "note"})
        levels = {result["level"] for result in self.sarif["runs"][0]["results"]}
        self.assertIn("error", levels)
        self.assertEqual(json.loads(json.dumps(self.sarif)), self.sarif)

    def test_byte_region_matches_source(self):
        files = dict(SOURCES)
        for finding, result in zip(self.report["findings"], self.sarif["runs"][0]["results"], strict=True):
            region = result["locations"][0]["physicalLocation"]["region"]
            data = files[finding["sink"]["path"]]
            piece = data[region["byteOffset"]:region["byteOffset"] + region["byteLength"]]
            self.assertTrue(piece)
            self.assertEqual(data[:region["byteOffset"]].count(b"\n") + 1, region["startLine"])

    def test_no_source_text_beyond_labels(self):
        text = json.dumps(self.sarif)
        for fragment in ("SELECT * FROM", "post_title", "wp_send_json", "cv_value'", "manage_options"):
            self.assertNotIn(fragment, text)


class NameTests(TestCase):
    def test_every_class_has_a_name(self):
        for name in (*CLASSES, "missing_authorization", "csrf", "protected_content_exposure"):
            kind = finding_type({"class": name, "rule": "php." + name})
            self.assertIn(kind, FINDING_TYPES)
            self.assertEqual(finding_title({"class": name, "rule": "php." + name, "title": f"{kind}: a reaches b"}),
                             f"{kind} - a reaches b")

    def test_names(self):
        for finding, expected in (
                ({"class": "sqli", "rule": "php.sqli", "title": "SQL injection: $_POST['db_prefix'] reaches $mysqli->query"},
                 "SQL injection - $_POST['db_prefix'] reaches $mysqli->query"),
                ({"class": "xss", "rule": "php.xss.stored",
                  "title": "Stored cross-site scripting: $_POST['n'] saved in users.name reaches echo"},
                 "Stored cross-site scripting - $_POST['n'] saved in users.name reaches echo"),
                ({"class": "missing_authorization", "rule": "php.authz.session",
                  "title": "Login check of $_SESSION['id'] does not stop a visitor on PHP 8"},
                 "Missing authorization - Login check of $_SESSION['id'] does not stop a visitor on PHP 8"),
                ({"class": "csrf", "rule": "php.csrf.wp_ajax",
                  "title": "update_option reachable from wp_ajax handler without a nonce check"},
                 "Missing CSRF protection - update_option reachable from wp_ajax handler without a nonce check")):
            saved = dict(finding)
            self.assertEqual(finding_title(finding), expected)
            self.assertEqual(finding, saved)

    def test_scan_keeps_the_saved_title_and_reports_no_general_limit_as_a_notice(self):
        report = run_scan(SOURCES, tables={})
        self.assertTrue(any(item["title"].startswith("SQL injection: ") for item in report["findings"]))
        self.assertEqual(report["notices"], [])
        cut = run_scan(SOURCES, max_findings=1)
        self.assertTrue(cut["notices"])
        self.assertTrue(all("1" in text for text in cut["notices"]), cut["notices"])


class PackageTests(TestCase):
    def test_composer_packages_of_an_application_are_left_out(self):
        bad = b"<?php echo $_GET['a'];"
        sources = [("a.php", bad), ("lib/vendor/autoload.php", b"<?php"), ("lib/vendor/x/y.php", bad),
                   ("lib/vendor/composer/autoload_real.php", b"<?php"), ("vendor/own.php", bad)]
        paths = lambda report: sorted(f["sink"]["path"] for f in report["findings"])
        report = run_scan(sources, tables={})
        self.assertEqual(paths(report), ["a.php", "vendor/own.php"])
        self.assertIn("The Composer packages in lib/vendor/ were not analysed.", report["limitations"])
        self.assertEqual(report["notices"], ["The Composer packages in lib/vendor/ were not analysed."])
        table = b"<?php $cw = array(" + b"600," * 20000 + b");"
        report = run_scan([("a.php", bad), ("font.php", table), ("big.php", table + b" echo $_GET['b'];")], tables={})
        self.assertEqual(paths(report), ["a.php", "big.php"])
        self.assertIn("1 large file(s) that hold only data were not analysed.", report["limitations"])
        self.assertEqual(len(paths(run_scan(sources))), 3)  # a plugin: its packages are a part of it


class CliTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.project = self.root / "project"
        (self.project / "includes").mkdir(parents=True)
        (self.project / "plugin.php").write_bytes(PLUGIN)
        (self.project / "includes" / "safe.php").write_bytes(SAFE)

    def test_directory_text_json_sarif_and_output(self):
        code, out, err = run_cli(str(self.project))
        self.assertEqual((code, err), (1, ""))
        first = out.splitlines()[0]
        self.assertRegex(first, r"^\[\d+\] HIGH/high CWE-89 sqli plugin\.php:7  ")
        self.assertIn("(source plugin.php:6, unauthenticated wp_ajax_nopriv)", first)
        self.assertIn("Coverage: 2 files", out)
        code, out, _ = run_cli(str(self.project), "--format", "json", "--fail-on", "none")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["engines"], {"taint": 7, "entry_points": 2})
        target = self.root / "out.sarif"
        code, out, _ = run_cli(str(self.project), "--format", "sarif", "--output", str(target), "--fail-on", "low")
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(json.loads(target.read_text())["version"], "2.1.0")

    def test_fail_on_thresholds(self):
        self.assertEqual(run_cli(str(self.project), "--fail-on", "none")[0], 0)
        self.assertEqual(run_cli(str(self.project), "--fail-on", "medium")[0], 1)
        clean = self.root / "clean.php"
        clean.write_bytes(b"<?php\necho 'hello';\n")
        code, out, _ = run_cli(str(clean))
        self.assertEqual(code, 0)
        self.assertIn("0 finding(s)", out)

    def test_single_file_uses_basename(self):
        code, out, _ = run_cli(str(self.project / "plugin.php"), "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual({item["sink"]["path"] for item in json.loads(out)["findings"]}, {"plugin.php"})

    def test_zip_target(self):
        archive = self.root / "plugin.zip"
        with ZipFile(archive, "w") as zf:
            zf.writestr("wp-content/plugin.php", PLUGIN)
            zf.writestr("readme.txt", "ignored")
        code, out, _ = run_cli(str(archive), "--format", "json")
        self.assertEqual(code, 1)
        paths = {item["sink"]["path"] for item in json.loads(out)["findings"]}
        self.assertEqual(paths, {"wp-content/plugin.php"})

    def test_input_errors(self):
        self.assertEqual(run_cli(str(self.root / "missing"))[0], 2)
        empty = self.root / "empty"
        empty.mkdir()
        code, _, err = run_cli(str(empty))
        self.assertEqual(code, 2)
        self.assertIn("No PHP source files", err)
        bad = self.root / "bad.zip"
        bad.write_bytes(b"not a zip")
        self.assertEqual(run_cli(str(bad))[0], 2)
        text = self.root / "notes.txt"
        text.write_text("x")
        self.assertEqual(run_cli(str(text))[0], 2)
        self.assertEqual(run_cli(str(self.project), "--max-findings", "0")[0], 2)
        self.assertEqual(run_cli(str(self.project), "--fail-on", "critical")[0], 2)

    def test_directory_walk_skips_symlinks_and_non_php(self):
        (self.project / "notes.txt").write_text("<?php echo $_GET['x'];")
        (self.project / "UPPER.PHP").write_bytes(b"<?php echo 1;")
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "secret.php").write_bytes(b"<?php echo $_GET['leak'];")
        try:
            os.symlink(outside, self.project / "linked", target_is_directory=True)
            os.symlink(outside / "secret.php", self.project / "link.php")
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are unavailable")
        paths = [path for path, _ in scan.read_directory(self.project)]
        self.assertEqual(paths, sorted(paths))
        self.assertEqual(set(paths), {"UPPER.PHP", "includes/safe.php", "plugin.php"})


class ReviewedScanTests(TestCase):
    CODE = (b"<?php\nadd_action('wp_ajax_nopriv_cv', 'cv');\nfunction cv_ok($v){ return lookup($v); }\n"
            b"function cv(){ $v = $_GET['v']; if (cv_ok($v)) { echo $v; } }\n")

    def setUp(self):
        sources = [("p.php", self.CODE)]
        fid = function_id("p.php", self.CODE.index(b"function cv_ok"))
        digest = describe_functions(sources, [fid])[fid]["digest"]
        self.review = {"function_id": fid, "kind": "true_if_safe", "parameter": 0, "classes": ["xss"],
                       "digest": digest}
        self.sources = sources

    def test_suppressed_findings_are_annotated_and_not_counted(self):
        plain = run_scan(self.sources)
        self.assertNotIn("suppressed", plain)
        self.assertNotIn("validators", plain)
        self.assertEqual(all_findings(plain), plain["findings"])
        report = run_scan(self.sources, reviews=[self.review])
        (hidden,) = report["suppressed"]
        self.assertEqual(hidden["class"], "xss")
        self.assertEqual(hidden["reachability"]["exposure"], "unauthenticated")
        self.assertIsInstance(hidden["priority"], int)
        self.assertNotIn(hidden["id"], [f["id"] for f in report["findings"]])
        self.assertNotIn("xss", report["counts"]["by_class"])
        self.assertEqual(all_findings(report), [*report["findings"], hidden])
        self.assertEqual(report["validators"]["applied"], [self.review["function_id"]])

    def test_sarif_suppressions(self):
        report = run_scan(self.sources, reviews=[self.review])
        run = to_sarif(report, tool_version="1")["runs"][0]
        results = {r["partialFingerprints"]["codeVisualizer/v1"]: r for r in run["results"]}
        (hidden,) = report["suppressed"]
        self.assertEqual(results[hidden["id"]]["suppressions"],
                         [{"kind": "external", "justification": "Reviewed validator: cv_ok"}])
        self.assertIn(hidden["rule"], [rule["id"] for rule in run["tool"]["driver"]["rules"]])
        self.assertEqual([r for i, r in results.items() if i != hidden["id"] and "suppressions" in r], [])
        plain = to_sarif(run_scan(self.sources), tool_version="1")["runs"][0]["results"]
        self.assertFalse([r for r in plain if "suppressions" in r])
