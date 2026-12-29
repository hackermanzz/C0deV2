"""Stored cross-site scripting in the scan: project record, reachability, reports, dynamic test and fixture."""

import copy
import io
import json
import shutil
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from codevisor.analysis import scan
from codevisor.analysis.entry_points import annotate_findings
from codevisor.analysis.stored_values import Database
from codevisor.analysis.vuln_scan import run_scan, to_sarif
from codevisor.pipeline import backend, explorer_artifacts
from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox import finding_confirm
from codevisor.sandbox.site_sandbox import PROJECT_NAME, declared_tables, read_record, record_project

FIXTURE = Path(__file__).parent / "fixtures" / "standalone" / "stored-tests"


def span(start):
    return {"start_byte": start, "end_byte": start + 5, "start_line": start // 100 + 1, "end_line": start // 100 + 1}


def scope(path):
    return {"path": path, "name": path, "kind": "file", "span": {"start_byte": 0, "end_byte": 1000}}


def source(path, start=10):
    return {"path": path, "span": span(start), "kind": "request", "label": "$_POST['a']"}


def entry(path, unauthenticated=True, assumed=False, **extra):
    item = {"path": path, "span": {"start_byte": 0, "end_byte": 1000}, "hops": 0, "main_only": False,
            "guesses": ["a guess"]}
    return {"id": "E-" + path, "kind": "script", "hook": None, "route": None, "unauthenticated": unauthenticated,
            "guards": {}, "reach": [{**item, "path": "other.php"}] if assumed else [item],
            "assumed_reach": [item] if assumed else [], **extra}


def write(path, confidence="medium", start=100, **extra):
    return {"path": path, "span": span(start), "scope": scope(path), "source": source(path),
            "steps": [{"path": path, "span": span(start), "reason": "from " + path}], "sanitizers": [path],
            "confidence": confidence, "interprocedural": False, "limitations": ["limit of " + path],
            "title": "title of " + path, **extra}


def stored_finding(*writes, output="out.php"):
    first = writes[0]
    return {"id": "F0123456789abcdef", "rule": "php.xss.stored", "class": "xss", "cwe": "CWE-79",
            "severity": "medium", "sink": {"path": output, "span": span(500), "name": "echo"},
            "scope": scope(output),
            **{key: first[key] for key in ("source", "steps", "sanitizers", "confidence", "interprocedural",
                                           "limitations", "title")},
            "stored": {"table": "users", "column": "billingAddress", "type": "text",
                       "read": {"path": output, "span": span(400)}, "writes": list(writes), "writes_omitted": 0}}


def annotate(finding, *entries):
    return annotate_findings({"findings": [finding]}, {"entries": list(entries)})["findings"][0]


class AnnotationTests(unittest.TestCase):
    def test_the_finding_takes_the_flow_and_reachability_of_the_write_that_is_easiest_to_reach(self):
        finding = stored_finding(write("admin.php"), write("open.php"))
        result = annotate(finding, entry("admin.php", False), entry("open.php", True), entry("out.php", False))
        writes = result["stored"]["writes"]
        self.assertEqual([item["path"] for item in writes], ["open.php", "admin.php"])
        self.assertEqual([item["reachability"]["exposure"] for item in writes], ["unauthenticated", "authenticated"])
        self.assertEqual(result["reachability"], writes[0]["reachability"])
        self.assertEqual(result["stored"]["output_reachability"]["exposure"], "authenticated")
        self.assertEqual((result["title"], result["limitations"], result["sanitizers"], result["steps"][0]["reason"],
                          result["source"]["path"]),
                         ("title of open.php", ["limit of open.php"], ["open.php"], "from open.php", "open.php"))
        self.assertEqual(result["priority"], 30 + 15 + 25)
        for item in writes:
            self.assertEqual(set(item), {"path", "span", "source", "steps", "confidence", "reachability"})
        self.assertIn("scope", finding["stored"]["writes"][0])  # the input is not changed

    def test_writes_are_ordered_by_confidence_then_exposure_then_place(self):
        finding = stored_finding(write("b.php", "low"), write("c.php", start=200), write("a.php", start=300),
                                 write("a.php", start=100))
        result = annotate(finding, entry("b.php", True), entry("a.php", False), entry("c.php", False))
        self.assertEqual([(item["path"], item["span"]["start_byte"]) for item in result["stored"]["writes"]],
                         [("a.php", 100), ("a.php", 300), ("c.php", 200), ("b.php", 100)])
        self.assertEqual((result["confidence"], result["priority"]), ("medium", 30 + 15 + 10))

    def test_the_source_of_a_write_adds_no_entry_to_the_output(self):
        finding = stored_finding(write("open.php"))
        # A source span in the output file must not count for the output.
        finding["source"] = finding["stored"]["writes"][0]["source"]
        result = annotate(finding, entry("open.php", True))
        self.assertEqual(result["stored"]["output_reachability"], {"entries": [], "exposure": "unknown"})
        self.assertEqual(result["reachability"]["exposure"], "unauthenticated")

    def test_an_output_in_the_write_page_keeps_its_own_entries(self):
        result = annotate(stored_finding(write("a.php"), output="out.php"), entry("out.php", True))
        self.assertEqual(result["reachability"]["exposure"], "unknown")
        self.assertEqual(result["stored"]["output_reachability"]["exposure"], "unauthenticated")

    def test_a_write_that_runs_only_with_a_session_needs_a_login(self):
        guarded = entry("a.php", True, session_spans=[{"path": "a.php", "span": {"start_byte": 90, "end_byte": 200}}])
        result = annotate(stored_finding(write("a.php")), guarded)
        self.assertEqual(result["reachability"]["exposure"], "authenticated")
        result = annotate(stored_finding(write("a.php", start=300)), guarded)
        self.assertEqual(result["reachability"]["exposure"], "unauthenticated")

    def test_an_output_that_runs_only_with_a_session_needs_a_login(self):
        guarded = entry("out.php", True,
                        session_spans=[{"path": "out.php", "span": {"start_byte": 450, "end_byte": 600}}])
        result = annotate(stored_finding(write("a.php")), entry("a.php"), guarded)
        self.assertEqual(result["stored"]["output_reachability"]["exposure"], "authenticated")
        self.assertEqual(result["reachability"]["exposure"], "unauthenticated")

    def test_only_an_assumed_write_gets_the_note(self):
        result = annotate(stored_finding(write("a.php")), entry("a.php", assumed=True))
        self.assertEqual(result["reachability"]["exposure"], "possibly_unauthenticated")
        self.assertEqual(result["limitations"][0], "limit of a.php")
        self.assertIn("a guess", result["limitations"][1])
        self.assertEqual(annotate(stored_finding(write("a.php")), entry("a.php"))["limitations"], ["limit of a.php"])


class RunScanTests(unittest.TestCase):
    PAGE = b"<?php\n$c = mysqli_connect('h','u','p','d');\nmysqli_query($c, 'SELECT a FROM t');\n"

    def database(self, **options):
        seen = []

        def fake(sources, **kwargs):
            seen.append(kwargs["database"])
            return {"findings": [], "suppressed": [], "validators": [], "limitations": [], "diagnostics": [],
                    "coverage": {}, "engine_version": 6}

        with patch("codevisor.analysis.vuln_scan.scan_project", fake):
            run_scan([("a.php", self.PAGE)], **options)
        return seen[0]

    def test_tables_none_means_no_standalone_application(self):
        self.assertIsNone(self.database())
        self.assertIsNone(self.database(tables=None))

    def test_tables_give_a_database_with_the_statement_reader(self):
        for tables in ({}, {"t": [["a", "text"]]}):
            database = self.database(tables=tables)
            self.assertIsInstance(database, Database)
            self.assertEqual(database.tables, tables)
            self.assertEqual(database.read("a.php", self.PAGE.index(b"mysqli_query")), ["SELECT a FROM t"])

    def test_suppressed_stored_findings_are_annotated_too(self):
        def fake(sources, **kwargs):
            return {"findings": [], "suppressed": [stored_finding(write("a.php"), output="b.php")], "validators": [],
                    "limitations": [], "diagnostics": [], "coverage": {}, "engine_version": 6}

        with patch("codevisor.analysis.vuln_scan.scan_project", fake):
            report = run_scan([("a.php", self.PAGE), ("b.php", self.PAGE)], reviews=[], tables={})
        self.assertEqual(report["suppressed"][0]["stored"]["output_reachability"]["exposure"], "unauthenticated")


class OutputPageTests(unittest.TestCase):
    """A page that only prints a stored value reads no request value, so it is no entry point of the other findings."""
    WRITE = "<?php mysqli_query($c, \"insert into t(a) values('\" . $_POST['a'] . \"')\");"
    LIST = "<?php %s $q = mysqli_query($c, 'select a from t'); $r = mysqli_fetch_array($q); echo $r['a'];"

    def output(self, **files):
        sources = [(name + ".php", text.encode()) for name, text in {"write": self.WRITE, **files}.items()]
        report = run_scan(sources, tables={})
        plain = run_scan(sources)
        self.assertEqual(report["entry_summary"], plain["entry_summary"])
        self.assertEqual(report["coverage"]["entries"], plain["coverage"]["entries"])
        found = [item for item in report["findings"] if "stored" in item]
        self.assertEqual([item["sink"]["path"] for item in found], ["list.php"])
        return found[0]["stored"]["output_reachability"]

    def test_a_page_that_only_prints(self):
        reach = self.output(list=self.LIST % "")
        self.assertEqual((reach["exposure"], [entry["kind"] for entry in reach["entries"]]), ("unauthenticated", ["script"]))
        reach = self.output(list=self.LIST % "$page = $_GET['page'];")  # an entry point already
        self.assertEqual(len(reach["entries"]), 1)

    def test_its_login_check_counts(self):
        guard = "session_start(); if (!isset($_SESSION['id'])) { header('Location: login.php'); exit; }"
        login = "<?php session_start(); if ($_POST['password'] == secret()) { $_SESSION['id'] = 1; }"
        self.assertEqual(self.output(list=self.LIST % guard, login=login)["exposure"], "authenticated")

    def test_a_file_that_another_file_includes_is_no_page(self):
        for include in ("include 'list.php';", "require_once(__DIR__ . '/list.php');"):
            self.assertEqual(self.output(list=self.LIST % "", index="<?php " + include),
                             {"entries": [], "exposure": "unknown"})

    def test_a_file_that_refuses_a_direct_request_is_no_page(self):
        guard = "if (!defined('ABSPATH')) exit;"
        self.assertEqual(self.output(list=self.LIST % guard)["exposure"], "unknown")


class SarifTests(unittest.TestCase):
    def results(self, finding):
        return to_sarif({"findings": [finding]}, tool_version="1")["runs"][0]["results"][0]

    def test_a_stored_finding_shows_the_write(self):
        result = self.results(annotate(stored_finding(write("a.php")), entry("a.php")))
        self.assertEqual(result["properties"]["storedIn"], "users.billingAddress")
        self.assertEqual([item["id"] for item in result["relatedLocations"]], [0, 1])
        second = result["relatedLocations"][1]
        self.assertEqual(second["message"]["text"], "Stored in users.billingAddress")
        self.assertEqual((second["physicalLocation"]["artifactLocation"]["uri"],
                          second["physicalLocation"]["region"]["byteOffset"]), ("a.php", 100))

    def test_another_finding_is_unchanged(self):
        finding = annotate(stored_finding(write("a.php")), entry("a.php"))
        del finding["stored"]
        result = self.results(finding)
        self.assertNotIn("storedIn", result["properties"])
        self.assertEqual(len(result["relatedLocations"]), 1)


class DynamicTestTests(unittest.TestCase):
    def finding(self):
        return {"id": "F1", "class": "xss", "reachability": {"entries": [
            {"id": "E1", "kind": "script", "unauthenticated": True}]},
            "source": {"path": "a.php"}, "sink": {"path": "a.php"}}

    def test_a_stored_finding_is_not_testable(self):
        plain = self.finding()
        stored = {**plain, "stored": {}}
        self.assertTrue(cp.is_testable(plain, True))
        self.assertIsNone(finding_confirm._local_reason(plain, True))
        for standalone in (True, False):
            self.assertEqual(cp.oracles_for(stored, standalone), ())
            self.assertFalse(cp.is_testable(stored, standalone))
            self.assertEqual(finding_confirm._local_reason(stored, standalone),
                             ("no_oracle", "The dynamic test for stored cross-site scripting is not built yet."))
        self.assertTrue(cp.oracles_for(plain))

    def test_the_automatic_run_leaves_it_out(self):
        report = {"findings": [{**self.finding(), "stored": {}}]}
        triage = {"findings": {"F1": {"state": "done", "verdict": {"verdict": "likely_true_positive"}}}}
        self.assertEqual(finding_confirm.select_candidates(report, triage, None, standalone=True), [])
        del report["findings"][0]["stored"]
        self.assertEqual(finding_confirm.select_candidates(report, triage, None, standalone=True), ["F1"])


class DeclaredTablesTests(unittest.TestCase):
    """The tables that the scan gets: from the retained upload, by the type and the file of the project record."""

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder)
        with zipfile.ZipFile(self.folder / "app.zip", "w") as archive:
            archive.writestr("a.sql", "CREATE TABLE `t` (`a` varchar(8));")
            archive.writestr("b.sql", "CREATE TABLE `t` (`a` int(11));")
        backend._record_upload(str(self.folder / "app.zip"))

    def tables(self, detected="standalone", choice="automatic", sql=(("state", "found"), ("file", "a.sql")), **settings):
        app = {"sql": dict(sql)} if isinstance(sql, tuple) else sql
        record = {"schema": 1, "archive_sha256": "0" * 64, "detected": {"type": detected}, "choice": choice,
                  "settings": settings, "app": app}
        (self.folder / PROJECT_NAME).write_text(json.dumps(record), encoding="utf-8")
        return declared_tables(self.folder)

    def test_only_a_standalone_application_has_tables(self):
        self.assertIsNone(declared_tables(self.folder))  # no record
        self.assertEqual(self.tables(), {"t": [["a", "varchar(8)"]]})
        self.assertIsNone(self.tables("wordpress_plugin"))
        self.assertIsNone(self.tables("unsupported"))

    def test_the_owners_choices_count(self):
        self.assertEqual(self.tables("wordpress_plugin", "standalone"), {"t": [["a", "varchar(8)"]]})
        self.assertIsNone(self.tables("standalone", "wordpress_plugin"))
        self.assertEqual(self.tables(sql_file="b.sql"), {"t": [["a", "int(11)"]]})
        self.assertEqual(self.tables(sql_file=""), {})  # an empty database

    def test_several_files_and_no_choice(self):
        self.assertEqual(self.tables(sql=(("state", "ask"), ("file", None))), {})

    def test_a_damaged_record_or_upload_gives_no_tables(self):
        for app in (None, {}, {"sql": None}, {"sql": {}}, {"sql": []}):
            with self.subTest(app=app), self.assertLogs("codevisor.sandbox.site_sandbox", "WARNING"):
                self.assertEqual(self.tables(sql=app), {})
        with self.assertLogs("codevisor.sandbox.site_sandbox", "WARNING"):
            self.assertEqual(self.tables(sql_file="missing.sql"), {})
        with (self.folder / "app.zip").open("ab") as archive:
            archive.write(b"changed")
        with self.assertLogs("codevisor.sandbox.site_sandbox", "WARNING"):
            self.assertEqual(self.tables(), {})
        (self.folder / PROJECT_NAME).write_text("{", encoding="utf-8")
        self.assertIsNone(declared_tables(self.folder))


class FixtureTests(unittest.TestCase):
    """The stored-tests application: record, then tables, then the scan."""

    EXPECTED = {
        ("guestbook.php", "guestbook.message", "guestbook.php", "unauthenticated", "unauthenticated"),
        ("short.php", "tags.label", "short.php", "unauthenticated", "unauthenticated"),
        ("wish.php", "wishes.wish", "wish.php", "unauthenticated", "unauthenticated"),
        ("profile.php", "accounts.about", "profile.php", "authenticated", "authenticated"),
        ("members.php", "accounts.motto", "members.php", "authenticated", "authenticated"),
        ("age.php", "accounts.age", "age.php", "authenticated", "authenticated"),
        ("wall.php", "guestbook.message", "guestbook.php", "unauthenticated", "unauthenticated"),
        ("people.php", "accounts.motto", "members.php", "authenticated", "authenticated"),
    }

    @classmethod
    def setUpClass(cls):
        folder = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, folder)
        cls.archive = folder / "app.zip"
        with zipfile.ZipFile(cls.archive, "w") as archive:
            for path in sorted(FIXTURE.iterdir()):
                archive.write(path, path.name)
        backend._record_upload(str(cls.archive))
        record_project(folder, cls.archive)
        cls.folder = folder
        cls.record = read_record(folder)
        cls.sources = scan.load_sources(cls.archive)
        cls.tables = declared_tables(folder)
        cls.report = run_scan(cls.sources, tables=cls.tables)

    def stored(self, report):
        return [item for item in report["findings"] if "stored" in item]

    def test_the_tables_of_the_sql_file(self):
        self.assertEqual(self.record["detected"]["type"], "standalone")
        self.assertIn(["age", "int(11)"], self.tables["accounts"])

    def test_the_exact_stored_findings(self):
        found = {(item["sink"]["path"].rsplit("/", 1)[-1],
                  f"{item['stored']['table']}.{item['stored']['column']}",
                  item["stored"]["writes"][0]["path"].rsplit("/", 1)[-1],
                  item["reachability"]["exposure"],
                  item["stored"]["output_reachability"]["exposure"]) for item in self.stored(self.report)}
        self.assertEqual(found, self.EXPECTED)
        self.assertEqual(len(self.stored(self.report)), len(self.EXPECTED))

    def test_the_number_column_has_low_confidence(self):
        confidence = {item["stored"]["column"]: item["confidence"] for item in self.stored(self.report)}
        self.assertEqual((confidence["age"], confidence["message"]), ("low", "medium"))

    def test_without_tables_the_other_findings_are_the_same(self):
        plain = run_scan(self.sources)
        self.assertEqual(self.stored(plain), [])
        others = [item for item in self.report["findings"] if "stored" not in item]
        self.assertEqual(plain["findings"], others)

    def test_command_line_option(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()):
            scan.main([str(self.archive), "--format", "json", "--standalone"])
        self.assertEqual(len(self.stored(json.loads(output.getvalue()))), len(self.EXPECTED))
        self.assertEqual(scan.standalone_tables(self.archive, self.sources), self.tables)
        self.assertEqual(scan.standalone_tables(FIXTURE, scan.load_sources(FIXTURE)), self.tables)
        self.assertEqual(scan.standalone_tables(FIXTURE / "index.php", scan.load_sources(FIXTURE / "index.php")), {})
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()):
            scan.main([str(self.archive), "--format", "json"])
        self.assertEqual(self.stored(json.loads(output.getvalue())), [])

    def test_the_upload_job_and_run_review_report_them(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        folder = root / "site"
        folder.mkdir()
        shutil.copy(self.archive, folder / "app.zip")
        backend.resubmit_file(str(folder / "app.zip"), owner="o" * 32, review_provider="off", render_mode="studio")

        def saved():
            return json.loads((folder / explorer_artifacts.FINDINGS_NAME).read_bytes())

        self.assertEqual(saved()["state"], "ready")
        self.assertEqual(len(self.stored(saved())), len(self.EXPECTED))
        (folder / explorer_artifacts.FINDINGS_NAME).unlink()
        explorer_artifacts.prepare_explorer(folder, "o" * 32, True)
        self.assertEqual(len(self.stored(saved())), len(self.EXPECTED))
        # The second pass of the validator review writes into a stage folder too.
        record = read_record(folder)
        (folder / PROJECT_NAME).write_text(json.dumps({**record, "choice": "wordpress_plugin"}), encoding="utf-8")
        explorer_artifacts.prepare_explorer(folder, "o" * 32, True)
        self.assertEqual(self.stored(saved()), [])


if __name__ == "__main__":
    unittest.main()
