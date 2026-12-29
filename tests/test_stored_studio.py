"""Stored findings (one page saves a value, another prints it) in Studio and in the triage bundle.

The report records are written by hand, so these tests do not depend on the engine."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from lxml import html

from codevisor.analysis import entry_points, vuln_scan
from codevisor.pipeline import backend
from codevisor.review import summary_protocol, triage_bundle, triage_protocol, triage_tools
from codevisor.web.app import app

TOKEN = "t" * 64
PAGES = {
    # The first write: input on line 3, database call on line 105.
    "shop/update.php": "<?php\n$con = mysqli_connect('localhost', 'u', 'p', 'shop');\n$a = $_POST['billing'];\n"
                       "if ($a == '') die('empty');\n" + "\n" * 100
                       + "mysqli_query($con, \"UPDATE users SET billingAddress='$a'\");\n",
    # A second write whose input and database call are in two files.
    "shop/other.php": "<?php\nrequire 'lib.php';\nsave($_GET['other']);\n",
    "shop/lib.php": "<?php\nfunction save($v) {\n    global $con;\n"
                    "    mysqli_query($con, \"INSERT INTO users (billingAddress) VALUES ('$v')\");\n}\n",
    "shop/model.php": "<?php\n" + "\n" * 100 + "$rows = mysqli_query($con, 'SELECT billingAddress FROM users');\n",
    "shop/view.php": "<?php\nrequire 'model.php'; $q = $_GET['q'];\n$row = mysqli_fetch_array($rows);\necho $row['billingAddress'];\n",
    "shop/database.sql": "CREATE TABLE users (billingAddress longtext);\n",
}


def place(path, text):
    data = PAGES[path].encode()
    start = data.index(text.encode())
    line = data[:start].count(b"\n") + 1
    return {"path": path, "span": {"start_byte": start, "end_byte": start + len(text),
                                   "start_line": line, "end_line": line}}


def reach(exposure="unknown", entries=()):
    return {"exposure": exposure, "entries": list(entries)}


def write(input_path, input_text, call_path, call_text, exposure):
    return {**place(call_path, call_text), "confidence": "medium", "reachability": reach(exposure),
            "source": {**place(input_path, input_text), "kind": "request", "label": input_text}}


def stored_finding(**stored):
    first = write("shop/update.php", "$_POST['billing']", "shop/update.php", "mysqli_query", "unauthenticated")
    second = write("shop/other.php", "$_GET['other']", "shop/lib.php", "mysqli_query", "authenticated")
    source = first["source"]
    sink = {**place("shop/view.php", "echo $row['billingAddress']"), "name": "echo", "label": "echo", "argument": None}
    record = {"table": "users", "column": "billingAddress", "type": "longtext",
              "read": place("shop/model.php", "mysqli_query"), "writes": [first, second], "writes_omitted": 0,
              "output_reachability": reach("authenticated"), **stored}
    return {"id": "F" + "a" * 16, "rule": "php.xss.stored", "class": "xss", "cwe": "CWE-79",
            "severity": "medium", "confidence": "medium", "priority": 50, "interprocedural": True,
            "title": "Stored cross-site scripting: saved in users.billingAddress reaches echo",
            "source": source, "sink": sink,
            "scope": {"path": "shop/view.php", "name": "{main}", "kind": "file",
                      "span": {"start_byte": 0, "end_byte": len(PAGES["shop/view.php"]),
                               "start_line": 1, "end_line": 4}},
            # Only the two ends: the places of the stored record must work without steps.
            "steps": [{**source, "reason": "input"}, {**sink, "reason": "output"}],
            "sanitizers": [], "limitations": ["The scan does not check that both use the same row."],
            "reachability": first["reachability"], "stored": record}


def plain_finding():
    value = stored_finding()
    del value["stored"]
    return {**value, "id": "F" + "b" * 16, "rule": "php.xss.echo", "title": "Plain finding", "class": "other"}


class StoredStudioTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        for target, new in (("codevisor.web.app.site_active", lambda connection, name: False),
                            ("codevisor.web.app.confirmation_active", lambda connection, name: False),
                            ("codevisor.web.app.helper_connected", lambda socket_path=None: True),
                            ("codevisor.web.app.claude_connected", lambda: []),
                            ("codevisor.web.app.select_candidates", lambda *args, **kwargs: []),
                            ("codevisor.web.app.sandbox_running", lambda path, run_id: False)):
            patcher = patch(target, new)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.client = app.test_client()
        with self.client.session_transaction() as session:
            session["owner"] = "stored-owner"
            session["request_token"] = TOKEN

    def publish(self, *findings):
        self.folder = self.root / "shop"
        self.folder.mkdir()
        with ZipFile(self.folder / "upload.zip", "w") as bundle:
            for member, content in PAGES.items():
                bundle.writestr(member, content)
        backend.resubmit_file(str(self.folder / "upload.zip"), owner="stored-owner", review_provider="off",
                              render_mode="studio")
        path = self.folder / ".findings.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        # The report names each file as the revision stores it.
        stored_as = {name: next(key for key in report["sources"] if key.endswith(name)) for name in PAGES
                     if name.endswith(".php")}
        text = json.dumps(list(findings))
        for name, key in stored_as.items():
            text = text.replace(json.dumps(name), json.dumps(key))
        findings = json.loads(text)
        report.update(findings=findings, suppressed=[], counts=vuln_scan.count_findings(findings))
        report.pop("validators", None)
        path.write_text(json.dumps(report), encoding="utf-8")
        self.paths = stored_as
        return findings[0]

    def get(self, query="", status=200):
        response = self.client.get(f"/studio/shop?view=findings{query}")
        self.assertEqual(response.status_code, status, query)
        return html.fromstring(response.data) if status == 200 else None

    def detail(self, ident="F" + "a" * 16):
        return self.get(f"&finding={ident}").xpath("//*[@id='finding-detail']")[0]

    def section(self):
        return self.detail().xpath(".//section[@aria-label='Stored value']")[0]

    @staticmethod
    def text(element):
        return " ".join(element.text_content().split())

    def facts(self, block):
        return {term.text: self.text(term.getnext()) for term in block.xpath("./dt")}

    def test_panel_shows_the_column_the_write_the_read_and_the_output(self):
        self.publish(stored_finding())
        section = self.section()
        facts = self.facts(section.xpath("./dl")[0])
        self.assertEqual(facts, {
            "Saved in": "users.billingAddress longtext",
            "Written by": f"{self.paths['shop/update.php']}:105 no login",
            "Input": "$_POST['billing']",
            "Read at": f"{self.paths['shop/model.php']}:102 login needed",
            "Printed at": f"{self.paths['shop/view.php']}:4 login needed"})
        others = section.xpath("./details")[0]
        self.assertEqual(self.text(others.xpath("./summary")[0]), "Other pages that write this column (1)")
        self.assertEqual(self.facts(others.xpath("./dl")[0]), {
            "Written by": f"{self.paths['shop/lib.php']}:4 login needed", "Input": "$_GET['other']"})
        self.assertNotIn("Not listed here", self.text(others))
        # The section is above the steps.
        headings = [self.text(node) for node in self.detail().xpath(".//h4")]
        self.assertLess(headings.index("Stored value"), headings.index("Steps"))

    def test_unknown_type_and_access_show_nothing_and_assumed_access_says_so(self):
        finding = stored_finding(type=None, output_reachability=reach("possibly_authenticated"))
        finding["stored"]["writes"] = [{**finding["stored"]["writes"][0], "reachability": reach("unknown")}]
        self.publish(finding)
        section = self.section()
        facts = self.facts(section.xpath("./dl")[0])
        self.assertEqual(facts["Saved in"], "users.billingAddress")
        self.assertEqual(facts["Written by"], f"{self.paths['shop/update.php']}:105")
        self.assertEqual(facts["Printed at"], f"{self.paths['shop/view.php']}:4 possibly authenticated")
        self.assertFalse(section.xpath("./details"))

    def test_omitted_writes_are_counted(self):
        finding = stored_finding(writes_omitted=3)
        finding["stored"]["writes"] = finding["stored"]["writes"][:1]
        self.publish(finding)
        others = self.section().xpath("./details")[0]
        self.assertEqual(self.text(others.xpath("./summary")[0]), "Other pages that write this column (3)")
        self.assertIn("Not listed here: 3 more.", self.text(others))

    def test_each_link_opens_the_source_at_its_place(self):
        self.publish(stored_finding())
        links = self.section().xpath(".//a/@href")
        expected = {"w0": ("shop/update.php", "mysqli_query"), "i0": ("shop/update.php", "$_POST['billing']"),
                    "r": ("shop/model.php", "mysqli_query"), "sink": ("shop/view.php", "echo $row['billingAddress']"),
                    "w1": ("shop/lib.php", "mysqli_query"), "i1": ("shop/other.php", "$_GET['other']")}
        self.assertEqual([link.split("at=")[1].split("&")[0] for link in links],
                         ["w0", "i0", "r", "sink", "w1", "i1"])
        for link in links:
            response = self.client.get(link)
            self.assertEqual(response.status_code, 200, link)
            page = html.fromstring(response.data)
            path, marked = expected[link.split("at=")[1].split("&")[0]]
            self.assertEqual(page.xpath("string(//mark)"), marked, link)
            self.assertIn(path, page.xpath("string(//div[@class='file-bar'])"), link)
            self.assertEqual(app.test_client().get(link).status_code, 403)

    def test_values_of_at_outside_the_record_are_refused(self):
        self.publish(stored_finding(), plain_finding())
        for value in ("w2", "i2", "w99", "w100", "w", "r0", "i-1", "x0"):
            self.get(f"&finding=F{'a' * 16}&at={value}", status=404)
        for value in ("r", "w0", "i0"):
            self.get(f"&finding=F{'b' * 16}&at={value}", status=404)

    def test_a_changed_file_of_any_stored_place_is_refused(self):
        self.publish(stored_finding())
        for name, value in (("shop/model.php", "r"), ("shop/lib.php", "w1"), ("shop/other.php", "i1")):
            target = self.folder / self.paths[name]
            original = target.read_bytes()
            self.assertNotIn("Source changed or unavailable", self.text(self.detail()))
            target.write_bytes(original + b"\n")
            # No step is in this file: only the stored record names it.
            self.assertIn("Source changed or unavailable", self.text(self.detail()), name)
            link = f"/studio/shop?view=source&finding=F{'a' * 16}&at={value}"
            self.assertEqual(self.client.get(link).status_code, 409, link)
            target.write_bytes(original)

    def test_list_row_names_the_column_only_for_a_stored_finding(self):
        self.publish(stored_finding(), plain_finding())
        page = self.get()
        rows = {row.get("data-finding")[1]: row for row in page.xpath("//article[@data-finding]")}
        chip = rows["a"].xpath(".//small[@class='row-path']/span[@title='Stored in this database column']")[0]
        self.assertEqual(self.text(chip), "users.billingAddress")
        # The exposure chip is that of the page that writes.
        self.assertIn("no login", self.text(rows["a"].xpath(".//small[@class='row-path']")[0]))
        self.assertFalse(rows["b"].xpath(".//span[@title='Stored in this database column']"))
        self.assertFalse(self.detail("F" + "b" * 16).xpath(".//section[@aria-label='Stored value']"))

    def test_no_dynamic_test_button_and_a_hint(self):
        self.publish(stored_finding(), plain_finding())
        hint = "The dynamic test for stored cross-site scripting is not built yet."
        stored = self.detail()
        self.assertIn(hint, self.text(stored))
        self.assertFalse(stored.xpath(".//form[@class='confirm-actions']"))
        plain = self.text(self.detail("F" + "b" * 16))
        self.assertNotIn(hint, plain)
        self.assertIn("no entry point or check that dynamic confirmation supports", plain)
        response = self.client.post("/studio/shop/confirm",
                                    data={"request_token": TOKEN, "finding": "F" + "a" * 16})
        self.assertEqual(response.status_code, 409)

    def test_owner_evidence_is_saved_for_a_stored_finding(self):
        self.publish(stored_finding())
        form = self.detail().xpath(".//*[@id='finding-evidence']//form")[0]
        fields = {node.get("name"): node.get("value") for node in form.xpath(".//input")}
        fields.update(note="Read by hand.", decision=form.xpath(".//select[@name='decision']/option/@value")[0],
                      result="none")
        response = self.client.post(form.get("action"), data=fields)
        self.assertEqual(response.status_code, 303, response.data)
        self.assertIn("Read by hand.", self.text(self.detail()))

    def test_names_from_the_upload_are_escaped(self):
        hostile = "<img src=x onerror=alert(1)>"
        long_name = "c" * 200
        finding = stored_finding(table=hostile, column=long_name, type="<b>text</b>")
        finding["stored"]["writes"][0]["source"]["label"] = "<script>alert(2)</script>"
        self.publish(finding)
        page = self.get("&finding=F" + "a" * 16)
        self.assertFalse(page.xpath("//img[@onerror] | //b[text()='text'] | //script[contains(., 'alert(2)')]"))
        chip = page.xpath("//span[@title='Stored in this database column']")[0]
        self.assertEqual(self.text(chip), f"{hostile}.{long_name}")
        facts = self.facts(self.section().xpath("./dl")[0])
        self.assertEqual(facts["Saved in"], f"{hostile}.{long_name} <b>text</b>")
        self.assertEqual(facts["Input"], "<script>alert(2)</script>")


class StoredTriageTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        sources = []
        for name, text in PAGES.items():
            if name.endswith(".php"):
                (self.folder / name).parent.mkdir(exist_ok=True)
                (self.folder / name).write_bytes(text.encode())
                sources.append((name, text.encode()))
        self.entries = {entry["handler"]["path"]: entry["id"]
                        for entry in entry_points.discover_entry_points(sources)["entries"]}
        self.sources = {name: hashlib.sha256(data).hexdigest() for name, data in sources}

    def item(self, path, **fields):
        return {"id": self.entries[path], **fields}

    def bundle(self, finding):
        report = {"findings": [finding], "sources": self.sources}
        return triage_bundle.build_bundle(self.folder, report, finding["id"])

    def finding(self):
        finding = stored_finding()
        finding["reachability"] = reach("unauthenticated", [self.item("shop/update.php")])
        finding["stored"]["output_reachability"] = reach("authenticated", [self.item("shop/view.php")])
        return finding

    def test_the_bundle_holds_the_write_page_the_output_page_and_their_entries(self):
        bundle = self.bundle(self.finding())
        self.assertLessEqual({"shop/update.php", "shop/model.php", "shop/view.php"}, set(bundle["files"]))
        self.assertLessEqual({"shop/update.php", "shop/model.php", "shop/view.php"},
                             {item["path"] for item in bundle["functions"]})
        self.assertEqual({entry["handler"]["path"] for entry in bundle["entries"]},
                         {"shop/update.php", "shop/view.php"})
        self.assertFalse(any(entry.get("assumed") for entry in bundle["entries"]))
        # The condition between the input and the database call of the write page.
        self.assertIn(("shop/update.php", 4), {(g["path"], g["line"]) for g in bundle["guards"]})
        self.assertTrue(triage_protocol.validate_bundle(bundle))

    def test_without_the_stored_record_only_the_finding_places_are_used(self):
        finding = self.finding()
        del finding["stored"]
        bundle = self.bundle(finding)
        self.assertNotIn("shop/model.php", {item["path"] for item in bundle["functions"]})
        self.assertEqual({entry["handler"]["path"] for entry in bundle["entries"]}, {"shop/update.php"})
        self.assertNotIn(("shop/update.php", 4), {(g["path"], g["line"]) for g in bundle["guards"]})
        view = json.loads(triage_tools.tool_get_finding(triage_tools.Bundle(bundle), {}))
        self.assertNotIn("stored", view)

    def test_a_small_budget_keeps_the_lines_of_the_write_and_the_read(self):
        # The two files do not fit whole, and no step names a database call.
        padding = "// " + "x" * 200 + "\n"
        for name in ("shop/update.php", "shop/model.php"):
            data = (PAGES[name] + padding * 200).encode()
            (self.folder / name).write_bytes(data)
            self.sources[name] = hashlib.sha256(data).hexdigest()
        with patch.object(triage_bundle, "MAX_BUNDLE_BYTES", 30000):
            bundle = self.bundle(self.finding())
        for name, line in (("shop/update.php", 105), ("shop/model.php", 102)):
            entry = bundle["files"][name]
            self.assertTrue(entry["partial"], name)
            self.assertIn("mysqli_query", entry["text"].split("\n")[line - 1], name)

    def test_all_entries_of_both_pages_fit_and_a_direct_path_wins_over_an_assumed_one(self):
        for number in range(8):
            name = f"shop/page{number}.php"
            data = b"<?php\necho $_GET['x'];\n"
            (self.folder / name).write_bytes(data)
            self.sources[name] = hashlib.sha256(data).hexdigest()
        self.entries = {entry["handler"]["path"]: entry["id"] for entry in entry_points.discover_entry_points(
            [(name, (self.folder / name).read_bytes()) for name in sorted(self.sources)])["entries"]}
        finding = self.finding()
        finding["reachability"] = reach("unauthenticated", [
            *(self.item(f"shop/page{n}.php") for n in range(4)), self.item("shop/update.php", assumed=True)])
        finding["stored"]["output_reachability"] = reach("authenticated", [
            *(self.item(f"shop/page{n}.php") for n in range(4, 8)), self.item("shop/view.php", assumed=True),
            self.item("shop/update.php")])
        entries = {entry["handler"]["path"]: entry.get("assumed", False) for entry in self.bundle(finding)["entries"]}
        self.assertEqual(len(entries), 10)
        self.assertFalse(entries["shop/update.php"])
        self.assertTrue(entries["shop/view.php"])

    def test_the_finding_view_names_the_column_and_both_places(self):
        finding = self.finding()
        finding["stored"]["writes"] *= 10
        bundle = self.bundle(finding)
        view = json.loads(triage_tools.tool_get_finding(triage_tools.Bundle(bundle), {}))
        self.assertEqual(view["stored"], {
            "table": "users", "column": "billingAddress", "type": "longtext",
            "write_at": "shop/update.php:105", "read_at": "shop/model.php:102",
            "output_reachability": finding["stored"]["output_reachability"]})
        self.assertIn("stored field", triage_protocol.TRIAGE_SYSTEM)

    def test_the_summary_digest_takes_a_stored_finding(self):
        data = summary_protocol.build_summary_input({"findings": [self.finding()]})
        self.assertTrue(summary_protocol.validate_summary_input(data))
        self.assertEqual(data["findings"][0]["location"], "shop/view.php:4")
