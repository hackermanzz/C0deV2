"""Findings through the real worker pipeline and the owner-only Studio views."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from zipfile import ZipFile

from lxml import html

from codevisor.analysis.vuln_scan import count_findings, finding_title
from codevisor.pipeline import backend
from codevisor.web.app import app, page_numbers
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME, prepare_explorer
from tests.http_support import open_files

PLUGIN = """<?php
add_action('wp_ajax_nopriv_cv_search', 'cv_search');
add_action('wp_ajax_cv_safe', 'cv_safe');
require_once __DIR__ . '/includes/safe.php';
function cv_search() {
    global $wpdb;
    $term = $_GET['term'];
    $rows = $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_title = '$term'");
    wp_send_json($rows);
}
"""
SAFE = """<?php
function cv_safe() {
    check_ajax_referer('cv_safe');
    if (!current_user_can('manage_options')) { wp_die('no'); }
    global $wpdb;
    $id = (int) $_POST['id'];
    $wpdb->get_results($wpdb->prepare("SELECT * FROM t WHERE id = %d", $id));
}
"""


def line_of(text, needle):
    return next(number for number, line in enumerate(text.splitlines(), 1) if needle in line)


class FindingsIntegrationTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.client = app.test_client()
        with self.client.session_transaction() as session:
            session["owner"] = "findings-owner"
        self.owner = "findings-owner"

    def publish(self, name="wp", mode="studio"):
        folder = self.root / name
        folder.mkdir()
        archive = folder / "plugin.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("plugin.php", PLUGIN)
            bundle.writestr("includes/safe.php", SAFE)
        backend.resubmit_file(str(archive), owner=self.owner, review_provider="off", render_mode=mode)
        return folder

    def test_source_that_is_not_utf_8(self):
        folder = self.root / "latin"
        folder.mkdir()
        archive = folder / "app.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("page.php", "<?php // caf\xe9\nfunction f() { echo 'caf\xe9' . $_GET['a']; }\nf();\n".encode("latin-1"))
            bundle.writestr("other.php", "<?php echo $_GET['b'];\n")
        backend.resubmit_file(str(archive), owner=self.owner, review_provider="off", render_mode="studio")
        found = {item["sink"]["path"]: item for item in self.report(folder)["findings"]}
        self.assertEqual(set(found), {"source/page.php", "source/other.php"})
        view = self.page("/studio/latin?view=findings&finding=" + found["source/page.php"]["id"])
        link = next(iter(view.xpath("//article[@id='finding-detail']//a[contains(@href, 'view=source')]/@href")))
        self.assertIn("function f() { echo 'caf\ufffd'", self.page(link).text_content())

    def page(self, url, client=None):
        response = (client or self.client).get(url)
        self.assertEqual(response.status_code, 200, url)
        return html.fromstring(response.data)

    def report(self, folder):
        return json.loads((folder / FINDINGS_NAME).read_bytes())

    def sqli(self, folder):
        return next(item for item in self.report(folder)["findings"] if item["class"] == "sqli")

    def test_both_render_modes_publish_findings_before_the_owner_marker(self):
        for mode in ("studio", "classic"):
            with self.subTest(mode=mode):
                with patch("codevisor.pipeline.backend.publish_owner", side_effect=lambda folder, owner: self.assertTrue(
                        (folder / FINDINGS_NAME).is_file())) as publish:
                    folder = self.publish(mode, mode)
                publish.assert_called_once()
                report = self.report(folder)
                self.assertEqual((report["schema"], report["state"]), (1, "ready"))
                self.assertEqual(report["engines"], {"taint": 7, "entry_points": 2})
                self.assertIn("sqli", report["counts"]["by_class"])
                finding = self.sqli(folder)
                self.assertEqual(finding["sink"]["path"], "source/plugin.php")
                self.assertEqual(finding["sink"]["span"]["start_line"], line_of(PLUGIN, "get_results"))
                self.assertEqual(finding["source"]["span"]["start_line"], line_of(PLUGIN, "$_GET"))
                self.assertEqual(finding["reachability"]["exposure"], "unauthenticated")
                self.assertEqual(set(report["sources"]), {"source/plugin.php", "source/includes/safe.php"})
                self.assertFalse([item for item in report["findings"]
                                  if item["sink"]["path"] == "source/includes/safe.php"])

    def test_assumed_exposure_is_shown_as_possible(self):
        folder = self.publish()
        report = self.report(folder)
        finding = self.sqli(folder)
        for item in report["findings"]:
            if item["id"] == finding["id"]:
                item["reachability"]["exposure"] = "possibly_unauthenticated"
                item["reachability"]["entries"][0]["assumed"] = True
        report["counts"] = count_findings(report["findings"])
        (folder / FINDINGS_NAME).write_text(json.dumps(report))
        page = open_files(self.page, "/studio/wp?view=findings&exposure=possibly_unauthenticated")
        (row,) = page.xpath("//*[@id='finding-list']//article")
        self.assertEqual(row.get("data-finding"), finding["id"])
        self.assertEqual(row.xpath(".//small[@class='row-path']/span[contains(@class,'chip')]/text()"),
                         ["possibly unauthenticated"])
        # The row names the source line, not the hook that only a guess connects.
        self.assertIn("plugin.php:", row.xpath("string(.//small[@class='row-path']/a[1])"))
        self.assertIn("possibly unauthenticated", page.xpath("string(//ul[@aria-label='Exposure'])"))
        self.assertIn("possibly unauthenticated", page.xpath("string(//div[@class='filter-status'])"))

    def test_view_filters_pagination_and_validation(self):
        folder = self.publish()
        base = "/studio/wp"
        page = self.page(base + "?view=findings")
        self.assertIn("SQL injection", page.text_content())
        self.assertTrue(page.xpath("//nav[@class='tabs']/a[@aria-current='page' and contains(.,'Findings')]"))
        self.assertIn("sqli", page.xpath("string(//ul[@aria-label='Class'])"))
        total = len(self.report(folder)["findings"])
        self.assertEqual(page.xpath("string(//header[@class='findings-head']/h2/span[@class='count'])"), str(total))
        rows = lambda query: open_files(self.page, base + "?view=findings" + query).xpath("//*[@id='finding-list']//article")
        self.assertEqual(len(rows("")), total)
        self.assertEqual(len(rows("&class=sqli&severity=high&exposure=unauthenticated")), 1)
        none = self.page(base + "?view=findings&severity=low&class=sqli")
        self.assertIn("No findings match", none.text_content())
        self.assertEqual(len(rows("&confidence=high")),
                         sum(item["confidence"] == "high" for item in self.report(folder)["findings"]))
        for query in ("class=bogus", "severity=critical", "confidence=x", "exposure=public",
                      "finding=missing", "finding=../x", "finding=" + self.sqli(folder)["id"] + "&at=s99",
                      "finding=" + self.sqli(folder)["id"] + "&at=elsewhere"):
            with self.subTest(query=query):
                self.assertEqual(self.client.get(base + "?view=findings&" + query).status_code, 404)
        beyond = self.page(base + "?view=findings&page=1&findings=2")
        self.assertEqual(beyond.xpath("//*[@id='finding-list']//details | //*[@id='finding-list']//article"), [])

    @staticmethod
    def copy(model, index, path, **changes):
        """A copy of a saved finding with its own sink."""
        sink = {**model["sink"], "path": path, "span": {**model["sink"]["span"], "start_byte": index}}
        return {**model, "id": f"F{index:016x}", "sink": sink, **changes}

    def save_findings(self, folder, findings, verdicts=()):
        """Replace the saved report. ``verdicts`` maps finding numbers to AI results."""
        report = {**self.report(folder), "findings": findings, "counts": count_findings(findings)}
        for path in {item["sink"]["path"] for item in findings}:
            (folder / path).parent.mkdir(exist_ok=True)
            (folder / path).write_bytes((folder / "source/plugin.php").read_bytes())
            report["sources"][path] = report["sources"]["source/plugin.php"]
        (folder / FINDINGS_NAME).write_text(json.dumps(report))
        records = {f"F{index:016x}": {"state": "done", "model": "m", "verdict": {
            "verdict": verdict, "confidence": "high", "summary": "s", "check_first": "", "fp_cause": None}}
            for index, verdict in dict(verdicts).items()}
        (folder / ".findings-triage.json").write_text(json.dumps({"schema": 1, "job": {}, "findings": records}))

    @staticmethod
    def words(element):
        return " ".join(element.text_content().split())

    def types(self, page, section="finding-list"):
        """Text of each type row -> texts of its file rows."""
        return {self.words(item.xpath("summary/span")[0]): [self.words(name) for name in item.xpath(
            "div[@class='file-row']/a[@class='file-link']/span")]
            for item in page.xpath(f"//*[@id='{section}']/details[@class='group-row']")}

    def test_list_opens_from_type_to_files_to_findings(self):
        folder = self.publish()
        model = self.sqli(folder)
        xss = {"class": "xss", "rule": "php.xss", "title": "Cross-site scripting: $_GET['a'] reaches echo",
               "severity": "medium"}
        stored = {**xss, "rule": "php.xss.stored", "title": "Stored cross-site scripting: $_POST['a'] saved in t.a reaches echo"}
        findings = [
            *(self.copy(model, n, "source/in/a.php", priority=50 + n) for n in range(25)),
            *(self.copy(model, n, "source/b.php", **xss) for n in range(25, 28)),
            *(self.copy(model, n, "source/b.php", **stored) for n in range(28, 30)),
            self.copy(model, 30, "source/c.php")]
        self.save_findings(folder, findings)
        page = self.page("/studio/wp?view=findings")
        self.assertEqual(self.types(page), {
            "SQL injection 26 findings in 2 files": ["c.php 1 finding \u00b7 source", "a.php 25 findings \u00b7 source/in"],
            "Cross-site scripting 3 findings in 1 file": ["b.php 3 findings \u00b7 source"],
            "Stored cross-site scripting 2 findings in 1 file": ["b.php 2 findings \u00b7 source"]})
        self.assertEqual(self.words(page.xpath("//span[@class='pager-range']")[0]), "3 types, 4 files, 31 findings")
        # All rows start closed, and a closed file has no findings in the page.
        self.assertFalse(page.xpath("//*[@id='finding-list']//details[@open] | //*[@id='finding-list']//article"))
        self.assertIn("26 not reviewed by AI", self.words(page.xpath("//summary[contains(.,'SQL injection')]")[0]))

        row = page.xpath("//a[@class='file-link'][@title='source/in/a.php']")[0]
        self.assertIn("25 sinks", self.words(row))
        self.assertTrue(row.get("href").endswith("#" + row.get("id")))
        opened = self.page(row.get("href"))
        (kind,) = opened.xpath("//*[@id='finding-list']/details[@open]")
        self.assertIn("SQL injection", kind.xpath("string(summary)"))
        self.assertEqual(len(kind.xpath(".//article")), 20)
        # A second file opens beside the first. A click on an open row closes only that row.
        both = self.page(opened.xpath("//a[@class='file-link'][@title='source/c.php']/@href")[0])
        self.assertEqual(len(both.xpath("//*[@id='finding-list']//article")), 21)
        one = self.page(both.xpath("//a[@class='file-link'][@title='source/in/a.php']/@href")[0])
        self.assertEqual(one.xpath("//*[@id='finding-list']//article/@data-finding"), [f"F{30:016x}"])
        every = open_files(self.page, "/studio/wp?view=findings")
        self.assertEqual(every.xpath("count(//*[@id='finding-list']//article)"), 26)

        everything = opened.xpath("//a[@class='group-all']")[0]
        self.assertEqual(everything.text, "Show all 25 findings")
        query = parse_qs(urlsplit(everything.get("href")).query, keep_blank_values=True)
        self.assertEqual({key: value for key, value in query.items() if key != "open"},
                         {"view": ["findings"], "type": ["SQL injection"], "file": ["source/in/a.php"]})
        files = self.page(everything.get("href"))
        self.assertEqual(len(files.xpath("//*[@id='finding-list']/article")), 24)
        self.assertEqual(self.words(files.xpath("//span[@class='pager-range']")[0]), "1\u201324 of 25 findings")
        second = self.page(files.xpath("//a[@aria-label='Page 2']/@href")[0])
        self.assertEqual(len(second.xpath("//*[@id='finding-list']/article")), 1)

        base = "/studio/wp?view=findings"
        self.assertEqual(len(self.page(base + "&type=Cross-site+scripting&file=source/b.php").xpath(
            "//*[@id='finding-list']/article")), 3)
        for query in ("&file=source/missing.php", "&file=../a.php", "&type=bogus"):
            self.assertEqual(self.client.get(base + query).status_code, 404, query)
        self.assertFalse(self.page(base + "&open=f0000000000&open=<b>").xpath("//*[@id='finding-list']//article"))

    def test_type_with_many_files_has_pages(self):
        folder = self.publish()
        model = self.sqli(folder)
        other = {"class": "xss", "rule": "php.xss", "title": "Cross-site scripting: $_GET['a'] reaches echo"}
        self.save_findings(folder, [*(self.copy(model, n, f"source/p{n}.php", priority=99 - n) for n in range(30)),
                                    self.copy(model, 40, "source/p1.php", priority=5, **other)])
        page = self.page("/studio/wp?view=findings")
        kind = page.xpath("//*[@id='finding-list']/details")[0]
        self.assertEqual(len(kind.xpath("div[@class='file-row']")), 24)
        everything = kind.xpath("a[@class='group-all']")[0]
        self.assertEqual(everything.text, "Show all 30 files")
        files = self.page(everything.get("href"))
        self.assertEqual(len(files.xpath("//*[@id='finding-list']/div[@class='file-row']")), 24)
        self.assertEqual(self.words(files.xpath("//span[@class='pager-range']")[0]), "Files 1\u201324 of 30 (30 findings)")
        second = self.page(files.xpath("//a[@aria-label='Page 2']/@href")[0])
        self.assertEqual(len(second.xpath("//*[@id='finding-list']/div[@class='file-row']")), 6)
        # A row that opens keeps its page. A selected finding opens its row behind the first 24.
        opened = self.page(second.xpath("//a[@class='file-link']/@href")[2])
        self.assertEqual(opened.xpath("//*[@id='finding-list']//article/@data-finding"), [f"F{26:016x}"])
        chosen = self.page(f"/studio/wp?view=findings&finding=F{29:016x}")
        self.assertEqual(chosen.xpath("//*[@id='finding-list']//article[@aria-current]/@data-finding"), [f"F{29:016x}"])

    def test_selected_finding_opens_its_file_and_the_keys_cross_files(self):
        folder = self.publish()
        model = self.sqli(folder)
        self.save_findings(folder, [*(self.copy(model, n, "source/a.php", priority=90 - n) for n in range(25)),
                                    *(self.copy(model, n, "source/b.php", priority=40) for n in range(25, 27))])
        page = self.page(f"/studio/wp?view=findings&finding=F{24:016x}")
        self.assertEqual(len(page.xpath("//*[@id='finding-list']//article")), 21)
        self.assertEqual(page.xpath("//*[@id='finding-list']//article[@aria-current]/@data-finding"), [f"F{24:016x}"])
        self.assertEqual(page.xpath("string(//*[@class='finding-position'])"), "25 of 27")
        following = self.page(page.xpath("//a[@data-key='j']/@href")[0])
        self.assertEqual(following.xpath("//*[@id='finding-detail']/@data-finding"), [f"F{25:016x}"])
        # The file that was open stays open, also after the detail closes.
        closed = self.page(following.xpath("//a[@class='finding-x']/@href")[0])
        self.assertEqual(len(closed.xpath("//a[@class='file-link'][@aria-expanded='true']")), 2)
        back = self.page(following.xpath("//a[@data-key='k']/@href")[0])
        self.assertEqual(back.xpath("//*[@id='finding-detail']/@data-finding"), [f"F{24:016x}"])
        last = self.page(f"/studio/wp?view=findings&finding=F{26:016x}")
        self.assertFalse(last.xpath("//a[@data-key='j']"))
        # Without a selected finding, j and k open the first and the last finding, also in closed rows.
        start = self.page("/studio/wp?view=findings")
        for key, number in (("j", 0), ("k", 26)):
            self.assertIn(f"finding=F{number:016x}", start.xpath(f"//a[@data-list-key='{key}']/@href")[0])

    def test_best_ai_result_places_types_and_files(self):
        folder = self.publish()
        model = self.sqli(folder)
        xss = {"class": "xss", "rule": "php.xss", "title": "Cross-site scripting: $_GET['a'] reaches echo"}
        self.save_findings(folder, [
            *(self.copy(model, n, "source/a.php", priority=90) for n in range(3)),
            *(self.copy(model, n, "source/b.php", priority=10, **xss) for n in range(3, 7)),
            *(self.copy(model, n, "source/c.php", priority=10) for n in range(7, 9))],
            {0: "needs_human", 4: "likely_true_positive", 5: "likely_false_positive", 6: "likely_false_positive",
             7: "likely_false_positive", 8: "likely_false_positive"})
        page = self.page("/studio/wp?view=findings")
        self.assertEqual(list(self.types(page)), ["Cross-site scripting 2 findings in 1 file", "SQL injection 3 findings in 1 file"])
        self.assertIn("1 likely real 1 not reviewed by AI", self.words(page.xpath("//*[@id='finding-list']//summary")[0]))
        # Skipped findings never count in the list, and have rows of their own.
        self.assertEqual(set(self.types(page, "skip-section")),
                         {"Cross-site scripting 2 findings in 1 file", "SQL injection 2 findings in 1 file"})
        self.assertEqual(page.xpath("string(//*[@id='skip-section']/summary/span)"), "4")
        # The page script restores open rows by this key, so each key is used once.
        for name in ("//details/@data-keep", "//a[@class='file-link']/@id"):
            keys = page.xpath(name)
            self.assertEqual(len(keys), len(set(keys)))
        chosen = self.page(f"/studio/wp?view=findings&finding=F{7:016x}")
        self.assertEqual(chosen.xpath("//*[@id='skip-section'][@open]//article[@aria-current]/@data-finding"), [f"F{7:016x}"])
        self.assertEqual(chosen.xpath("string(//*[@class='finding-position'])"), "Not in this list")
        only = self.page("/studio/wp?view=findings&ai=skip")
        self.assertEqual(len(self.types(only)), 2)
        self.assertFalse(only.xpath("//*[@id='skip-section']"))

    def test_scan_notice_replaces_the_limitations(self):
        folder = self.publish()
        report = self.report(folder)
        self.assertEqual(report["notices"], [])
        page = self.page("/studio/wp?view=findings")
        self.assertNotIn("Scan limitations", page.text_content())
        self.assertNotIn(report["limitations"][0], page.text_content())
        self.assertFalse(page.xpath("//p[@class='scan-notice']"))
        self.assertIn("Leads, not proof", page.text_content())

        def notice(**changes):
            saved = {key: value for key, value in {**report, **changes}.items() if value is not None}
            (folder / FINDINGS_NAME).write_text(json.dumps(saved))
            return self.page("/studio/wp?view=findings").xpath("string(//p[@class='scan-notice'])")

        text = notice(notices=["One.", "Two.", "Three.", "Four.", "Five."])
        self.assertIn("This scan is incomplete: One. Two. Three.", text)
        self.assertIn("2 more in the JSON report", text)
        self.assertNotIn("Four.", text)
        # A report from before the field.
        self.assertEqual(notice(notices=None), "")
        self.assertIn("2 source file(s) could not be verified.", notice(notices=None, skipped_files=2))
        self.assertIn("finding limit", notice(notices=None, truncated=True))

    def test_page_numbers_open_any_page_and_keep_the_filters(self):
        folder = self.publish()
        model = self.sqli(folder)
        self.save_findings(folder, [self.copy(model, index, f"source/page{index}.php") for index in range(24 * 10 + 1)])
        base = "/studio/wp?view=findings&type=SQL+injection"

        page = self.page(base + "&findings=5")
        pagers = page.xpath("//nav[contains(@class,'findings-pager')]")
        self.assertEqual(len(pagers), 2)
        for pager in pagers:
            self.assertEqual(pager.xpath(".//a[starts-with(@aria-label,'Page ')]/text()"),
                             ["1", "2", "3", "4", "5", "6", "7", "11"])
            self.assertEqual(pager.xpath(".//a[@aria-current='page']/text()"), ["5"])
            self.assertIn("Files 97\u2013120 of 241 (241 findings)", pager.text_content())
        last = self.page(pagers[0].xpath(".//a[@aria-label='Page 11']/@href")[0])
        self.assertEqual(len(last.xpath("//*[@id='finding-list']/div")), 1)
        self.assertIn("SQL injection", last.xpath("string(//div[@class='filter-status'])"))
        self.assertFalse(last.xpath("//nav[contains(@class,'findings-pager')]//a[@rel='next']"))

        # The form sends the filters with the page number.
        form = pagers[0].xpath(".//form")[0]
        self.assertEqual({item.get("name"): item.get("value") for item in form.xpath(".//input")},
                         {"view": "findings", "type": "SQL injection", "findings": "5"})

        # Opening and closing a finding keeps its page.
        page = self.page(page.xpath("//a[@class='file-link']/@href")[3])
        row = page.xpath("//*[@id='finding-list']//article")[0]
        opened = self.page(row.xpath(".//a[@class='finding-title']/@href")[0])
        self.assertEqual(opened.xpath("//*[@id='finding-list']//article[@aria-current]/@data-finding"),
                         [row.get("data-finding")])
        closed = self.page(opened.xpath("//a[@class='finding-x']/@href")[0])
        self.assertEqual(closed.xpath("(//nav[contains(@class,'findings-pager')])[1]//a[@aria-current]/text()"), ["5"])

        # A page after the end still offers the way back.
        beyond = self.page(base + "&findings=99")
        self.assertIn("Page 99 does not exist", beyond.text_content())
        self.assertIn("findings=11", beyond.xpath("//nav[contains(@class,'findings-pager')]//a[@rel='prev']/@href")[0])

    def test_page_numbers_mark_only_real_gaps(self):
        for page, pages, expected in ((1, 1, [1]), (1, 3, [1, 2, 3]), (1, 36, [1, 2, 3, None, 36]),
                                      (5, 9, [1, 2, 3, 4, 5, 6, 7, 8, 9]),
                                      (18, 36, [1, None, 16, 17, 18, 19, 20, None, 36]),
                                      (99, 6, [1, None, 4, 5, 6])):
            with self.subTest(page=page, pages=pages):
                self.assertEqual(page_numbers(page, pages), expected)

    def test_detail_and_source_links_open_the_exact_span(self):
        folder = self.publish()
        finding = self.sqli(folder)
        base = "/studio/wp"
        detail = self.page(f"{base}?view=findings&finding={finding['id']}")
        self.assertIn(finding_title(finding), detail.xpath("string(//*[@id='finding-detail']/h3)"))
        links = detail.xpath("//*[@id='finding-detail']//a[contains(@href,'view=source')]/@href")
        # The toolbar and the scanner steps can link the same span more than once.
        ats = {parse_qs(urlsplit(url).query)["at"][0] for url in links}
        self.assertEqual(ats, {"sink", "source", *(f"s{index}" for index in range(len(finding["steps"])))})
        data = {name: (folder / name).read_bytes() for name in self.report(folder)["sources"]}
        for url in links:
            self.assertEqual(self.client.get(url).status_code, 200)
        for at, point in [("sink", finding["sink"]), ("source", finding["source"]),
                          *((f"s{index}", step) for index, step in enumerate(finding["steps"]))]:
            page = self.page(f"{base}?view=source&finding={finding['id']}&at={at}")
            span = point["span"]
            expected = data[point["path"]][span["start_byte"]:span["end_byte"]].decode()
            self.assertEqual(page.xpath("string(//mark)"), expected.splitlines()[0] if "\n" in expected else expected)
            self.assertIn(point["path"], page.xpath("string(//div[@class='file-bar'])"))
        self.assertIn("get_results", self.page(f"{base}?view=source&finding={finding['id']}&at=sink").xpath("string(//mark)"))
        (folder / "source/plugin.php").write_bytes(PLUGIN.encode() + b"\n")
        self.assertEqual(self.client.get(f"{base}?view=source&finding={finding['id']}").status_code, 409)

    def test_selected_finding_opens_beside_the_list(self):
        folder = self.publish()
        finding = self.sqli(folder)
        page = self.page(f"/studio/wp?view=findings&finding={finding['id']}")
        # The detail sits in the inspector so the list above keeps its place when a finding is chosen.
        self.assertEqual(len(page.xpath("//aside[@class='inspector']/article[@id='finding-detail']")), 1)
        self.assertEqual(page.xpath("//section[contains(@class,'findings')]//*[@id='finding-detail']"), [])
        self.assertEqual(page.xpath("string(//*[@id='finding-detail']/@data-finding)"), finding["id"])
        current = page.xpath("//*[@id='finding-list']//article[@aria-current]")
        self.assertEqual([row.get("data-finding") for row in current], [finding["id"]])
        # Priority has its own element beside the body, never inside the title link.
        row = current[0]
        self.assertEqual(row.xpath("string(strong[@class='priority'])"), str(finding["priority"]))
        self.assertEqual(row.xpath("string(div[@class='finding-body']/a[@class='finding-title'])"), finding_title(finding))
        self.assertIn("of", page.xpath("string(//*[@class='finding-position'])"))
        self.assertEqual(page.xpath("//*[@id='finding-detail']//a[@data-key='Escape']/@href")[0].count("finding="), 0)
        labels = page.xpath("//div[@class='facet']/span[@class='facet-label']/text()")
        self.assertEqual(labels[:2], ["Class", "Severity"])

    def test_exports_are_owner_only(self):
        folder = self.publish()
        base = "/studio/wp"
        saved = self.report(folder)
        response = self.client.get(base + "/findings.json")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.headers["Content-Disposition"].startswith("attachment"))
        self.assertEqual(response.mimetype, "application/json")
        exported = response.get_json(force=True)
        self.assertEqual(exported["findings"], [{**item, "title": finding_title(item)} for item in saved["findings"]])
        self.assertEqual(exported["limitations"], saved["limitations"])
        response = self.client.get(base + "/findings.sarif")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/sarif+json")
        self.assertTrue(response.headers["Content-Disposition"].startswith("attachment"))
        sarif = json.loads(response.data)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(saved["findings"]))
        other = app.test_client()
        with other.session_transaction() as session:
            session["owner"] = "someone-else"
        finding = self.sqli(folder)
        for url in (base + "/findings.json", base + "/findings.sarif", base + "?view=findings",
                    f"{base}?view=source&finding={finding['id']}"):
            self.assertEqual(other.get(url).status_code, 403, url)
        self.assertEqual(app.test_client().get(base + "/findings.sarif").status_code, 403)

    def test_revision_without_findings_points_to_review_refresh(self):
        folder = self.publish()
        (folder / FINDINGS_NAME).unlink()
        page = self.page("/studio/wp?view=findings")
        self.assertIn("Run review for this revision", page.text_content())
        self.assertFalse(page.xpath("//header[@class='findings-head']/h2/span[@class='count']"))
        self.assertEqual(self.client.get("/studio/wp/findings.json").status_code, 404)
        self.assertEqual(self.client.get("/studio/wp/findings.sarif").status_code, 404)
        self.assertEqual(self.client.get("/studio/wp?view=findings&finding=abc").status_code, 404)
        prepare_explorer(folder, self.owner, True)
        self.assertEqual(self.report(folder)["state"], "ready")
        self.assertIn("SQL injection", self.page("/studio/wp?view=findings").text_content())
        before = self.report(folder)["findings"]
        prepare_explorer(folder, self.owner, True)
        self.assertEqual(self.report(folder)["findings"], before)
        with patch("codevisor.pipeline.explorer_artifacts.run_scan", side_effect=RuntimeError("boom")), self.assertLogs(
                "codevisor.pipeline.explorer_artifacts", "WARNING"):
            prepare_explorer(folder, self.owner, True)
        self.assertEqual(self.report(folder)["state"], "failed")
        self.assertIsNone(prepare_explorer(folder, "someone-else", True))

    def test_scan_failure_never_fails_the_revision(self):
        secret = "SELECT secret FROM $_GET['private']"
        with patch("codevisor.pipeline.explorer_artifacts.run_scan", side_effect=RuntimeError(secret)):
            with self.assertLogs("codevisor.pipeline.explorer_artifacts", "WARNING") as logs:
                folder = self.publish()
        self.assertTrue((folder / ".owner").is_file())
        self.assertNotIn(secret, "\n".join(logs.output))
        self.assertNotIn("private", "\n".join(logs.output))
        report = self.report(folder)
        self.assertEqual((report["state"], report["findings"]), ("failed", []))
        self.assertTrue(report["limitations"])
        page = self.page("/studio/wp?view=findings")
        self.assertIn("scan failed", page.text_content())
        self.assertEqual(self.client.get("/studio/wp/findings.sarif").status_code, 200)
        self.assertEqual(self.client.get("/studio/wp").status_code, 200)

    def test_digest_mismatch_is_skipped_and_counted(self):
        folder = self.root / "mismatch"
        folder.mkdir()
        source = folder / "plugin.php"
        source.write_text(PLUGIN)
        real = backend.write_explorer_artifacts

        def tamper(destination, model, *args, **kwargs):
            (Path(destination) / "plugin.php").write_text(PLUGIN + "// changed\n")
            return real(destination, model, *args, **kwargs)

        with patch("codevisor.pipeline.backend.write_explorer_artifacts", side_effect=tamper):
            backend.resubmit_file(str(source), owner=self.owner, review_provider="off", render_mode="studio")
        report = self.report(folder)
        self.assertEqual((report["state"], report["skipped_files"], report["findings"]), ("ready", 1, []))
        self.assertTrue(any("digest" in text for text in report["limitations"]))
        self.assertEqual(report["notices"], ["1 source file(s) were missing or did not match their saved digest."])

    def test_claude_selection_enqueues_triage_after_publication(self):
        from codevisor.web import app as flask_app
        data = PLUGIN.encode()
        for provider, expected in (("claude_code", 1), ("local", 0), ("off", 0)):
            with self.subTest(provider=provider):
                revision_id, source = flask_app.revision_store().submit(
                    provider + ".php", self.owner, len(data), lambda path: path.write_bytes(data),
                    lambda job_id, source: (job_id, source))
                with patch("codevisor.pipeline.backend.enqueue_triage") as enqueue:
                    enqueue.side_effect = lambda folder, *args: self.assertTrue((folder / ".owner").is_file())
                    backend.resubmit_file(str(source), owner=self.owner, revision_id=revision_id,
                                          review_provider=provider, review_model="claude-test", render_mode="studio")
                self.assertEqual(enqueue.call_count, expected)
                if expected:
                    self.assertEqual(enqueue.call_args.args[1:], (self.owner, "claude_code", "claude-test"))
                    self.assertTrue((source.parent / FINDINGS_NAME).is_file())


from unittest.mock import MagicMock  # noqa: E402

from codevisor.review.finding_triage import TRIAGE_NAME  # noqa: E402
from tests.test_finding_triage import PLUGIN as MANY  # noqa: E402

CONNECTED = [{"id": "claude_code", "label": "Claude (Claude Code)", "model": "claude-test"}]
TOKEN = "t" * 64


def record(kind, confidence="high", line=6, path="source/plugin.php", summary=None):
    return {"state": "done", "model": "claude-test", "duration_ms": 10, "tool_calls": 3, "updated": 0, "verdict": {
        "finding_id": "x", "verdict": kind, "confidence": confidence,
        "summary": summary or f"summary for {kind}", "reasons": ["a reason"],
        "evidence": [{"path": path, "start_line": line, "end_line": line, "note": "cited"}],
        "check_first": f"check first for {kind}",
        "fp_cause": "sanitized" if kind == "likely_false_positive" else None}}


class TriageViewTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.owner = "triage-view-owner"
        self.client = self.session(self.owner)
        folder = self.root / "wp"
        folder.mkdir()
        archive = folder / "plugin.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("plugin.php", MANY)
        backend.resubmit_file(str(archive), owner=self.owner, review_provider="off", render_mode="studio")
        self.folder = folder
        report = json.loads((folder / FINDINGS_NAME).read_bytes())
        self.ids = [item["id"] for item in report["findings"]]
        self.assertGreaterEqual(len(self.ids), 5)
        self.write_triage({self.ids[1]: record("needs_human"),
                           self.ids[3]: record("likely_true_positive", "medium"),
                           self.ids[2]: record("likely_false_positive"),
                           self.ids[4]: record("likely_true_positive", "high", line=7)})

    def session(self, owner):
        client = app.test_client()
        with client.session_transaction() as session:
            session["owner"] = owner
            session["request_token"] = TOKEN
        return client

    def write_triage(self, findings, state="done"):
        document = {"schema": 1, "report_digest": "x", "findings": findings,
                    "job": {"state": state, "provider": "claude_code", "model": "claude-test", "job": "j",
                            "started": 0, "finished": 0, "requested": 4, "done": 2, "failed": 0}}
        (self.folder / TRIAGE_NAME).write_text(json.dumps(document))

    def page(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, url)
        return html.fromstring(response.data)

    def test_check_first_order_groups_and_skip_section(self):
        page = open_files(self.page, "/studio/wp?view=findings")
        panel = page.xpath("//section[@class='check-first']/article")
        order = [article.xpath(".//a[contains(@href,'finding=')]/@href")[0] for article in panel]
        self.assertEqual(len(panel), 5)
        self.assertIn(f"finding={self.ids[4]}", order[0])
        self.assertIn(f"finding={self.ids[3]}", order[1])
        self.assertIn(f"finding={self.ids[1]}", order[2])
        self.assertFalse([href for href in order if self.ids[2] in href])
        self.assertIn("check first for likely_true_positive", panel[0].text_content())
        self.assertIn("Not yet reviewed by AI", html.tostring(panel[-1], encoding="unicode"))
        first = page.xpath("//*[@id='finding-list']//summary")[0].text_content()
        self.assertIn("likely real", first)
        self.assertNotIn("skip", first)
        skip = page.xpath("//details[@id='skip-section']")[0]
        self.assertIn("Probably safe to skip (AI)", skip.text_content())
        self.assertIn("Value is sanitized", skip.text_content())
        self.assertIn("summary for likely_false_positive", skip.text_content())
        closed = self.page("/studio/wp?view=findings").xpath("//details[@id='skip-section']")[0]
        self.assertNotIn("open", closed.attrib)
        main = page.xpath("//*[@id='finding-list']//article//a[contains(@href,'finding=')][1]/@href")
        self.assertFalse([href for href in main if self.ids[2] in href])
        self.assertIn("AI assessment, not proof", page.text_content())

    def test_ai_filter(self):
        base = "/studio/wp?view=findings&ai="
        rows = lambda name: open_files(self.page, base + name).xpath("//*[@id='finding-list']//article")
        self.assertEqual([len(rows(name)) for name in ("real", "human", "skip", "untriaged")],
                         [2, 1, 1, len(self.ids) - 4])
        self.assertFalse(self.page(base + "skip").xpath("//details[@id='skip-section']"))
        self.assertEqual(self.client.get(base + "bogus").status_code, 404)

    def test_detail_and_evidence_links_open_exact_lines(self):
        with patch("codevisor.web.app.claude_connected", return_value=CONNECTED):
            detail = self.page(f"/studio/wp?view=findings&finding={self.ids[4]}")
        text = detail.xpath("string(//*[@id='finding-detail'])")
        for fragment in ("summary for likely_true_positive", "claude-test", "a reason", "cited",
                         "check first for likely_true_positive", "Re-check with Claude"):
            self.assertIn(fragment, text)
        link = detail.xpath("//ul[@class='finding-evidence']//a/@href")[0]
        self.assertIn("at=e0", link)
        source = self.page(link)
        self.assertEqual(source.xpath("string(//mark)"), MANY.splitlines()[6])
        self.assertEqual(self.client.get(f"/studio/wp?view=source&finding={self.ids[4]}&at=e1").status_code, 404)
        self.assertEqual(self.client.get(f"/studio/wp?view=source&finding={self.ids[0]}&at=e0").status_code, 404)
        self.assertEqual(self.client.get(f"/studio/wp?view=source&finding={self.ids[4]}&at=e100").status_code, 404)
        self.assertEqual(self.client.get(f"/studio/wp?view=source&finding={self.ids[4]}&at=eX").status_code, 404)
        # Cited lines beyond the file are refused.
        self.write_triage({self.ids[4]: record("needs_human", line=500)})
        self.assertEqual(self.client.get(f"/studio/wp?view=source&finding={self.ids[4]}&at=e0").status_code, 409)
        self.write_triage({self.ids[4]: record("needs_human", path="../outside.php")})
        self.assertEqual(self.client.get(f"/studio/wp?view=source&finding={self.ids[4]}&at=e0").status_code, 404)
        self.write_triage({self.ids[4]: record("needs_human")})
        (self.folder / "source/plugin.php").write_bytes(MANY.encode() + b"\n")
        self.assertEqual(self.client.get(link).status_code, 409)

    def test_triage_post_and_status_are_owner_only_and_token_checked(self):
        url = "/studio/wp/triage"
        with patch("codevisor.web.app.claude_connected", return_value=[]):
            self.assertEqual(self.client.post(url, data={"request_token": TOKEN}).status_code, 409)
        queue = MagicMock(return_value=True)
        with patch("codevisor.web.app.claude_connected", return_value=CONNECTED), patch("codevisor.web.app.enqueue_triage", queue):
            self.assertEqual(self.client.post(url, data={"scope": "top"}).status_code, 403)
            self.assertEqual(self.client.post(url, data={"scope": "top", "request_token": "x" * 64}).status_code, 403)
            other = self.session("someone-else")
            self.assertEqual(other.post(url, data={"scope": "top", "request_token": TOKEN}).status_code, 403)
            self.assertEqual(app.test_client().post(url, data={"scope": "top"}).status_code, 403)
            queue.assert_not_called()
            response = self.client.post(url, data={"scope": "top", "request_token": TOKEN})
            self.assertEqual(response.status_code, 303)
            self.assertIn("view=findings", response.headers["Location"])
            self.assertEqual((queue.call_args.kwargs["finding_ids"], queue.call_args.kwargs["limit"]), (None, 20))
            self.assertEqual(queue.call_args.args[2:4], ("claude_code", "claude-test"))
            self.client.post(url, data={"scope": "remaining", "request_token": TOKEN})
            self.assertEqual(queue.call_args.kwargs["limit"], 100)
            self.client.post(url, data={"scope": "finding", "finding": self.ids[0], "request_token": TOKEN})
            self.assertEqual((queue.call_args.kwargs["finding_ids"], queue.call_args.kwargs["limit"]), ([self.ids[0]], 1))
            calls = queue.call_count
            for data in ({"scope": "finding", "finding": "Fnothing"}, {"scope": "finding", "finding": "../x"}):
                self.assertEqual(self.client.post(url, data={**data, "request_token": TOKEN}).status_code, 404)
            self.assertEqual(self.client.post(url, data={"scope": "all", "request_token": TOKEN}).status_code, 400)
            self.assertEqual(queue.call_count, calls)
            queue.return_value = False
            self.assertEqual(self.client.post(url, data={"scope": "top", "request_token": TOKEN}).status_code, 409)
        with patch("codevisor.web.app.triage_active", return_value=False):
            status = self.client.get(url + "/status")
            self.assertEqual(status.json["state"], "done")
            self.assertEqual((status.json["requested"], status.json["done"]), (4, 2))
            self.assertEqual(self.session("someone-else").get(url + "/status").status_code, 403)
            self.assertEqual(app.test_client().get(url + "/status").status_code, 403)

    def test_progress_panel_while_a_job_runs(self):
        self.write_triage({self.ids[1]: record("needs_human")}, state="running")
        with patch("codevisor.web.app.triage_active", return_value=True), patch("codevisor.web.app.claude_connected", return_value=CONNECTED):
            self.assertEqual(self.client.get("/studio/wp/triage/status").json["state"], "running")
            page = self.page("/studio/wp?view=findings")
            panel = page.xpath("//*[@data-triage-status]")[0]
            self.assertIn("Claude is checking 3 of 4", panel.text_content())
            self.assertTrue(panel.get("data-triage-status").endswith("/studio/wp/triage/status"))
            self.assertTrue(page.xpath("//button[@name='scope' and @disabled]"))
        with patch("codevisor.web.app.triage_active", return_value=False):
            self.assertEqual(self.client.get("/studio/wp/triage/status").json["state"], "interrupted")
            self.assertFalse(self.page("/studio/wp?view=findings").xpath("//*[@data-triage-status]"))

    def test_actions_follow_provider_connection(self):
        with patch("codevisor.web.app.claude_connected", return_value=[]), patch("codevisor.web.app.triage_active", return_value=False):
            page = self.page("/studio/wp?view=findings")
            self.assertFalse(page.xpath("//form[@class='triage-actions']"))
            self.assertIn("Claude is not connected", page.text_content())
        with patch("codevisor.web.app.claude_connected", return_value=CONNECTED), patch("codevisor.web.app.triage_active", return_value=False):
            page = self.page("/studio/wp?view=findings")
            self.assertTrue(page.xpath("//form[@class='triage-actions']//button[@value='top']"))
            self.assertIn("sent to Anthropic", page.xpath("string(//form[@class='triage-actions'])"))

    def write_summary(self, state="done", **fields):
        from codevisor.review.finding_summary import SUMMARY_NAME
        report_bytes = (self.folder / FINDINGS_NAME).read_bytes()
        document = {"schema": 1, "report_digest": __import__("hashlib").sha256(report_bytes).hexdigest(),
                    "state": state, "provider": "claude_code", "model": "claude-test", "created": 0, "finished": 0,
                    "counts": {"high": 1, "medium": 1, "low": 1}, "total": len(self.ids), "listed": len(self.ids), **fields}
        (self.folder / SUMMARY_NAME).write_text(json.dumps(document))

    def test_summary_panel_shows_scanner_counts_and_model_text(self):
        report = json.loads((self.folder / FINDINGS_NAME).read_bytes())
        by = report["counts"]["by_severity"]
        with patch("codevisor.web.app.claude_connected", return_value=[]), patch("codevisor.web.app.summary_active", return_value=False):
            page = self.page("/studio/wp?view=findings")
            counts = page.xpath("string(//p[@class='summary-counts'])")
            self.assertIn(str(len(self.ids)), counts)
            for level in ("high", "medium", "low"):
                self.assertRegex(counts, r"%d\s+%s" % (by.get(level, 0), level))
            self.assertFalse(page.xpath("//form[@class='summary-actions']"))
            self.write_summary(summary={"overview": "Two injection paths dominate.", "next_step": "Parameterize queries.",
                                        "issues": [{"title": "SQL injection", "severity": "high",
                                                    "finding_ids": self.ids[:2], "explanation": "Input reaches queries."}]})
            page = self.page("/studio/wp?view=findings")
            text = page.xpath("string(//section[@class='findings-summary'])")
            for fragment in ("Two injection paths dominate.", "SQL injection", "HIGH", "2 findings",
                             "Parameterize queries.", "claude-test", "AI assessment, not proof"):
                self.assertIn(fragment, text)
            links = page.xpath("//ol[@class='summary-issues']//a/@href")
            self.assertEqual(len(links), 2)
            self.assertIn("finding=" + self.ids[0], links[0])
            self.assertEqual(self.client.get(links[0]).status_code, 200)
        with patch("codevisor.web.app.claude_connected", return_value=CONNECTED), patch("codevisor.web.app.summary_active", return_value=False):
            page = self.page("/studio/wp?view=findings")
            self.assertIn("Rewrite the summary", page.xpath("string(//form[@class='summary-actions'])"))
            self.assertIn("not source code", page.xpath("string(//form[@class='summary-actions'])"))

    def test_summary_states_failed_running_and_stale(self):
        with patch("codevisor.web.app.claude_connected", return_value=CONNECTED):
            self.write_summary("failed", error_code="timeout")
            with patch("codevisor.web.app.summary_active", return_value=False):
                text = self.page("/studio/wp?view=findings").xpath("string(//section[@class='findings-summary'])")
                self.assertIn("could not be written (it took too long)", text)
                self.assertIn("Write a summary with Claude", text)
            with patch("codevisor.web.app.summary_active", return_value=True):
                page = self.page("/studio/wp?view=findings")
                self.assertTrue(page.xpath("//*[@data-summary-status]"))
                self.assertTrue(page.xpath("//form[@class='summary-actions']//button[@disabled]"))
            self.write_summary("running")
            with patch("codevisor.web.app.summary_active", return_value=False):
                self.assertIn("could not be written",
                              self.page("/studio/wp?view=findings").xpath("string(//section[@class='findings-summary'])"))
            self.write_summary(summary={"overview": "Old text", "next_step": "", "issues": []})
            (self.folder / FINDINGS_NAME).write_bytes((self.folder / FINDINGS_NAME).read_bytes() + b" ")
            with patch("codevisor.web.app.summary_active", return_value=False):
                text = self.page("/studio/wp?view=findings").xpath("string(//section[@class='findings-summary'])")
                self.assertNotIn("Old text", text)

    def test_summary_post_and_status_are_owner_only_and_token_checked(self):
        url = "/studio/wp/summary"
        with patch("codevisor.web.app.claude_connected", return_value=[]):
            self.assertEqual(self.client.post(url, data={"request_token": TOKEN}).status_code, 409)
        queue = MagicMock(return_value=True)
        with patch("codevisor.web.app.claude_connected", return_value=CONNECTED), patch("codevisor.web.app.enqueue_summary", queue):
            self.assertEqual(self.client.post(url).status_code, 403)
            self.assertEqual(self.client.post(url, data={"request_token": "x" * 64}).status_code, 403)
            self.assertEqual(self.session("someone-else").post(url, data={"request_token": TOKEN}).status_code, 403)
            queue.assert_not_called()
            response = self.client.post(url, data={"request_token": TOKEN})
            self.assertEqual(response.status_code, 303)
            self.assertIn("view=findings", response.headers["Location"])
            self.assertEqual(queue.call_args.args[2:4], ("claude_code", "claude-test"))
            self.assertEqual(self.client.post(url, data={"request_token": TOKEN, "provider": "claude_code:claude-opus-test"}).status_code, 409)
            queue.return_value = False
            self.assertEqual(self.client.post(url, data={"request_token": TOKEN}).status_code, 409)
        opus = CONNECTED + [{"id": "claude_code:claude-opus-test", "label": "Opus", "model": "claude-opus-test"}]
        queue = MagicMock(return_value=True)
        with patch("codevisor.web.app.claude_connected", return_value=opus), patch("codevisor.web.app.enqueue_summary", queue):
            self.client.post(url, data={"request_token": TOKEN, "provider": "claude_code:claude-opus-test"})
            self.assertEqual(queue.call_args.args[2:4], ("claude_code", "claude-opus-test"))
            page = self.page("/studio/wp?view=findings")
            self.assertEqual(len(page.xpath("//form[@class='summary-actions']//select/option")), 2)
            self.assertEqual(len(page.xpath("//form[@class='triage-actions']//select/option")), 2)
        with patch("codevisor.web.app.summary_active", return_value=False):
            self.assertEqual(self.client.get(url + "/status").json["state"], "none")
            self.assertEqual(self.session("someone-else").get(url + "/status").status_code, 403)
            self.assertEqual(app.test_client().get(url + "/status").status_code, 403)

    def test_triage_post_uses_the_chosen_model(self):
        url = "/studio/wp/triage"
        opus = CONNECTED + [{"id": "claude_code:claude-opus-test", "label": "Opus", "model": "claude-opus-test"}]
        queue = MagicMock(return_value=True)
        with patch("codevisor.web.app.claude_connected", return_value=opus), patch("codevisor.web.app.enqueue_triage", queue):
            self.client.post(url, data={"scope": "top", "provider": "claude_code:claude-opus-test", "request_token": TOKEN})
            self.assertEqual(queue.call_args.args[2:4], ("claude_code", "claude-opus-test"))
            self.assertEqual(self.client.post(url, data={"scope": "top", "provider": "bogus", "request_token": TOKEN}).status_code, 409)

    def test_exports_include_triage(self):
        data = self.client.get("/studio/wp/findings.json").get_json(force=True)
        by_id = {item["id"]: item for item in data["findings"]}
        self.assertEqual(by_id[self.ids[3]]["aiTriage"], {
            "verdict": "likely_true_positive", "confidence": "medium", "summary": "summary for likely_true_positive",
            "fpCause": None, "model": "claude-test"})
        self.assertEqual(by_id[self.ids[2]]["aiTriage"]["fpCause"], "sanitized")
        self.assertNotIn("aiTriage", by_id[self.ids[0]])
        sarif = json.loads(self.client.get("/studio/wp/findings.sarif").data)
        results = sarif["runs"][0]["results"]
        triaged = [item for item in results if "aiTriage" in item["properties"]]
        self.assertEqual(len(triaged), 4)
        self.assertEqual(len(results), len(self.ids))
        self.assertNotIn("suppressions", json.dumps(sarif))
        self.assertEqual(json.loads((self.folder / TRIAGE_NAME).read_text())["findings"][self.ids[4]]["verdict"]["evidence"][0]["note"], "cited")
        self.assertNotIn("cited", json.dumps(sarif))

    def test_picker_shows_claude_option_and_disclosure(self):
        disconnected = [{"id": "off", "label": "Static", "model": "Static"},
                        {"id": "claude_code", "label": "Claude (Claude Code)", "model": None}]
        with patch("codevisor.web.app.provider_options", return_value=disconnected):
            page = html.fromstring(self.client.get("/").data)
            option = page.xpath("//option[@value='claude_code']")[0]
            self.assertIn("disabled", option.attrib)
            self.assertIn("Setup required", option.text_content())
            self.assertIn("sent to Anthropic", page.xpath("string(//small[@data-claude-disclosure])"))
            self.assertEqual(page.xpath("//details[@data-claude-status]/@data-claude-status")[0],
                             "/review-models/claude_code")
        connected = [{"id": "claude_code:claude-test", "label": "Test", "model": "claude-test"}]
        with patch("codevisor.web.app.provider_options", return_value=connected), patch.dict("os.environ", {"CODEVISOR_CLOUD_SOCKET": "x"}):
            page = html.fromstring(self.client.get("/").data)
            option = page.xpath("//option[@value='claude_code:claude-test']")[0]
            self.assertNotIn("disabled", option.attrib)
            self.assertIn("claude-test", option.text_content())
            self.assertFalse(page.xpath("//option[@value='claude_code:claude-test' and @selected]"))
            self.assertEqual(self.client.get("/review-models/claude_code").json, {"models": connected, "retry": True})

