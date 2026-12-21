"""Owned multi-file source navigation and catalog fixtures through the compile-only worker."""

import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from lxml import html

from codevisor.web.app import app
from codevisor.pipeline import backend
from codevisor.pipeline.explorer_artifacts import LEADS_NAME, prepare_explorer
from codevisor.analysis.explorer_index import INDEX_NAME
from codevisor.review.review_protocol import parse_reviews, validate_facts
from tests.http_support import request_headers


MAIN = """<?php
function present() {
    /* Café */ $title = $_GET['title'];
    $alias = $title;
    $display = Caption::format($alias);
    echo $display;
    $title = 'new';
    $later = Caption::format($title);
    echo $later;
    // $title
}
"""
CLASS = """<?php
class Caption {
    public static function format($word) {
        return htmlspecialchars($word);
    }
}
"""
NAMESPACE_PAGE = r"""<?php
namespace Catalog;
function title() {
    $raw = $_GET['title'];
    $display = FILTER_VAR($raw);
    $other = \filter_var($raw, FILTER_VALIDATE_EMAIL);
    $copy = decorate($raw);
}"""
NAMESPACE_HELPERS = r"""<?php
namespace Catalog;
function filter_var($label) { return \htmlspecialchars($label); }
function decorate($text) { return \htmlentities($text); }
"""


class ReferenceTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        config = patch.dict(app.config, UPLOAD_FOLDER=temp.name, TESTING=True)
        config.start()
        self.addCleanup(config.stop)
        self.client = app.test_client()
        request_headers(self.client)
        with self.client.session_transaction() as session:
            self.owner = session["owner"]

    def publish(self, main=MAIN, helper=CLASS, provider="off"):
        folder = self.root / "book"
        folder.mkdir()
        archive = folder / "book.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("Pages/Title.php", main)
            bundle.writestr("Views/Caption.php", helper)
        backend.resubmit_file(str(archive), owner=self.owner, review_provider=provider, render_mode="studio")
        return folder

    def page(self, query=""):
        response = self.client.get("/studio/book" + query)
        self.assertEqual(response.status_code, 200)
        return html.fromstring(response.data)

    def trace(self, name, occurrence=0):
        ids = self.page().xpath("//span[@data-variable and text()=$name]/@data-variable", name=name)
        return self.page("?view=trace&variable=" + ids[occurrence])

    def test_selection_uses_indexed_utf8_and_interpolation_spans(self):
        self.publish("""<?php
function present(){
    $étiquette = $_GET['caption'];
    $label = $étiquette;
    echo "Hello $label and {$label}";
    echo 'fixed $label'; // $label
}""")
        page = self.page()
        tokens = page.xpath("//span[@data-variable]")
        self.assertEqual([token.text for token in tokens],
                         ["$étiquette", "$_GET", "$label", "$étiquette", "$label", "$label"])
        self.assertEqual(len({token.get("data-variable") for token in tokens}), 6)
        for token in tokens[-2:]:
            ident = token.get("data-variable")
            graph = self.page("?view=trace&variable=" + ident)
            link = graph.xpath("//a[@class='trace-card']/@href")[0]
            marked = html.fromstring(self.client.get(link).data).xpath("//mark/span/@data-variable")
            self.assertEqual(marked, [ident])
        self.assertEqual(self.trace("$étiquette").xpath("//a[@class='trace-card']/code/mark/text()"),
                         ["$étiquette", "$étiquette", "$label", "$label", "$label"])

    def test_selection_reassignment_return_isolation_links_notes_and_stale_bytes(self):
        folder = self.publish()
        source = self.page()
        self.assertEqual(len(source.xpath("//span[@data-variable and text()='$title']")), 4)
        self.assertEqual(source.xpath("string(//mark)"), "$_GET")
        trace = self.trace("$title")
        names = trace.xpath("//a[@class='trace-card']/code/mark/text()")
        self.assertEqual(names, ["$title", "$title", "$alias", "$alias", "$word", "$word", "$display", "$display"])
        self.assertIn("source/Views/Caption.php:4", trace.text_content())
        self.assertNotIn("$later", trace.text_content())
        self.assertIn("$later", self.trace("$title", 2).text_content())
        links = trace.xpath("//a[@class='trace-card']/@href")
        for url, name in zip(links, names):
            self.assertEqual(html.fromstring(self.client.get(url).data).xpath("string(//mark)"), name)
        form = trace.xpath("//section[@id='scope-notes']//form")[0]
        fields = {node.get("name"): node.get("value") for node in form.xpath(".//input")}
        fields["note"] = "Check caption case."
        reply = self.client.post(form.get("action"), data=fields)
        self.assertEqual(reply.status_code, 303)
        self.assertIn("view=trace", reply.location)
        self.assertIn(b"Check caption case.", self.client.get(reply.location).data)
        self.assertEqual(app.test_client().get(reply.location).status_code, 403)
        self.assertEqual(self.client.get("/studio/book?view=trace&variable=9999").status_code, 404)
        self.assertEqual(self.client.get("/studio/book?view=trace").status_code, 400)
        (folder / "source/Views/Caption.php").write_text("<?php\n")
        self.assertEqual(self.client.get(reply.location).status_code, 409)

    def test_custom_wrapper_and_model_pattern_exchange(self):
        def review(_socket, facts):
            self.assertTrue(validate_facts(facts))
            self.assertNotIn("Caption", json.dumps(facts))
            self.assertNotIn("title", json.dumps(facts))
            self.assertEqual([f.get("shape") for f in facts], [None, "project_return", "php_name"])
            return {"record_1": {"focus": "more_context", "check": "syntax", "followup": "check_output"},
                    "record_2": {"focus": "custom", "check": "encoding"},
                    "record_3": {"focus": "builtin", "check": "encoding"}}

        with patch.dict("os.environ", {"CODEVISOR_REVIEW_SOCKET": "local.sock"}), \
                patch("codevisor.review.automatic_review._request_model", side_effect=review):
            folder = self.publish(provider="local")
        report = json.loads((folder / LEADS_NAME).read_bytes())
        self.assertEqual(report["model"]["control_reviewed"], 2)
        inventory = report["inputs"]
        controls = inventory["controls"]["items"]
        self.assertEqual([c["origin"] for c in controls], ["builtin", "custom", "custom"])
        self.assertTrue(all(c["model_category"]["agrees"] for c in controls))
        self.assertEqual(inventory["items"][0]["handling"]["control"], controls[1]["id"])
        self.assertIn("Project wrapper", self.page().text_content())
        security = self.page("?view=security")
        self.assertEqual(len(security.xpath("//a[@class='wrapper-link']")), 2)
        self.assertIn("AI pattern review", security.text_content())
        self.assertFalse(validate_facts([dict(id=1, kind="control", operation="escape", shape="untrusted")]))
        self.assertFalse(validate_facts([dict(id=1, kind="control", operation="escape", shape="php_name", path="x")]))

    def test_namespaced_wrapper_has_one_origin_and_stable_control_links(self):
        folder = self.publish(NAMESPACE_PAGE, NAMESPACE_HELPERS)
        inputs = json.loads((folder / LEADS_NAME).read_bytes())["inputs"]
        catalog = inputs["controls"]
        self.assertEqual(catalog["total"], 5)
        self.assertEqual(catalog["counts"], {"filter_var": 1, "htmlspecialchars": 1, "htmlentities": 1,
                                             r"catalog\filter_var": 1, r"catalog\decorate": 1})
        self.assertEqual([item["id"] for item in catalog["items"]], [1, 2, 3, 4, 6])
        self.assertEqual(inputs["items"][0]["handling"]["control"], 1)
        self.assertEqual(catalog["items"][0]["origin"], "custom")
        self.assertEqual(catalog["items"][1]["origin"], "builtin")
        self.assertEqual(len(self.page("?view=security").xpath("//a[@class='control-row']")), 5)
        self.assertIn("Project wrapper", self.page().text_content())
        graph = self.trace("$raw")
        self.assertIn("control=1", graph.xpath("//div[@class='trace-control']/a[text()='FILTER_VAR']/@href")[0])
        for ident, name in [(1, "FILTER_VAR"), (2, r"\filter_var"), (5, "FILTER_VAR"), (6, "decorate")]:
            page = self.page(f"?control={ident}")
            self.assertEqual(page.xpath("string(//mark)"), name)
        alias = self.page("?control=5")
        self.assertIn(r"Open Catalog\filter_var", alias.text_content())
        form = alias.xpath("//section[@id='scope-notes']//form")[0]
        fields = {node.get("name"): node.get("value") for node in form.xpath(".//input")}
        fields.update(anchor="control:5", note="Confirm spelling")
        self.assertEqual(self.client.post(form.get("action"), data=fields).status_code, 303)
        self.assertIn("Confirm spelling", self.page("?control=1").text_content())
        self.assertEqual(app.test_client().get("/studio/book?control=5").status_code, 403)

    def test_namespaced_wrapper_count_beyond_link_limit(self):
        with patch("codevisor.analysis.input_inventory.MAX_CONTROLS", 1):
            folder = self.publish(NAMESPACE_PAGE.replace("FILTER_VAR($raw)", r"\filter_var($raw)")
                                  .replace(r"\filter_var($raw, FILTER_VALIDATE_EMAIL)", "FILTER_VAR($raw)"),
                                  NAMESPACE_HELPERS)
        catalog = json.loads((folder / LEADS_NAME).read_bytes())["inputs"]["controls"]
        self.assertEqual(len(catalog["items"]), 1)
        self.assertEqual(catalog["total"], 5)
        self.assertEqual(catalog["counts"]["filter_var"], 1)
        self.assertEqual(catalog["counts"][r"catalog\filter_var"], 1)
        self.assertEqual(self.client.get("/studio/book?control=5").status_code, 404)

    def test_unconfirmed_project_declaration_keeps_unknown_origin(self):
        folder = self.publish(NAMESPACE_PAGE, NAMESPACE_HELPERS.replace(r"\htmlspecialchars($label)", "$label"))
        catalog = json.loads((folder / LEADS_NAME).read_bytes())["inputs"]["controls"]
        self.assertEqual(catalog["total"], 4)
        self.assertEqual(catalog["items"][0]["origin"], "unknown")
        self.assertEqual(catalog["items"][0]["kind"], "unknown_filter")
        self.assertNotIn("wrapper", catalog["items"][0])

    def test_constructed_receiver_and_unresolved_dispatch(self):
        self.publish("""<?php
function paint($external){
    $p = new Caption();
    $left = $_POST['caption'];
    $rendered = $p->format($left);
    $external->format($rendered);
}
""", CLASS.replace("public static", "public"))
        trace = self.trace("$left")
        self.assertIn("unique public method", trace.text_content())
        self.assertIn("$word", trace.text_content())
        self.assertIn("No unique supported", trace.text_content())
        self.assertEqual(trace.xpath("//a[@class='trace-card']/code/mark/text()").count("$word"), 2)

    def test_old_index_rebuild_and_limit(self):
        folder = self.publish()
        with sqlite3.connect(folder / INDEX_NAME) as db:
            db.execute("DELETE FROM meta WHERE key='variable_limit'")
        self.assertIn("run review", self.page().text_content())
        with patch("codevisor.analysis.variable_references.MAX_OCCURRENCES", 5):
            prepare_explorer(folder, self.owner, True)
        self.assertIn("Partial graph", self.trace("$title").text_content())

    def test_unrelated_calls_and_branch_do_not_claim_handling(self):
        self.publish("""<?php
function present($flag) {
    $a = $_GET['title'];
    if ($flag) { $a = 'new'; }
    $unused = Caption::format($a);
}
""")
        trace = self.trace("$a")
        self.assertEqual(len(trace.xpath("//a[@class='trace-card']")), 1)
        self.assertIn("No check recorded", self.page().text_content())
        self.assertIn("manual inspection", self.trace("$a", 1).text_content())

    def test_distinct_occurrences_on_one_line_and_two_users_of_a_copy(self):
        self.publish("""<?php
function present() {
    $first = $_GET['letter']; $second = $first; $third = $first;
    $first = 'other'; echo $first;
}
""")
        graph = self.trace("$first")
        self.assertEqual(len(graph.xpath("//ol[@class='fork']/li")), 2)
        self.assertEqual(graph.xpath("//a[@class='trace-card']/code/mark/text()"),
                         ["$first", "$first", "$second", "$first", "$third"])
        self.assertEqual(self.trace("$first", 1).xpath("//a[@class='trace-card']/code/mark/text()"),
                         ["$first", "$second"])

    def test_model_can_abstain_but_cannot_change_control_origin(self):
        facts = [dict(id=1, kind="control", shape="project_return", operation="escape")]
        result = parse_reviews({"record_1": {"focus": "unknown", "check": "unknown_filter"}}, facts)
        self.assertEqual(result[1], ("unknown", "unknown_filter", None))
        with self.assertRaises(ValueError):
            parse_reviews({"record_1": {"focus": "builtin", "check": "encoding"}}, facts)

    def test_pattern_review_follows_the_recorded_call(self):
        response = {"record_1": {"focus": "more_context", "check": "syntax", "followup": "check_output"},
                    "record_2": {"focus": "unknown", "check": "unknown_filter"},
                    "record_3": {"focus": "builtin", "check": "encoding"}}
        with patch.dict("os.environ", {"CODEVISOR_REVIEW_SOCKET": "local.sock"}), \
                patch("codevisor.review.automatic_review._request_model", return_value=response) as model:
            folder = self.publish(provider="local")
            source = self.page()
            input_map = html.fromstring(self.client.get("/explore/book/inputs").data)
            graph = self.trace("$title")
            catalog = self.page("?view=security").get_element_by_id("control-list")
            for page in [source, input_map, graph, self.page("?control=2"), catalog]:
                result = page.xpath(".//*[@data-control-review='2']")
                self.assertEqual(len(result), 1)
                self.assertIn("uncertain", result[0].text_content())
            self.assertIn("agrees", graph.xpath("string(//*[@data-control-review='1'])"))
            self.assertFalse(graph.xpath("//*[@data-control-review='3']"))
            self.assertIn("Encoding observed", source.text_content())
            model.assert_called_once()
        report = folder / LEADS_NAME
        partial = json.loads(report.read_bytes())
        partial["inputs"]["controls"]["items"][1].pop("model_category")
        partial["model"].update(state="partial", control_reviewed=1)
        report.write_text(json.dumps(partial))
        self.assertIn("Pattern not reviewed", self.page().text_content())
        self.assertNotIn("agrees", self.page().xpath("string(//*[@data-control-review='2'])"))

    def test_model_outage_keeps_project_and_builtin_evidence(self):
        with patch.dict("os.environ", {"CODEVISOR_REVIEW_SOCKET": "local.sock"}), \
                patch("codevisor.review.automatic_review._request_model", side_effect=OSError):
            folder = self.publish(provider="local")
        report = json.loads((folder / LEADS_NAME).read_bytes())
        self.assertEqual(report["model"]["state"], "unavailable")
        self.assertIn("Project wrapper", self.page().text_content())
        self.assertIn("Pattern review unavailable", self.trace("$title").text_content())
        self.assertIn("PHP built-in", self.page("?view=security").text_content())

    def test_control_results_are_local_to_the_exact_argument(self):
        folder = self.publish("""<?php
function present() {
    $title = $_GET['title'];
    filter_var($title, FILTER_SANITIZE_EMAIL);
    $copy = $title;
    $text = Caption::format($copy);
    $other = $copy;
}
""")
        report = json.loads((folder / LEADS_NAME).read_bytes())
        handling = report["inputs"]["items"][0]["handling"]
        self.assertEqual(handling["result"], {"use": "discarded"})
        self.assertEqual(self.page().xpath("string(//span[contains(@class,'handling-status')])"), "Result discarded")
        input_map = html.fromstring(self.client.get("/explore/book/inputs").data)
        self.assertIn("This statement ignores the return value", input_map.text_content())
        graph = self.trace("$title")
        labels = graph.xpath("//div[@class='trace-control']")
        self.assertEqual(len(labels), 3)
        self.assertIn("Result discarded", labels[0].text_content())
        self.assertIn("Result assigned to $text", labels[1].text_content())
        self.assertIn("Result returned", labels[2].text_content())
        self.assertEqual([label.xpath("string(../a/code/mark)") for label in labels], ["$title", "$copy", "$word"])
        for label in labels:
            link = label.xpath("a/@href")[0]
            page = html.fromstring(self.client.get(link).data)
            self.assertEqual(page.xpath("string(//mark)"), label.xpath("string(a)"))
        self.assertFalse(self.trace("$other").xpath("//div[@class='trace-control']"))

    def test_prior_result_metadata_is_optional(self):
        folder = self.publish()
        report = folder / LEADS_NAME
        previous = json.loads(report.read_bytes())
        previous["review_version"] = 7
        for call in previous["inputs"]["controls"]["items"]:
            call.pop("result")
            call.pop("argument_start", None)
        previous["inputs"]["items"][0]["handling"].pop("result")
        report.write_text(json.dumps(previous))
        self.assertIn("Encoding observed", self.page().text_content())
        self.assertIn("Project wrapper", self.page("?view=security").text_content())
        self.assertFalse(self.trace("$title").xpath("//div[@class='trace-control']"))
        self.assertIn(b"Run review for this revision", self.client.get("/explore/book").data)
