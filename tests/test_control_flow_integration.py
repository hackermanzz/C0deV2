"""Verify control-flow and source evidence through published graph views."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from flask import render_template
from lxml import html
from markupsafe import escape

from codevisor.pipeline import backend
from codevisor.web import app as flask_app


SOURCE = (
    "<?php\r\n"
    "function Tone() { return 'green'; }\r\n"
    "function Flow($go) {\r\n"
    "    /* Café */ Tone();\r\n"
    "    if ($go) {\r\n"
    "        return '<em>Café</em>';\r\n"
    "    }\r\n"
    "    return 'later';\r\n"
    "}\r\n"
).encode("utf-8")


class ControlFlowIntegrationTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(flask_app.app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.owner = "control-flow-owner"
        self.browser = flask_app.app.test_client()
        with self.browser.session_transaction() as session:
            session["owner"] = self.owner

    def analyze(self, name, source_bytes=SOURCE):
        folder = self.root / name
        folder.mkdir()
        source = folder / "control_flow.php"
        source.write_bytes(source_bytes)
        result = backend.resubmit_file(str(source), owner=self.owner)
        self.assertEqual(Path(result), folder)
        model = json.loads((folder / "instructions.json").read_bytes())
        flow = json.loads((folder / "control_flow.json").read_bytes())
        return source, model, flow

    def test_flow_and_exact_source_links_survive_the_normal_worker_path(self):
        source, instructions, flow = self.analyze("navigation")
        self.assertEqual(flow["schema"], 1)
        self.assertIn("function", json.loads(source.with_suffix(".php.json").read_bytes()))
        scope = next(scope for scope in instructions["scopes"] if scope["name"] == "Flow")
        cfg = next(item for item in flow["scopes"] if item["id"] == scope["id"])
        branch = next(op for op in scope["instructions"] if op["opcode"] == "JMPZ")
        target_index = int(branch["operands"].rsplit("->", 1)[1])
        block = next(block for block in cfg["blocks"] if block["end"] == branch["index"])
        self.assertEqual({(edge["kind"], edge["target"]) for edge in block["successors"]},
                         {("true", branch["index"] + 1), ("false", target_index)})

        response = self.browser.get(f"/view_graph/navigation/{scope['id']}")
        self.assertEqual(response.status_code, 200)
        graph = html.fromstring(response.data)
        self.assertEqual(graph.xpath("string(//*[@id='graph-purpose'])"), "Source-line graph")
        self.assertEqual(graph.xpath(f"//*[@data-block-start='{block['start']}']//a[@data-edge-kind='false']/@href"),
                         [f"#flow-block-{target_index}"])

        early_return = next(op for op in scope["instructions"] if op["opcode"] == "RETURN" and op["line"] == 6)
        [line_url] = graph.xpath(f"//a[@data-source-kind='instruction'][@data-source-index='{early_return['index']}']/@href")
        line = self.browser.get(line_url)
        self.assertEqual(line.status_code, 200)
        self.assertIn(b"VLD physical line", line.data)
        self.assertIn(b"&lt;em&gt;Caf\xc3\xa9&lt;/em&gt;", line.data)
        self.assertEqual(html.fromstring(line.data).xpath("string(//*[@id='source-excerpt'])"),
                         "        return '<em>Café</em>';")
        self.assertFalse(html.fromstring(line.data).xpath("//*[@id='source-excerpt']//em"))

        [call_url] = graph.xpath("//a[@data-source-kind='call']/@href")
        call = self.browser.get(call_url)
        self.assertEqual(call.status_code, 200)
        self.assertIn(b"Exact call target text", call.data)
        record = next(call for call in instructions["calls"] if call["caller_key"] == scope["key"])
        self.assertEqual(record["span"]["start_byte"], SOURCE.index(b"Tone();"))
        self.assertEqual(html.fromstring(call.data).xpath("string(//*[@id='source-excerpt'])"), "Tone")

        [scope_url] = graph.xpath("//a[@data-source-kind='declaration']/@href")
        declaration = self.browser.get(scope_url)
        self.assertEqual(declaration.status_code, 200)
        start, end = scope["span"]["start_byte"], scope["span"]["end_byte"]
        original = SOURCE[start:end].decode()
        self.assertIn(escape(original).encode("utf-8"), declaration.data)
        rendered = html.fromstring(declaration.data).xpath("string(//*[@id='source-excerpt'])")
        self.assertEqual(rendered.replace("\r\n", "\n"), original.replace("\r\n", "\n"))

    def test_source_requires_owner_contained_current_bytes_and_valid_selection(self):
        source, instructions, _ = self.analyze("private")
        scope = next(scope for scope in instructions["scopes"] if scope["name"] == "Flow")
        url = f"/view_graph/private/{scope['id']}/source"
        stranger = flask_app.app.test_client()
        self.assertEqual(stranger.get(f"{url}/declaration").status_code, 403)
        self.assertEqual(stranger.get("/uploads/user_upload/private/control_flow.json").status_code, 403)
        self.assertEqual(self.browser.get(f"{url}/call/999").status_code, 404)
        source.write_bytes(SOURCE + b"\n")
        stale = self.browser.get(f"{url}/declaration")
        self.assertEqual(stale.status_code, 409)
        self.assertIn(b"does not match the saved revision digest", stale.data)

        outside = self.root / "outside.php"
        outside.write_bytes(SOURCE)
        source.unlink()
        source.symlink_to(outside)
        forbidden = self.browser.get(f"{url}/declaration")
        self.assertEqual(forbidden.status_code, 404)
        self.assertNotIn(b"Caf", forbidden.data)

    def test_unsupported_flow_and_synthetic_lines_are_visible(self):
        source, instructions, flow = self.analyze("partial", (
            b"<?php\nfunction Choose($tone) {\n"
            b"    return match ($tone) { 1 => 'navy', 2 => 'cyan', 3 => 'green', default => 'ochre' };\n"
            b"}\n"
        ))
        scope = next(scope for scope in instructions["scopes"] if scope["name"] == "Choose")
        cfg = next(item for item in flow["scopes"] if item["id"] == scope["id"])
        match = next(op for op in scope["instructions"] if op["opcode"] == "MATCH")
        block = next(block for block in cfg["blocks"] if block["end"] == match["index"])
        self.assertEqual(block["successors"], [])
        graph = self.browser.get(f"/view_graph/{source.parent.name}/{scope['id']}")
        self.assertIn(b"The VLD match table omits its default destination", graph.data)
        file_scope = next(scope for scope in instructions["scopes"] if scope["kind"] == "file")
        op = next(op for op in file_scope["instructions"] if op["span"] is None)
        file_graph = f"/view_graph/partial/{file_scope['id']}"
        self.assertIn(b"Source span unavailable", self.browser.get(file_graph).data)
        self.assertEqual(self.browser.get(f"{file_graph}/source/instruction/{op['index']}").status_code, 404)

    def test_legacy_graph_displays_without_the_new_artifacts(self):
        source, instructions, _ = self.analyze("legacy")
        for artifact in ("control_flow.json", "instructions.json", ".explorer.sqlite"):
            (source.parent / artifact).unlink()
        scope = next(scope for scope in instructions["scopes"] if scope["name"] == "Flow")
        url = f"/view_graph/legacy/{scope['id']}"
        graph = self.browser.get(url)
        self.assertEqual(graph.status_code, 200)
        self.assertIn(b"Saved control flow is unavailable for this revision", graph.data)
        self.assertIn(f"/graphs/{scope['id']}.svg".encode(), graph.data)
        self.assertEqual(self.browser.get(f"{url}/source/declaration").status_code, 404)

    def test_trace_overlay_does_not_label_itself_as_control_flow_evidence(self):
        with flask_app.app.test_request_context():
            graph = render_template(
                "view_graph.html", filename="trace", active_func_id=1, file_function_map={},
                html_file_path="/uploads/user_upload/trace/graphs/security.svg", trace_values={},
            )
        self.assertIn("/graphs/security.svg", graph)
        self.assertNotIn('id="control-flow"', graph)
        self.assertNotIn('id="graph-purpose"', graph)
