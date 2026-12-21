"""Integration checks for versioned instruction evidence and graph navigation."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from lxml import html

from codevisor.pipeline import backend
from codevisor.web import app as flask_app
from codevisor.pipeline.revision_store import RevisionInputError


CORPUS = Path(__file__).parent / "fixtures" / "parser_corpus"


class InstructionIntegrationTests(unittest.TestCase):
    def setUp(self):
        project = TemporaryDirectory()
        self.addCleanup(project.cleanup)
        self.root = Path(project.name)
        self.owner = "instruction-test-owner"
        config = patch.dict(flask_app.app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True})
        config.start()
        self.addCleanup(config.stop)
        self.browser = flask_app.app.test_client()
        with self.browser.session_transaction() as session:
            session["owner"] = self.owner

    def project(self, name):
        directory = self.root / name
        directory.mkdir()
        return directory

    def analyze(self, source):
        self.assertEqual(backend.resubmit_file(str(source), owner=self.owner), str(source.parent))
        return self.read_json(source.parent / "instructions.json")

    @staticmethod
    def read_json(path):
        return json.loads(path.read_text(encoding="utf-8"))

    def test_project_links_only_unique_calls_and_shows_resolution_evidence(self):
        directory = self.project("cross-file")
        archive = directory / "palette.zip"
        caller = rb"""<?php
namespace Palette;
function Draw() {
    UniqueHue();
    \Palette\SharedHue();
    \Palette\MissingHue();
}
"""
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("Caller.php", caller)
            bundle.writestr("Unique.php", "<?php namespace Palette; function UniqueHue() { return 'red'; }")
            for filename in ("First.php", "Second.php"):
                bundle.writestr(filename, "<?php namespace Palette; function SharedHue() { return 'blue'; }")

        with patch.object(backend, "generate_vld", wraps=backend.generate_vld) as compile_source:
            model = self.analyze(archive)
        self.assertEqual(compile_source.call_count, 4)
        self.assertEqual(model["schema"], 1)
        scopes = {scope["key"]: scope for scope in model["scopes"]}
        function = next(scope for scope in scopes.values() if scope["name"] == "Palette\\Draw")
        calls = [call for call in model["calls"] if call["caller_key"] == function["key"]]
        self.assertEqual([(call["spelling"], call["status"]) for call in calls], [
            ("UniqueHue", "resolved"), ("\\Palette\\SharedHue", "ambiguous"),
            ("\\Palette\\MissingHue", "unresolved"),
        ])
        self.assertEqual([len(call["targets"]) for call in calls], [1, 2, 0])
        for call, line in zip(calls, (4, 5, 6), strict=True):
            span = call["span"]
            self.assertEqual(span["start_line"], line)
            self.assertEqual(caller[span["start_byte"]:span["end_byte"]].decode(), call["spelling"])
            self.assertTrue(call["reason"])

        target = scopes[calls[0]["targets"][0]]
        self.assertEqual(target["name"], "Palette\\UniqueHue")
        target_url = f"/view_graph/cross-file/{target['id']}"
        graph_url = f"/view_graph/cross-file/{function['id']}"
        response = self.browser.get(graph_url)
        self.assertEqual(response.status_code, 200)
        call_items = html.fromstring(response.data).xpath("//details[summary='Calls']//li[strong]")
        self.assertEqual([item.xpath("string(strong)") for item in call_items], ["Resolved", "Ambiguous", "Unresolved"])
        self.assertEqual([item.xpath("a/@href") for item in call_items], [[target_url], [], []])
        self.assertIn("source/Caller.php", call_items[1].text_content())
        self.assertIn("line 5", call_items[1].text_content())
        svg = (directory / "graphs" / f"{function['id']}.svg").read_text(encoding="utf-8")
        self.assertIn(target_url, svg)
        for key in calls[1]["targets"]:
            self.assertNotIn(f'"/view_graph/cross-file/{scopes[key]["id"]}"', svg)

        manifest = self.read_json(directory / "analysis.json")
        self.assertEqual(manifest["schema"], 1)
        self.assertEqual(manifest["sources"][0]["path"], "source/Caller.php")
        self.assertEqual(manifest["sources"][0]["sha256"], hashlib.sha256(caller).hexdigest())
        stranger = flask_app.app.test_client()
        self.assertEqual(stranger.get(graph_url).status_code, 302)
        self.assertEqual(stranger.get("/uploads/user_upload/cross-file/instructions.json").status_code, 403)
        with self.browser.get("/uploads/user_upload/cross-file/instructions.json") as artifact:
            self.assertEqual(artifact.status_code, 200)

    def test_corpus_sources_publish_with_graph_navigation(self):
        for fixture in sorted(CORPUS.glob("*.php")):
            with self.subTest(fixture=fixture.name):
                directory = self.project(fixture.stem)
                source = directory / fixture.name
                source.write_bytes(fixture.read_bytes())
                model = self.analyze(source)
                self.assertEqual((directory / ".owner").read_text(encoding="utf-8"), self.owner)
                graph_ids = self.read_json(directory / "func_file.json")
                self.assertEqual(list(graph_ids), [str(scope["id"]) for scope in model["scopes"]])
                self.assertTrue((directory / "graphs" / "All.svg").is_file())
                for scope in model["scopes"]:
                    graph = self.browser.get(f"/view_graph/{fixture.stem}/{scope['id']}")
                    self.assertEqual(graph.status_code, 200)

    def test_reserved_name_keeps_both_artifacts_and_old_revision_still_renders(self):
        source = self.project("reserved") / "instructions.php"
        source.write_bytes((CORPUS / "closure.php").read_bytes() +
                           b"\nfile_put_contents(__DIR__ . '/ran.marker', 'unexpected');\n")
        model = self.analyze(source)
        self.assertEqual(model["sources"][0]["path"], "instructions.php")
        self.assertIn("function", self.read_json(source.parent / "instructions.php.json"))
        self.assertFalse((source.parent / "ran.marker").exists())
        legacy_url = "/view_graph/reserved/-1"
        self.assertIn(b"<summary>Calls</summary>", self.browser.get(legacy_url).data)
        (source.parent / "instructions.json").unlink()
        graph = self.browser.get(legacy_url)
        self.assertEqual(graph.status_code, 200)
        self.assertIn(b"graphs/All.svg", graph.data)
        self.assertNotIn(b"<summary>Calls</summary>", graph.data)

    def test_invalid_instruction_listing_fails_managed_status_without_publication(self):
        source_bytes = b"<?php\nfunction shade() { return 'blue'; }\n"
        revision_id, source = flask_app.revision_store().submit(
            "invalid.php", self.owner, len(source_bytes), lambda path: path.write_bytes(source_bytes),
            lambda job_id, source: (job_id, source),
        )
        original_compile = backend.generate_vld

        def corrupt_listing(filename):
            listing = Path(original_compile(filename))
            valid = listing.read_text(encoding="utf-8")
            listing.write_text(valid.replace("number of ops:  ", "number of opcodes:  ", 1), encoding="utf-8")
            return str(listing)

        with patch.object(backend, "generate_vld", side_effect=corrupt_listing):
            with self.assertRaises(RevisionInputError) as failure:
                backend.resubmit_file(str(source), owner=self.owner, revision_id=revision_id)
        self.assertFalse((source.parent / ".owner").exists())
        self.assertFalse((source.parent / "instructions.json").exists())
        self.assertNotIn(str(self.root), str(failure.exception))
        with patch.object(flask_app.rq.job.Job, "fetch") as fetch:
            job = fetch.return_value
            job.meta = {"owner": self.owner, "revision": source.parent.name}
            job.get_status.return_value = "failed"
            response = self.browser.get(f"/status/{revision_id}")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json()["message"], str(failure.exception))
