import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lxml import html

from codevisor.pipeline import backend
from codevisor.web.app import LOOPBACK_HOSTS, app
from tests.http_support import request_headers


SOURCE = b"<?php\nfunction release_color() { return 'blue'; }\n"
ARTIFACT = "/uploads/user_upload/release-fixture/graphs/All.svg"


class ReleaseHttpTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = patch.dict(app.config, {"UPLOAD_FOLDER": str(self.root), "TESTING": True,
                                        "ISOLATED_WORKER": False})
        config.start()
        self.addCleanup(config.stop)
        self.owner = app.test_client()
        self.visitor = app.test_client()
        with self.owner.session_transaction() as session:
            session["owner"] = "release-owner"
        self.owner_headers = request_headers(self.owner)
        self.visitor_headers = request_headers(self.visitor)

    def publish(self):
        folder = self.root / "release-fixture"
        folder.mkdir()
        source = folder / "color.php"
        source.write_bytes(SOURCE)
        self.assertEqual(Path(backend.resubmit_file(str(source), owner="release-owner")), folder)
        return folder

    def test_project_mutations_require_a_same_session_token_and_the_owner(self):
        folder = self.publish()
        paths = [
            "/resubmit/release-fixture",
            "/delete_file/release-fixture",
            "/view_graph/release-fixture/regenerate",
            "/view_graph/release-fixture/1/regenerate",
            "/view_graph/release-fixture/submit_security_forms",
            "/view_graph/release-fixture/submit_security_forms/saved",
            "/view_graph/release-fixture/security_view",
            "/view_graph/release-fixture/delete_security_form/saved",
            "/review/release-fixture/notes",
        ]
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(self.owner.post(path).status_code, 403)
                self.assertEqual(self.owner.post(path, headers=self.visitor_headers).status_code, 403)
                self.assertEqual(self.visitor.post(path, headers=self.visitor_headers).status_code, 403)
        self.assertEqual(self.owner.post("/upload").status_code, 403)
        self.assertEqual(self.owner.post("/upload", headers=self.owner_headers).status_code, 400)
        self.assertTrue(folder.is_dir())
        self.assertEqual(self.owner.post("/delete_file/release-fixture", data={
            "request_token": self.owner_headers["X-Codevisor-Request-Token"],
        }).status_code, 302)
        self.assertFalse(folder.exists())

    def test_reads_require_ownership_and_graph_get_does_not_render(self):
        folder = self.publish()
        routes = {
            ARTIFACT: 403,
            "/uploads/user_upload/release-fixture/review.json": 403,
            "/view_graph/release-fixture/-1": 302,
            "/view_graph/release-fixture/1/source/declaration": 403,
            "/view_individual_graph?filename=release-fixture&filepath=" + ARTIFACT: 403,
            "/review/release-fixture": 403,
            "/review/release-fixture/compare?baseline=release-fixture": 403,
            "/rendered_graph/release-fixture/All.html": 403,
        }
        for path, expected in routes.items():
            with self.subTest(path=path):
                self.assertEqual(self.visitor.get(path).status_code, expected)
        self.assertEqual(self.visitor.get("/status").status_code, 404)
        with self.owner.get(ARTIFACT) as page:
            self.assertEqual(page.status_code, 200)
            self.assertEqual(page.mimetype, "image/svg+xml")
            self.assertEqual(page.headers["Cache-Control"], "no-store")
        self.assertEqual(self.owner.get("/uploads/user_upload/release-fixture/.owner").status_code, 403)

        graph = folder / "graphs" / "All.svg"
        graph.unlink()
        for path in ("regenerate", "1/regenerate", "submit_security_forms/saved", "security_view"):
            self.assertEqual(self.owner.get(f"/view_graph/release-fixture/{path}").status_code, 405)
        page = self.owner.get("/view_graph/release-fixture/-1")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"no saved graph", page.data)
        self.assertFalse(graph.exists())
        self.assertEqual(self.owner.post("/view_graph/release-fixture/-1/regenerate",
                                         headers=self.owner_headers).status_code, 200)
        self.assertTrue(graph.is_file())

    def test_isolated_web_reads_saved_graphs_and_declines_native_actions(self):
        folder = self.publish()
        scope = next(item for item in json.loads((folder / "instructions.json").read_text())["scopes"]
                     if item["name"] == "release_color")
        with patch.dict(app.config, {"ISOLATED_WORKER": True}):
            page = self.owner.get(f"/view_graph/release-fixture/{scope['id']}")
            parsed = html.fromstring(page.data)
            self.assertTrue(parsed.xpath("//*[@id='svgFrame']"))
            self.assertTrue(parsed.xpath("//*[@id='revision-review-link']"))
            self.assertFalse(parsed.xpath("//*[@id='regenerate-button' or @id='securityForm']"))
            self.assertIn(b"Legacy trace rendering is unavailable", page.data)
            for action in ("regenerate", "1/regenerate", "submit_security_forms", "security_view"):
                with self.subTest(action=action):
                    response = self.owner.post(f"/view_graph/release-fixture/{action}",
                                               headers=self.owner_headers)
                    self.assertEqual(response.status_code, 409)

    def assert_aggregate_limited(self, folder):
        self.assertFalse((folder / "graphs" / "All.svg").exists())
        self.assertFalse((folder / "graphs" / "All.svg.dot").exists())
        self.assertTrue((folder / ".owner").is_file())
        for view in ("0", "-1"):
            page = self.owner.get(f"/view_graph/{folder.name}/{view}")
            self.assertEqual(page.status_code, 200)
            self.assertIn(b"The All graph exceeded its rendering budget", page.data)
        with self.owner.get(f"/uploads/user_upload/{folder.name}/graphs/0.svg") as routes:
            self.assertEqual(routes.status_code, 200)
            self.assertIn(b"<svg", routes.data)
        with self.owner.get(f"/uploads/user_upload/{folder.name}/graphs/2.svg") as function:
            self.assertEqual(function.status_code, 200)
            self.assertIn(b"release_color", function.data)
        self.assertEqual(self.owner.get(f"/review/{folder.name}").status_code, 200)
        self.assertEqual(self.visitor.get(f"/view_graph/{folder.name}/-1").status_code, 302)

    def test_graph_node_budget_preserves_scope_graphs_and_review(self):
        with patch("codevisor.pipeline.rendering.AGGREGATE_NODE_LIMIT", 2, create=True):
            folder = self.publish()
        self.assert_aggregate_limited(folder)

    def test_aggregate_graph_timeout_preserves_scope_graphs_and_review(self):
        run = subprocess.run

        def time_out_aggregate(args, *positional, **kwargs):
            if args[0] == "dot" and str(args[-1]).endswith("/All.svg"):
                Path(args[-1]).write_text("<svg>partial", encoding="utf-8")
                raise subprocess.CalledProcessError(124, args)
            return run(args, *positional, **kwargs)

        with patch("codevisor.pipeline.backend.subprocess.run", side_effect=time_out_aggregate):
            folder = self.publish()
        self.assert_aggregate_limited(folder)

    def test_project_and_artifact_aliases_cannot_cross_saved_paths(self):
        folder = self.publish()
        (self.root / "alias").symlink_to(folder, target_is_directory=True)
        (folder / "marker.txt").symlink_to(folder / ".owner")
        self.assertEqual(self.owner.get("/review/alias").status_code, 403)
        self.assertEqual(self.owner.get("/uploads/user_upload/release-fixture/marker.txt").status_code, 404)
        self.assertEqual(self.owner.get("/rendered_graph/release-fixture/review.html").status_code, 404)

    def test_loopback_host_values_are_accepted_without_other_hostnames(self):
        with patch.dict(app.config, {"ISOLATED_WORKER": True, "TRUSTED_HOSTS": LOOPBACK_HOSTS}):
            for host in ("localhost", "127.0.0.1:6969"):
                with self.subTest(host=host):
                    self.assertEqual(self.owner.get("/", headers={"Host": host}).status_code, 200)
            response = self.owner.get("/", headers={"Host": "workbench.example.invalid"})
            self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
