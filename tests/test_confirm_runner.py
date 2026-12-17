import io
import json
import os
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import confirm_protocol
import confirm_runner as runner

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "confirm")


class Target(BaseHTTPRequestHandler):
    seen = []

    def _answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        Target.seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()),
                            "body": self.rfile.read(length).decode()})
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/final")
            self.send_header("Set-Cookie", "a=1")
            self.send_header("Set-Cookie", "b=2")
            self.end_headers()
            return
        body = b"\xff" + b"x" * (runner.BODY_CAP + 10) if self.path.startswith("/big") else b"hello"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _answer

    def log_message(self, *args):
        pass


def stop(server):
    server.shutdown()
    server.server_close()


def serve(handler, hits_path=None):
    if hits_path:
        handler = type("H", (handler,), {"hits_path": hits_path})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Request(unittest.TestCase):
    def setUp(self):
        Target.seen = []
        self.server = serve(Target)
        self.port = self.server.server_address[1]
        self.addCleanup(stop, self.server)

    def send(self, **item):
        return runner.send_one(item, "127.0.0.1", self.port)

    def test_form_post_with_query_and_cookies(self):
        result = self.send(label="a", method="POST", path="/x", query={"k": "v w"}, body={"q": "m&m"},
                           headers={"X-WP-Nonce": "n"}, cookies={"c1": "v1", "c2": "v2"})
        self.assertEqual((result["label"], result["status"], result["body"], result["error"]), ("a", 200, "hello", None))
        seen = Target.seen[0]
        self.assertEqual(seen["path"], "/x?k=v+w")
        self.assertEqual(seen["body"], "q=m%26m")
        self.assertEqual(seen["headers"]["Cookie"], "c1=v1; c2=v2")
        self.assertEqual(seen["headers"]["X-WP-Nonce"], "n")
        self.assertEqual(seen["headers"]["Host"].split(":")[0], "127.0.0.1")

    def test_json_body(self):
        self.send(label="j", method="POST", path="/", json={"a": [1]})
        self.assertEqual(json.loads(Target.seen[0]["body"]), {"a": [1]})
        self.assertEqual(Target.seen[0]["headers"]["Content-Type"], "application/json")

    def test_no_redirect_following(self):
        result = self.send(label="r", method="GET", path="/redirect")
        self.assertEqual(result["status"], 302)
        self.assertEqual(result["headers"]["location"], "/final")
        self.assertEqual(result["headers"]["set-cookie"], "a=1\nb=2")
        self.assertEqual(len(Target.seen), 1)

    def test_body_cap_and_replacement(self):
        result = self.send(label="b", method="GET", path="/big")
        self.assertTrue(result["body_truncated"])
        self.assertEqual(len(result["body"]), runner.BODY_CAP)
        self.assertTrue(result["body"].startswith("\ufffd"))

    def test_connection_error_is_reported(self):
        self.server.shutdown()
        self.server.server_close()
        result = self.send(label="e", method="GET", path="/")
        self.assertIsNone(result["status"])
        self.assertIn("Error", result["error"])

    def test_request_command_round_trip(self):
        stdin = io.StringIO(json.dumps([{"label": "one", "method": "GET", "path": "/"}]))
        stdout = io.StringIO()
        with mock.patch.object(runner, "TARGET_HOST", "127.0.0.1"), mock.patch.object(runner, "TARGET_PORT", self.port):
            runner.request_command(stdin, stdout)
        out = json.loads(stdout.getvalue())
        self.assertEqual(set(out[0]), {"label", "status", "headers", "body", "body_truncated", "elapsed_ms", "error"})
        with self.assertRaises(ValueError):
            runner.request_command(io.StringIO("{}"), io.StringIO())


class Listener(unittest.TestCase):
    def test_hits_recorded(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "hits.jsonl")
            server = serve(runner.Listener, path)
            self.addCleanup(stop, server)
            url = "http://127.0.0.1:%d/cvmabc?x=1" % server.server_address[1]
            with urllib.request.urlopen(url) as reply:
                self.assertEqual((reply.status, reply.read()), (200, b"ok"))
            urllib.request.urlopen(urllib.request.Request(url, data=b"p" * 5000, method="POST")).read()
            found = runner.hits(path)
            self.assertEqual([hit["method"] for hit in found], ["GET", "POST"])
            self.assertEqual((found[0]["path"], found[0]["query"]), ("/cvmabc", "x=1"))
            self.assertEqual(len(found[1]["body"]), runner.HIT_BODY_CAP)
            self.assertIn("headers", found[0])

    def test_hits_missing_file(self):
        self.assertEqual(runner.hits("/nonexistent/hits.jsonl"), [])


class Egress(unittest.TestCase):
    def test_all_blocked(self):
        with mock.patch("socket.create_connection", side_effect=OSError), \
                mock.patch("socket.getaddrinfo", side_effect=OSError):
            report = runner.egress()
        self.assertEqual(set(report), {"1.1.1.1:443", "8.8.8.8:53", "host.docker.internal:80", "dns:example.com"})
        self.assertEqual(set(report.values()), {"blocked"})

    def test_open_reported(self):
        with mock.patch("socket.create_connection"), mock.patch("socket.getaddrinfo"):
            self.assertEqual(set(runner.egress().values()), {"open"})


class FixtureSpecs(unittest.TestCase):
    def test_every_expected_spec_validates(self):
        names = [name for name in os.listdir(FIXTURES) if os.path.isfile(os.path.join(FIXTURES, name, "expected.json"))]
        self.assertGreaterEqual(len(names), 11)
        for name in names:
            with open(os.path.join(FIXTURES, name, "expected.json"), encoding="utf-8") as handle:
                doc = json.load(handle)
            self.assertIsNone(confirm_protocol.validate_spec(doc["spec"], doc["finding"]), name)
            self.assertEqual(set(doc["variants"]), {"vulnerable", "sanitized"})
            for variant in doc["variants"].values():
                self.assertTrue(os.path.isfile(os.path.join(FIXTURES, name, variant["file"])), name)
                result = variant["expected"]
                self.assertIn(result["reason"], confirm_protocol.REASONS[result["result"]])
            self.assertTrue(confirm_protocol.is_testable(dict(doc["finding"], reachability={"entries": doc["finding"]["entries"]})))


if __name__ == "__main__":
    unittest.main()
