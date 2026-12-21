import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

from codevisor.sandbox import confirm_environment as ce
from codevisor.sandbox import confirm_sandbox as cs
from codevisor.sandbox import connect_confirm as cc
from codevisor.sandbox.confirm_link import ConfirmLink, send_request
from codevisor.sandbox.confirm_protocol import spec_schema, validate_result, validate_run_request, validate_spec

HEADER = "<?php\n/* Plugin Name: Demo\nVersion: 1.0\nTested up to: 6.8 */\nadd_action('wp_ajax_nopriv_x', 'f');\n"
RUN_ID = "ab" * 16
REVISION = "demo-" + "0" * 32
ENV = {"wordpress": "6.8.3", "php": "8.3.1", "mariadb": "11.4.1", "wp_line": "6.8", "php_line": "8.3",
       "images": {"wordpress": {"tag": "w"}, "mariadb": {"tag": "m"}, "runner": {"tag": "r"}}}


def archive(files=None):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, content in (files or {"demo/demo.php": HEADER}).items():
            z.writestr(name, content)
    return out.getvalue()


def spec():
    return {"template": "wp_ajax", "entry_id": "E1", "role": "anonymous", "action": "x", "route": None,
            "method": "POST", "shortcode": None, "nonce": None,
            "params": [{"name": "q", "value": "{{MARKER}}", "location": "body"}], "fixtures": [],
            "oracle": {"kind": "differential_content", "compare_role": "administrator", "observe": None},
            "rationale": "Anonymous reaches the handler.",
         "manual": {"setup": [], "steps": ["Open {{SITE_URL}}.", "Send the request."], "vulnerable_if": "The marker appears.", "safe_if": "It does not."}, "screenshots": []}


def request(data, **over):
    finding = {"id": "F" + "1" * 16, "class": "missing_authorization", "entries": [
        {"id": "E1", "kind": "wp_ajax_nopriv", "hook": "wp_ajax_nopriv_x", "route": None, "methods": None,
         "unauthenticated": True}]}
    base = {"run_id": RUN_ID, "revision": REVISION, "archive": "demo.zip",
            "archive_sha256": hashlib.sha256(data).hexdigest(), "finding": finding, "spec": spec()}
    base.update(over)
    return base


class FakeBox:
    log_lines = ["ok"]
    setup_info = {"egress": {"runner": {"a": "blocked"}}}

    def __init__(self, run_id, **kwargs):
        self.kwargs = kwargs

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def setup_log(self):
        return "setup\n"


class Harness:
    MU_PLUGIN_DIR = None
    result = None

    @classmethod
    def run_test(cls, box, spec_, finding, run_id):
        return cls.result or {"result": "confirmed", "reason": "oracle_observed", "detail": "",
                              "observations": [{"label": "a", "text": "b"}],
                              "evidence": {"requests/01-control.json": "{}", "logs/query.log": b"q"}}


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = archive()

    def helper(self, data=None, harness=Harness, sandbox_factory=FakeBox, **extra):
        data = self.data if data is None else data
        return cc.Helper(root=self.tmp.name, fetch=lambda r: data, prepare=lambda headers, php: ENV,
                         harness_loader=lambda: harness, sandbox_factory=sandbox_factory,
                         dependency_dir=Path(self.tmp.name) / "deps", **extra)

    def test_php_choice_is_the_operators_then_the_test_plans_then_the_headers(self):
        asked = []

        def prepare(headers, php):
            asked.append(php)
            return ENV
        helper = self.helper()
        helper.prepare = prepare
        cases = [({"php": "8.0", "spec": dict(spec(), php="7.4")}, "8.0", "operator"),
                 ({"spec": dict(spec(), php="7.4")}, "7.4", "test plan"),
                 ({"spec": dict(spec(), php=None)}, None, "plugin headers"),
                 ({}, None, "plugin headers")]
        for number, (over, php, source) in enumerate(cases):
            result = helper.handle(request(self.data, run_id="%032x" % (number + 1), **over))
            self.assertEqual((asked[-1], result["environment"]["php_source"]), (php, source))
            folder = Path(self.tmp.name, *result["evidence_path"].split("/"))
            self.assertEqual(json.loads((folder / "environment.json").read_text())["php_source"], source)

    def test_php_in_spec_and_run_request_is_validated(self):
        self.assertIsNone(validate_run_request(request(self.data, php="7.4")))
        self.assertIsNotNone(validate_run_request(request(self.data, php="7.3")))
        self.assertIsNotNone(validate_run_request(request(self.data, php=None)))
        finding = request(self.data)["finding"]
        self.assertIsNone(validate_spec(spec(), finding))  # written before php existed
        self.assertIsNone(validate_spec(dict(spec(), php="8.1"), finding))
        self.assertIn("php", validate_spec(dict(spec(), php="5.6"), finding))
        self.assertIn("php", spec_schema()["required"])

    def test_unsupported_pinned_php_is_not_testable(self):
        def prepare(headers, php):
            raise ce.BuildError("No WordPress version the plugin supports runs on PHP %s" % php, missing=True)
        helper = self.helper()
        helper.prepare = prepare
        result = helper.handle(request(self.data, php="7.4"))
        self.assertEqual((result["result"], result["reason"]), ("not_testable", "unsupported_environment"))
        self.assertIn("PHP 7.4", result["detail"])

    def test_confirmed_run_writes_evidence_and_index(self):
        result = self.helper().handle(request(self.data))
        validate_result(result, RUN_ID)
        self.assertEqual(result["result"], "confirmed")
        path = result["evidence_path"]
        self.assertRegex(path, r"^confirmations/%s/F1{16}/\d{8}T\d{6}Z-abababab$" % REVISION)
        folder = Path(self.tmp.name, *path.split("/"))
        for name in ("summary.json", "environment.json", "spec.json", "logs/setup.log",
                     "requests/01-control.json", "logs/query.log"):
            self.assertTrue((folder / name).is_file(), name)
        env = json.loads((folder / "environment.json").read_text())
        self.assertEqual(env["plugin"]["slug"], "demo")
        self.assertEqual(env["wordpress"], "6.8.3")
        self.assertEqual(env["egress"], {"runner": {"a": "blocked"}})
        self.assertEqual(result["environment"]["plugin"]["name"], "Demo")
        index = json.loads(Path(self.tmp.name, "confirmations", REVISION, "index.json").read_text())
        self.assertEqual(index["runs"][0]["result"], "confirmed")
        self.helper().handle(request(self.data))
        index = json.loads(Path(self.tmp.name, "confirmations", REVISION, "index.json").read_text())
        self.assertEqual(len(index["runs"]), 2)

    def test_digest_mismatch(self):
        result = self.helper(data=self.data + b"x").handle(request(self.data))
        self.assertEqual((result["result"], result["reason"]), ("not_testable", "digest_mismatch"))
        self.assertIsNone(result["evidence_path"])

    def test_spec_rejection_and_malformed(self):
        bad = request(self.data)
        bad["spec"]["action"] = "other"
        result = self.helper().handle(bad)
        self.assertEqual((result["result"], result["reason"]), ("not_testable", "spec_rejected"))
        self.assertIn("action", result["detail"])
        result = self.helper().handle({"run_id": RUN_ID})
        self.assertEqual(result["reason"], "invalid_response")
        self.assertEqual(self.helper().handle("junk")["run_id"], "0" * 32)

    def test_plugin_outcomes(self):
        for files, reason in (({"a.php": "<?php"}, "no_plugin_header"),
                              ({"a/a.php": HEADER, "b/b.php": HEADER}, "multiple_plugins")):
            data = archive(files)
            result = self.helper(data=data).handle(request(data))
            self.assertEqual((result["result"], result["reason"]), ("not_testable", reason))

    def test_missing_dependency(self):
        data = archive({"d/d.php": HEADER.replace("Version", "Requires Plugins: woocommerce\nVersion")})
        result = self.helper(data=data).handle(request(data))
        self.assertEqual((result["reason"], result["detail"]), ("missing_dependency", "woocommerce"))

    def test_harness_missing_and_unsupported(self):
        def absent():
            raise ImportError
        helper = cc.Helper(root=self.tmp.name, fetch=lambda r: self.data, prepare=lambda h, php: ENV,
                           harness_loader=absent, sandbox_factory=FakeBox)
        result = helper.handle(request(self.data))
        self.assertEqual((result["result"], result["reason"], result["detail"]),
                         ("harness_error", "sandbox_failed", "harness unavailable"))

        def unsupported(headers, php):
            raise ce.BuildError("none", missing=True)
        helper = cc.Helper(root=self.tmp.name, fetch=lambda r: self.data, prepare=unsupported,
                           harness_loader=lambda: Harness, sandbox_factory=FakeBox)
        self.assertEqual(helper.handle(request(self.data))["reason"], "unsupported_environment")

    def test_timeout_and_sandbox_error_mapping(self):
        class Slow(FakeBox):
            def __enter__(self):
                raise cs.SandboxError("late", reason="timeout")
        result = self.helper(sandbox_factory=Slow).handle(request(self.data))
        self.assertEqual((result["result"], result["reason"]), ("harness_error", "timeout"))

    def test_invalid_harness_result(self):
        class Bad(Harness):
            result = {"result": "confirmed", "reason": "nonsense", "observations": [], "evidence": {}}
        result = self.helper(harness=Bad).handle(request(self.data))
        self.assertEqual(result["reason"], "invalid_response")

    def test_evidence_path_containment(self):
        class Escape(Harness):
            result = {"result": "not_reproduced", "reason": "oracle_silent", "detail": "", "observations": [],
                      "evidence": {"../../escape.txt": "x", "/abs.txt": "x", "a/../../b.txt": "x",
                                   "c:\\d.txt": "x", "ok/inside.txt": "y"}}
        result = self.helper(harness=Escape).handle(request(self.data))
        folder = Path(self.tmp.name, *result["evidence_path"].split("/"))
        self.assertTrue((folder / "ok" / "inside.txt").is_file())
        self.assertFalse(Path(self.tmp.name, "escape.txt").exists())
        self.assertFalse(Path(self.tmp.name, "confirmations", "escape.txt").exists())
        summary = json.loads((folder / "summary.json").read_text())
        self.assertEqual(len(summary["skipped_evidence"]), 4)

    def test_safe_relative(self):
        for name in ("..", "a/../b", "/x", "", "a\\b", "C:x"):
            self.assertIsNone(cc.safe_relative(name), name)
        self.assertIsNotNone(cc.safe_relative("requests/01.json"))


class UploadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name) / REVISION
        self.folder.mkdir()

    def test_reads_the_retained_upload_from_the_revisions_volume(self):
        data = archive()
        (self.folder / "demo.zip").write_bytes(data)
        self.assertEqual(cc.read_upload(request(data), self.tmp.name), data)

    def test_missing_empty_and_oversized_uploads_are_harness_errors(self):
        data = archive()
        with self.assertRaises(cc.Outcome):
            cc.read_upload(request(data), self.tmp.name)
        (self.folder / "demo.zip").write_bytes(b"")
        with self.assertRaises(cc.Outcome):
            cc.read_upload(request(data), self.tmp.name)
        (self.folder / "demo.zip").write_bytes(b"x" * 11)
        with patch("codevisor.sandbox.connect_confirm.MAX_ARCHIVE", 10), self.assertRaises(cc.Outcome) as caught:
            cc.read_upload(request(data), self.tmp.name)
        self.assertIn("size limit", caught.exception.detail)


class LinkTests(unittest.TestCase):
    def test_status_and_run_over_the_service_socket(self):
        data = archive()
        helper = cc.Helper(root=tempfile.gettempdir(), fetch=lambda r: data, prepare=lambda h, php: ENV,
                           harness_loader=lambda: Harness, sandbox_factory=FakeBox)
        with tempfile.TemporaryDirectory() as folder:
            address = os.path.join(folder, "confirm.sock")
            with ConfirmLink(helper, address) as link:
                threading.Thread(target=link.serve_forever, daemon=True).start()
                try:
                    self.assertEqual(send_request("status", address=address, timeout=5),
                                     {"helper": "connect_confirm", "version": 1})
                    reply = send_request({"kind": "run", "request": request(data, archive_sha256="0" * 64)},
                                         address=address, timeout=30)
                finally:
                    link.shutdown()
        self.assertEqual(reply["reason"], "digest_mismatch")
        validate_result(reply, RUN_ID)


if __name__ == "__main__":
    unittest.main()
