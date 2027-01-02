"""End-to-end checks for compile-only PHP analysis and its HTTP entry points.

Run with python -m unittest discover -s tests inside the project image.
"""

import json
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from io import BytesIO
from unittest import mock

from codevisor.pipeline import backend
from codevisor.analysis import vld


PHP_SOURCE = """<?php
function pipeline_target() {
    return 'safe';
}

function pipeline_caller() {
    return pipeline_target();
}

// This statement would create a marker if PHP executed the source.
file_put_contents(__DIR__ . '/executed.marker', 'unexpected');
"""


def has_php_vld():
    php = shutil.which(os.environ.get("PHP_BINARY", "php"))
    if php is None:
        return False
    try:
        return subprocess.run(
            [php, "--ri", "vld"], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=5, check=False
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@unittest.skipUnless(has_php_vld(), "integration requires PHP CLI with VLD")
class WorkerPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def make_project(self, folder):
        project = self.root / folder
        project.mkdir()
        (project / "input.php").write_text(PHP_SOURCE, encoding="utf-8")
        return project / "input.php"

    def analyze(self, name):
        source = self.make_project(name)
        result = backend.resubmit_file(str(source), upload_folder=str(self.root))
        self.assertEqual(Path(result), source.parent)
        return source, source.parent

    def test_worker_extracts_php_with_stable_ids_repeatably_and_without_execution(self):
        source_a, project_a = self.analyze("repeatable")
        output_names = (
            "functions.json", "func_file.json", "627main.json", "input.json",
            "analysis.json",
        )
        before = {
            name: json.loads((project_a / name).read_text(encoding="utf-8"))
            for name in output_names
        }
        self.assertEqual(
            backend.resubmit_file(str(source_a), upload_folder=str(self.root)),
            str(project_a),
        )
        for name in output_names:
            self.assertEqual(
                before[name],
                json.loads((project_a / name).read_text(encoding="utf-8")),
                name,
            )
        self.assertFalse((project_a / "executed.marker").exists())

        functions = json.loads((project_a / "functions.json").read_text(encoding="utf-8"))["function"]
        mapping = json.loads((project_a / "func_file.json").read_text(encoding="utf-8"))
        named = {function["Name"]: function for function in functions}
        self.assertIn("pipeline_target", named)
        self.assertIn("pipeline_caller", named)
        self.assertTrue(all(function["ID"] > 0 for function in functions))
        self.assertEqual(sorted(map(int, mapping.keys())), sorted(f["ID"] for f in functions))

        caller = named["pipeline_caller"]
        caller_lines = caller["Lines"]
        self.assertEqual(caller_lines["7"][0], "return pipeline_target();")
        target_id = named["pipeline_target"]["ID"]
        self.assertIn(["pipeline_target", target_id], caller["Depends"])
        self.assertEqual(caller_lines["7"][1], target_id)

        # Per-file parser output retains the call's source line before ID resolution.
        per_file = json.loads((project_a / "input.json").read_text(encoding="utf-8"))
        original_caller = next(f for f in per_file["function"] if f["Name"] == "pipeline_caller")
        self.assertIn(["pipeline_target", 7], original_caller["Depends"])

        manifest = json.loads((project_a / "analysis.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], 1)
        self.assertEqual(manifest["sources"], [{
            "path": "input.php",
            "sha256": hashlib.sha256(source_a.read_bytes()).hexdigest(),
            "function_ids": [function["ID"] for function in functions],
        }])
        self.assertFalse((project_a / "executed.marker").exists())

    def test_missing_vld_fails_closed_without_sidecar_or_execution(self):
        source = self.make_project("without-vld")
        with mock.patch.dict(os.environ, {"PHP_INI_SCAN_DIR": ""}):
            with self.assertRaisesRegex(vld.VldError, "no recognized opcode dump"):
                vld.generate_vld(source)
        self.assertFalse(source.with_suffix(".txt").exists())
        self.assertFalse((source.parent / "executed.marker").exists())

    def test_malformed_php_fails_and_leaves_no_analysis_outputs(self):
        source = self.root / "broken.php"
        source.write_text("<?php function broken( {", encoding="utf-8")
        with self.assertRaises(vld.VldError):
            backend.extract_files(str(source))
        self.assertFalse(source.with_suffix(".txt").exists())
        for name in ("functions.json", "func_file.json", "627main.json"):
            self.assertFalse((self.root / name).exists(), name)

    def make_zip(self, folder, members):
        import zipfile
        project = self.root / folder
        project.mkdir()
        archive = project / "plugin.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            for name, text in members.items():
                bundle.writestr(name, text)
        return archive

    def test_composer_packages_are_left_out_for_an_application_only(self):
        packages = {"vendor/autoload.php": "<?php return 1;", "vendor/composer/autoload_real.php": "<?php class Loader {}",
                    "vendor/a/b.php": "<?php function package_code() { return 1; }"}
        plugin = {"p/p.php": "<?php\n/*\nPlugin Name: P\n*/\nadd_action('init', 'f'); function f() {}",
                  **{"p/" + path: text for path, text in packages.items()}}
        application = {"app/index.php": "<?php $c = mysqli_connect('localhost', 'u', 'p', 'd'); echo $_GET['a'];",
                       **{"app/" + path: text for path, text in packages.items()}}
        for name, members, folders, left in (("app", application, ["source/app/vendor/"], 1), ("plugin", plugin, [], 4)):
            project = self.make_zip(name, members).parent
            backend.extract_files(str(project / "plugin.zip"))
            manifest = json.loads((project / "analysis.json").read_text(encoding="utf-8"))
            self.assertEqual((manifest["packages"], len(manifest["sources"])), (folders, left), name)
            notes = json.loads((project / ".findings.json").read_text(encoding="utf-8"))["limitations"]
            self.assertEqual("The Composer packages in source/app/vendor/ were not analysed." in notes, name == "app")
            notices = json.loads((project / ".findings.json").read_text(encoding="utf-8"))["notices"]
            self.assertEqual(len(notices), 1 if name == "app" else 0)

    def test_php5_only_file_is_left_out_and_reported(self):
        archive = self.make_zip("legacy", {
            "plugin/ok.php": PHP_SOURCE,
            "plugin/vendor/old.php": "<?php function old_one($s) { return $s{0}; }",
        })
        project = archive.parent
        backend.extract_files(str(archive))
        manifest = json.loads((project / "analysis.json").read_text(encoding="utf-8"))
        self.assertEqual([s["path"] for s in manifest["sources"]], ["source/plugin/ok.php"])
        self.assertEqual([s["path"] for s in manifest["compile_skipped"]], ["source/plugin/vendor/old.php"])
        self.assertEqual(manifest["compile_skipped_total"], 1)
        error = manifest["compile_skipped"][0]["error"]
        self.assertIn("source/plugin/vendor/old.php", error)
        self.assertNotIn(str(project), error)
        self.assertFalse((project / "source/plugin/vendor/old.txt").exists())
        findings = json.loads((project / ".findings.json").read_text(encoding="utf-8"))
        self.assertTrue(any("1 PHP file(s) could not be compiled" in note and "source/plugin/vendor/old.php" in note
                            and str(project) not in note for note in findings["limitations"]))
        self.assertEqual(len(findings["notices"]), 1)
        self.assertIn("could not be compiled", findings["notices"][0])

    def test_all_files_failing_to_compile_still_raises(self):
        archive = self.make_zip("allbad", {"a/one.php": "<?php $s{0};", "a/two.php": "<?php function x( {"})
        with self.assertRaises(vld.VldCompileError):
            backend.extract_files(str(archive))
        self.assertFalse((archive.parent / "functions.json").exists())

    def test_generate_vld_compile_error_is_distinct_from_other_failures(self):
        source = self.root / "bad.php"
        source.write_text("<?php $s{0};", encoding="utf-8")
        with self.assertRaises(vld.VldCompileError):
            vld.generate_vld(source)
        self.assertFalse(source.with_suffix(".txt").exists())
        with mock.patch.dict(os.environ, {"PHP_INI_SCAN_DIR": ""}):
            good = self.make_project("plain")
            with self.assertRaises(vld.VldError) as caught:
                vld.generate_vld(good)
            self.assertNotIsInstance(caught.exception, vld.VldCompileError)


class FlaskPipelineRouteTests(unittest.TestCase):
    def test_upload_queues_php_and_status_propagates_worker_failure(self):
        from codevisor.web import app as flask_app
        from tests.http_support import request_headers

        flask_app.app.config.update(TESTING=True)
        client = flask_app.app.test_client()
        queued = mock.Mock()
        queued.get_id.return_value = "pipeline-job"
        with tempfile.TemporaryDirectory() as upload_root, \
                mock.patch.object(flask_app, "project_root", return_value=Path(upload_root)), \
                mock.patch.object(flask_app.high, "enqueue_call", return_value=queued) as enqueue:
            response = client.post(
                "/upload",
                data={"file": (BytesIO(b"<?php echo 'safe';"), "sample.php")},
                content_type="multipart/form-data",
                headers=request_headers(client),
            )
            self.assertEqual(response.status_code, 202)
            self.assertEqual(response.get_data(as_text=True).strip('"'), "pipeline-job")
            self.assertEqual(enqueue.call_args.args[0], backend.resubmit_file)
            queued_path = Path(enqueue.call_args.kwargs["args"][0])
            self.assertTrue(queued_path.is_file())
            owner = enqueue.call_args.kwargs["meta"]["owner"]

            failed_job = mock.Mock()
            failed_job.get_status.return_value = "failed"
            failed_job.result = None
            failed_job.meta = {"owner": owner}
            with mock.patch.object(flask_app.rq.job.Job, "fetch", return_value=failed_job):
                status = client.get("/status/pipeline-job")
            self.assertEqual(status.status_code, 404)
            self.assertIn("Analysis failed", status.get_json()["message"])


if __name__ == "__main__":
    unittest.main()
