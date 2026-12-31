"""Recovery and cumulative quota regressions for managed revisions."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Barrier, Event
import unittest
from unittest.mock import patch
from uuid import UUID

from codevisor.pipeline.revision_store import RevisionStore, StorageLimitExceeded, publish_owner


class WorkerTerminated(BaseException):
    """Leave managed state as though the lease holder had been terminated."""


class RevisionStoreTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = RevisionStore(self.root, owner_limit=100, total_limit=200)

    def submit(self, data=b"test", owner="owner", save=None):
        return self.store.submit(
            "example.php", owner, len(data), save or (lambda path: path.write_bytes(data)),
            lambda revision_id, path: (revision_id, path),
        )

    def publish(self, revision_id, source, owner="owner", output=b"rendered"):
        with self.store.process(source, owner, revision_id):
            (source.parent / "graph.svg").write_bytes(output)
            self.store.publish(revision_id, source.parent, owner)

    def test_admission_counts_pending_legacy_and_unmanaged_bytes(self):
        published = self.root / "older"
        published.mkdir()
        (published / ".owner").write_text("owner", encoding="utf-8")
        (published / "old.php").write_bytes(b"x" * 60)
        unmanaged = self.root / "unmanaged"
        unmanaged.mkdir()
        (unmanaged / "data").write_bytes(b"x" * 40)
        revision_id, source = self.submit(b"x" * 35)
        self.assertEqual(UUID(hex=revision_id).hex, revision_id)
        self.assertTrue(source.parent.name.endswith(revision_id))
        with self.assertRaisesRegex(StorageLimitExceeded, "Owner storage limit"):
            self.submit(b"x")
        with self.assertRaisesRegex(StorageLimitExceeded, "Deployment storage limit"):
            self.submit(b"x" * 61, owner="other")
        self.assertEqual(self.store.cleanup(10, 0, job_status=lambda _: "queued")["protected"], 1)
        self.assertTrue(self.store.delete("older", "owner"))
        self.submit(b"x" * 65)
        self.assertTrue(unmanaged.is_dir())

    def test_simultaneous_uploads_reserve_bytes_before_writing(self):
        first_saving = Event()
        allow_save = Event()

        def save(path):
            first_saving.set()
            if not allow_save.wait(5):
                raise TimeoutError("test upload was not released")
            path.write_bytes(b"x" * 60)

        with ThreadPoolExecutor() as threads:
            first = threads.submit(self.submit, b"x" * 60, "owner", save)
            try:
                self.assertTrue(first_saving.wait(5))
                self.assertEqual(self.store.cleanup(1, 0)["protected"], 1)
                second = threads.submit(self.submit, b"y" * 41)
                with self.assertRaisesRegex(StorageLimitExceeded, "Owner storage limit"):
                    second.result(5)
            finally:
                allow_save.set()
            self.assertTrue(first.result(5)[1].is_file())

    def test_handoff_protects_worker_that_starts_before_enqueue_ack(self):
        started = Event()

        def process(revision_id, source):
            started.set()
            self.publish(revision_id, source)

        with ThreadPoolExecutor() as threads:
            def enqueue(revision_id, source):
                worker = threads.submit(process, revision_id, source)
                self.assertTrue(started.wait(5))
                return worker, source

            worker, source = self.store.submit(
                "example.php", "owner", 4, lambda path: path.write_bytes(b"test"), enqueue,
            )
            worker.result(5)
        self.assertEqual((source.parent / ".owner").read_text(encoding="utf-8"), "owner")

    def test_publication_quota_prevents_marker_and_keeps_prior_revision(self):
        prior_id, prior = self.submit(b"x" * 50)
        self.publish(prior_id, prior, output=b"graph")
        revision_id, source = self.submit(b"y" * 20)
        with self.assertRaisesRegex(StorageLimitExceeded, "Owner storage limit"):
            self.publish(revision_id, source, output=b"x" * 25)
        self.assertIn("Owner storage limit", self.store.failure(revision_id))
        self.assertFalse((source.parent / ".owner").exists())
        self.assertFalse((source.parent / ".owner.pending").exists())
        self.assertEqual((prior.parent / "graph.svg").read_bytes(), b"graph")
        self.assertEqual(self.store.cleanup(10, 0)["removed"], [source.parent.name])
        self.assertEqual((prior.parent / ".owner").read_text(encoding="utf-8"), "owner")

    def test_simultaneous_publications_reserve_the_marker_bytes_once(self):
        first = self.submit(b"x" * 20)
        second = self.submit(b"y" * 20)
        rendered = Barrier(2, timeout=5)

        def publish(revision_id, source):
            try:
                with self.store.process(source, "owner", revision_id):
                    (source.parent / "graph.svg").write_bytes(b"x" * 26)
                    rendered.wait()
                    self.store.publish(revision_id, source.parent, "owner")
                return 201
            except StorageLimitExceeded:
                return 507

        with ThreadPoolExecutor() as threads:
            results = [threads.submit(publish, *revision) for revision in (first, second)]
            self.assertCountEqual([result.result(5) for result in results], [201, 507])
        self.assertEqual(sum((source.parent / ".owner").exists() for _, source in (first, second)), 1)

    def test_cleanup_rotates_past_queued_and_live_leases(self):
        queued_id, queued = self.submit()
        live_id, live = self.submit()
        abandoned_id, abandoned = self.submit()
        with suppress(WorkerTerminated), self.store.process(abandoned, "owner", abandoned_id):
            (abandoned.parent / "partial").write_bytes(b"partial")
            raise WorkerTerminated()
        unmanaged = self.root / "unmanaged"
        unmanaged.mkdir()
        job_status = lambda job_id: "queued" if job_id == queued_id else "started"
        with self.store.process(live, "owner", live_id):
            self.assertEqual(self.store.cleanup(10, 3600, job_status=job_status)["too_recent"], 3)
            removed = []
            for _ in range(3):
                result = self.store.cleanup(1, 0, job_status=job_status)
                self.assertEqual(result["examined"], 1)
                removed.extend(result["removed"])
            self.assertEqual(removed, [abandoned.parent.name])
            self.assertFalse(abandoned.parent.exists())
            for path in (queued.parent, live.parent, unmanaged):
                self.assertTrue(path.is_dir())

    def test_interrupted_upload_is_reclaimed_and_empty_cli_is_repeatable(self):
        def interrupted(path):
            path.write_bytes(b"partial")
            raise WorkerTerminated()

        with self.assertRaises(WorkerTerminated):
            self.submit(b"x" * 100, save=interrupted)
        command = [
            sys.executable, "-m", "codevisor.pipeline.revision_store", "cleanup",
            "--root", str(self.root), "--limit", "1", "--min-age-seconds", "0",
        ]
        first = subprocess.run(command, check=True, capture_output=True, text=True)
        self.assertEqual(len(json.loads(first.stdout)["removed"]), 1)
        second = subprocess.run(command, check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(second.stdout)["examined"], 0)
        self.submit(b"x" * 100)

    def test_share_moves_published_revisions_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = RevisionStore(root)
            for source, owner in (("first.zip", "a"), ("second.zip", "b"), ("waiting.zip", "a")):
                store.submit(source, owner, 1, lambda path: path.write_bytes(b"x"), lambda *_: None)
            folders = {path.name.split("-")[0]: path for path in root.iterdir() if path.name != ".revision-store"}
            for name, owner in (("first", "a"), ("second", "b")):
                store.publish(folders[name].name.rsplit("-", 1)[1], folders[name], owner)

            command = [sys.executable, "-m", "codevisor.pipeline.revision_store", "share", "--root", directory]
            moved = [json.loads(subprocess.run(command, capture_output=True, text=True, check=True).stdout)["moved"]
                     for _ in range(2)]
            self.assertEqual(moved, [[folders["first"].name, folders["second"].name], []])
            self.assertEqual((folders["second"] / ".owner").read_text(), "shared")
            self.assertFalse((folders["waiting"] / ".owner").exists())
            self.assertTrue(store.delete(folders["first"].name, "shared"))
            with store._locked_index() as db:
                rows = dict(db.execute("SELECT source, owner FROM revisions"))
            self.assertEqual(rows, {"second.zip": "shared", "waiting.zip": "a"})

    def test_cleanup_recovers_index_after_marker_is_published(self):
        revision_id, source = self.submit()
        with suppress(WorkerTerminated), self.store.process(source, "owner", revision_id):
            publish_owner(source.parent, "owner")
            raise WorkerTerminated()
        with patch("codevisor.pipeline.revision_store._queued_job_status") as connect:
            first = self.store.cleanup(1, 0)
            self.assertEqual(first["protected"], 1)
            self.assertEqual(self.store.cleanup(1, 0)["examined"], 0)
            connect.assert_not_called()
        self.assertTrue(self.store.delete(source.parent.name, "owner"))
        self.submit(b"x" * 100)


class PrivateRecordTests(unittest.TestCase):
    def test_project_and_site_records_can_be_updated_in_place(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / "r"
            folder.mkdir()
            (folder / ".owner").write_text("me", encoding="utf-8")
            store = RevisionStore(root)
            for name in (".project.json", ".site-sandbox.json"):
                store.update_private_artifact("r", "me", name, lambda path: b"{}")
                self.assertEqual((folder / name).read_bytes(), b"{}")
                with self.assertRaises(PermissionError):
                    store.update_private_artifact("r", "other", name, lambda path: b"x")
            with self.assertRaises(ValueError):
                store.update_private_artifact("r", "me", ".upload.json", lambda path: b"{}")


class FlaskRevisionStoreTests(unittest.TestCase):
    def setUp(self):
        from codevisor.web import app as flask_app

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.app = flask_app
        config = patch.dict(flask_app.app.config, {
            "TESTING": True, "UPLOAD_FOLDER": str(self.root), "STORAGE_OWNER_LIMIT_BYTES": 100,
            "STORAGE_TOTAL_LIMIT_BYTES": 200,
        })
        self.addCleanup(config.stop)
        config.start()
        self.client = flask_app.app.test_client()

    def test_admission_rejection_returns_storage_diagnostic(self):
        from tests.http_support import request_headers

        with patch.object(self.app.high, "enqueue_call") as enqueue:
            response = self.client.post("/upload", data={"file": (BytesIO(b"x" * 101), "a.php")},
                                        headers=request_headers(self.client))
        self.assertEqual(response.status_code, 507)
        self.assertIn("Owner storage limit", response.get_json()["message"])
        enqueue.assert_not_called()

    def test_status_uses_marker_and_reclaimed_workspace_with_stale_started_job(self):
        owner = "test-owner"
        with self.client.session_transaction() as session:
            session["owner"] = owner
        store = self.app.revision_store()
        for published, status_code in ((True, 201), (False, 410)):
            revision_id, source = store.submit(
                "a.php", owner, 4, lambda path: path.write_bytes(b"test"),
                lambda revision_id, path: (revision_id, path),
            )
            with suppress(WorkerTerminated), store.process(source, owner, revision_id):
                if published:
                    publish_owner(source.parent, owner)
                raise WorkerTerminated()
            if not published:
                store.cleanup(10, 0, job_status=lambda _: "started")
            with patch.object(self.app.rq.job.Job, "fetch") as fetch:
                job = fetch.return_value
                job.meta = {"owner": owner, "revision": source.parent.name}
                job.get_status.return_value = "started"
                self.assertEqual(self.client.get(f"/status/{revision_id}").status_code, status_code)

    def test_status_reports_publication_quota_failure(self):
        owner = "test-owner"
        with self.client.session_transaction() as session:
            session["owner"] = owner
        store = self.app.revision_store()
        revision_id, source = store.submit(
            "a.php", owner, 4, lambda path: path.write_bytes(b"test"),
            lambda revision_id, path: (revision_id, path),
        )
        with self.assertRaises(StorageLimitExceeded), store.process(source, owner, revision_id):
            (source.parent / "graph.svg").write_bytes(b"x" * 95)
            store.publish(revision_id, source.parent, owner)
        with patch.object(self.app.rq.job.Job, "fetch") as fetch:
            job = fetch.return_value
            job.meta = {"owner": owner, "revision": source.parent.name}
            job.get_status.return_value = "failed"
            response = self.client.get(f"/status/{revision_id}")
        self.assertEqual(response.status_code, 404)
        self.assertIn("Owner storage limit", response.get_json()["message"])
        self.assertFalse((source.parent / ".owner").exists())


if __name__ == "__main__":
    unittest.main()
