"""Managed upload workspaces, storage quotas, and abandoned revision cleanup."""

import argparse
from contextlib import ExitStack, closing, contextmanager
import errno
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import time
from uuid import uuid4

from codevisor.pipeline.settings import (REDIS_URL, SHARED_OWNER, STORAGE_OWNER_LIMIT_BYTES, STORAGE_TOTAL_LIMIT_BYTES,
                                         UPLOAD_FOLDER)

if os.name == "nt":
    import msvcrt
else:
    import fcntl


class StorageLimitExceeded(ValueError):
    """A revision would exceed a cumulative storage limit."""


class RevisionInputError(ValueError):
    """An analysis failure with a diagnostic intended for the upload owner."""


class RevisionError(RuntimeError):
    """A managed revision cannot make the requested transition."""


class ReviewNoteConflict(RevisionError):
    """A review note identifier was already used for different content."""


class ReviewNoteLimitExceeded(ValueError):
    """This revision reached its review note limit."""


MAX_REVIEW_NOTES = 128
MAX_REVIEW_NOTE_BYTES = 128 * 1024
FINDING_EVIDENCE_NAME = ".finding-evidence.json"
# Owner-side state kept beside the worker's records: Ended sandboxes (web) and test transcripts (worker).
NOTEBOOK_NAME = ".studio-notebook.txt"
PRIVATE_UPDATABLE = (FINDING_EVIDENCE_NAME, ".findings-sandboxes.json", ".findings-transcripts.json", NOTEBOOK_NAME,
                     ".validators.json", ".project.json", ".site-sandbox.json", ".findings-pocs.json",
                     ".operator-tests.json")


def _read_review_notes(path):
    if not os.path.lexists(path):
        return []
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_REVIEW_NOTE_BYTES:
            raise RevisionError("Saved review notes are unavailable.")
        record = json.loads(path.read_bytes())
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        raise RevisionError("Saved review notes are unavailable.") from exc
    if not isinstance(record, dict) or record.get("schema") != 1 or not isinstance(record.get("notes"), list):
        raise RevisionError("Saved review notes are unavailable.")
    return record["notes"]


@contextmanager
def _exclusive_file(path, *, blocking=True):
    """Lock the open file until the context ends or its process exits."""
    with path.open("a+b") as handle:
        try:
            if os.name == "nt":
                handle.seek(0)
                mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
                msvcrt.locking(handle.fileno(), mode, 1)
            else:
                mode = fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB
                fcntl.flock(handle.fileno(), mode)
        except OSError as error:
            if blocking or error.errno not in (errno.EACCES, errno.EAGAIN):
                raise
            yield False
        else:
            yield True


def _logical_bytes(directory):
    total = 0
    remaining = [directory]
    while remaining:
        try:
            with os.scandir(remaining.pop()) as entries:
                for entry in entries:
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        remaining.append(entry.path)
                    elif stat.S_ISREG(info.st_mode):
                        total += info.st_size
        except FileNotFoundError:
            # A producer may discard its temporary artifacts during the scan.
            continue
    return total


def _published_owner(directory):
    marker = directory / ".owner"
    try:
        if stat.S_ISREG(marker.lstat().st_mode):
            return marker.read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError, UnicodeError):
        pass
    return None


def publish_owner(directory, owner):
    """Expose a completed legacy or managed revision with one atomic replace."""
    marker = directory / ".owner.pending"
    with marker.open("w", encoding="utf-8") as handle:
        handle.write(owner)
        handle.flush()
        os.fsync(handle.fileno())
    marker.replace(directory / ".owner")


def _queued_job_status():
    from redis import Redis
    from redis.exceptions import RedisError
    from rq.exceptions import NoSuchJobError
    from rq.job import Job

    connection = Redis.from_url(REDIS_URL, socket_connect_timeout=1, socket_timeout=1)

    def status(job_id):
        try:
            return Job.fetch(job_id, connection=connection).get_status(refresh=False)
        except NoSuchJobError:
            return "missing"
        except RedisError:
            return None

    return status


class RevisionStore:
    """Serialize lifecycle changes in one private upload root."""

    def __init__(self, root, *, owner_limit=STORAGE_OWNER_LIMIT_BYTES,
                 total_limit=STORAGE_TOTAL_LIMIT_BYTES):
        self.root = Path(root)
        self.metadata = self.root / ".revision-store"
        self.index = self.metadata / "revisions.sqlite3"
        self.owner_limit = owner_limit
        self.total_limit = total_limit

    @contextmanager
    def _locked_index(self):
        self.metadata.mkdir(mode=0o700, parents=True, exist_ok=True)
        with _exclusive_file(self.metadata / "store.lock"), closing(sqlite3.connect(self.index)) as db:
            db.row_factory = sqlite3.Row
            db.execute("""
                CREATE TABLE IF NOT EXISTS revisions (
                    id TEXT PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    source TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    input_bytes INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    updated INTEGER NOT NULL,
                    checked INTEGER NOT NULL DEFAULT 0,
                    error TEXT
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS cleanup_order ON revisions (checked, id)
                WHERE state <> 'published'
            """)
            with db:
                yield db

    def _usage(self, db, owner):
        revisions = {row["name"]: row for row in db.execute("SELECT * FROM revisions")}
        owner_bytes = total_bytes = 0
        for entry in self.root.iterdir():
            if entry == self.metadata or entry.is_symlink():
                continue
            if entry.is_dir():
                row = revisions.pop(entry.name, None)
                size = _logical_bytes(entry)
                if row:
                    size = max(size, row["input_bytes"])
                    entry_owner = row["owner"]
                else:
                    entry_owner = _published_owner(entry)
                if entry_owner == owner:
                    owner_bytes += size
                total_bytes += size
            else:
                try:
                    info = entry.lstat()
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(info.st_mode):
                    total_bytes += info.st_size
        for row in revisions.values():
            total_bytes += row["input_bytes"]
            if row["owner"] == owner:
                owner_bytes += row["input_bytes"]
        return owner_bytes, total_bytes

    def _check_quota(self, db, owner, additional_bytes):
        owner_bytes, total_bytes = self._usage(db, owner)
        if owner_bytes + additional_bytes > self.owner_limit:
            raise StorageLimitExceeded(f"Owner storage limit exceeded ({self.owner_limit} bytes).")
        if total_bytes + additional_bytes > self.total_limit:
            raise StorageLimitExceeded(f"Deployment storage limit exceeded ({self.total_limit} bytes).")

    @staticmethod
    def _transition(db, revision_id, state, error=None):
        now = time.time_ns()
        db.execute(
            "UPDATE revisions SET state = ?, error = ?, updated = ?, checked = ? WHERE id = ?",
            (state, error, now, now, revision_id),
        )

    def submit(self, filename, owner, size, save, enqueue):
        """Reserve input bytes and hold a lease through the caller's enqueue."""
        revision_id = uuid4().hex
        name = f"{Path(filename).stem[:64]}-{revision_id}"
        directory = self.root / name
        source = directory / filename
        with ExitStack() as lease:
            with self._locked_index() as db:
                self._check_quota(db, owner, size)
                if os.path.lexists(directory):
                    raise RevisionError("Managed revision directory already exists.")
                now = time.time_ns()
                db.execute(
                    "INSERT INTO revisions (id, name, source, owner, input_bytes, state, updated, checked) "
                    "VALUES (?, ?, ?, ?, ?, 'uploading', ?, ?)",
                    (revision_id, name, filename, owner, size, now, now),
                )
                # Register the identity before creating any workspace files.
                db.commit()
                directory.mkdir(mode=0o700)
                lease.enter_context(_exclusive_file(directory / ".revision.lease"))
            save(source)
            with self._locked_index() as db:
                # A worker can dequeue before Redis acknowledges the enqueue.
                # Keep the index lock until the uploader relinquishes its lease.
                self._transition(db, revision_id, "pending")
                db.commit()
                try:
                    return enqueue(revision_id, source)
                finally:
                    lease.close()

    @contextmanager
    def process(self, source, owner, revision_id):
        """Claim pending input and retain its lease through rendering and publication."""
        with ExitStack() as lease:
            with self._locked_index() as db:
                row = db.execute("SELECT * FROM revisions WHERE id = ?", (revision_id,)).fetchone()
                if (
                    row is None or row["state"] != "pending" or row["owner"] != owner
                    or source != self.root / row["name"] / row["source"]
                    or not source.is_file()
                ):
                    raise RevisionError("Managed revision is unavailable for analysis.")
                leased = lease.enter_context(
                    _exclusive_file(source.parent / ".revision.lease", blocking=False)
                )
                if not leased:
                    raise RevisionError("Managed revision is already in use.")
                self._transition(db, revision_id, "running")
            try:
                yield
            except Exception as error:
                diagnostic = str(error) if isinstance(error, (StorageLimitExceeded, RevisionInputError)) else None
                with self._locked_index() as db:
                    self._transition(db, revision_id, "failed", diagnostic)
                raise

    def publish(self, revision_id, directory, owner):
        with self._locked_index() as db:
            self._check_quota(db, owner, len(owner.encode("utf-8")))
            publish_owner(directory, owner)
            self._transition(db, revision_id, "published")
            db.execute("UPDATE revisions SET input_bytes = 0 WHERE id = ?", (revision_id,))

    def failure(self, revision_id):
        if self.index.is_file():
            with self._locked_index() as db:
                row = db.execute("SELECT error FROM revisions WHERE id = ?", (revision_id,)).fetchone()
                if row:
                    return row[0]
        return None

    def delete(self, name, owner):
        directory = self.root / name
        with self._locked_index() as db:
            if _published_owner(directory) != owner:
                return False
            shutil.rmtree(directory)
            db.execute("DELETE FROM revisions WHERE name = ?", (name,))
        return True

    def share(self):
        """Give every published revision to the shared owner. Returns the names of the moved revisions."""
        moved = []
        with self._locked_index() as db:
            for directory in sorted(self.root.iterdir()):
                if directory.is_symlink() or _published_owner(directory) in (None, SHARED_OWNER):
                    continue
                publish_owner(directory, SHARED_OWNER)
                db.execute("UPDATE revisions SET owner = ? WHERE name = ?", (SHARED_OWNER, directory.name))
                moved.append(directory.name)
        return moved

    def can_prepare_explorer(self, name, owner):
        return _published_owner(self.root / name) == owner

    def enqueue_explorer_preparation(self, name, owner, enqueue):
        with self._locked_index():
            if not self.can_prepare_explorer(name, owner):
                raise PermissionError("This revision is unavailable.")
            enqueue()

    def install_explorer_artifacts(self, name, owner, stage, names, *, expected_report=None, expected_artifacts=None):
        """Publish the private index last, while holding the revision-store lock.

        Returns False without installing when a guarded artifact no longer holds the expected bytes.
        """
        with self._locked_index() as db:
            if not self.can_prepare_explorer(name, owner):
                raise PermissionError("This revision is unavailable.")
            if expected_report is not None and (self.root / name / ".review-leads.json").read_bytes() != expected_report:
                return False
            for artifact, expected in (expected_artifacts or {}).items():
                try:
                    current = (self.root / name / artifact).read_bytes()
                except OSError:
                    return False
                if current != expected:
                    return False
            self._check_quota(db, owner, 0)
            for artifact in names:
                (stage / artifact).replace(self.root / name / artifact)
            return True

    def review_notes(self, name, owner):
        directory = self.root / name
        if _published_owner(directory) != owner:
            raise PermissionError("This revision is unavailable.")
        return _read_review_notes(directory / ".review-notes.json")

    def add_review_note(self, name, owner, note):
        """Append one note while holding the same lock as revision deletion and admission."""
        directory = self.root / name
        path = directory / ".review-notes.json"
        pending = directory / ".review-notes.pending"
        with self._locked_index() as db:
            if _published_owner(directory) != owner:
                raise PermissionError("This revision is unavailable.")
            notes = _read_review_notes(path)
            existing = next((item for item in notes if item["id"] == note["id"]), None)
            if existing is not None:
                if existing != note:
                    raise ReviewNoteConflict("This note was already saved with different content.")
                return
            data = json.dumps({"schema": 1, "notes": [*notes, note]}, ensure_ascii=False,
                              separators=(",", ":")).encode("utf-8")
            if len(notes) >= MAX_REVIEW_NOTES or len(data) > MAX_REVIEW_NOTE_BYTES:
                raise ReviewNoteLimitExceeded("This revision has reached its review note limit.")
            self._write_private(db, owner, path, pending, data)

    def update_finding_evidence(self, name, owner, build):
        """Serialize the report check and history append with publication and deletion."""
        self.update_private_artifact(name, owner, FINDING_EVIDENCE_NAME, build)

    def update_private_artifact(self, name, owner, artifact, build):
        """Locked read-modify-write of one private revision file. `build(path)` returns the new bytes or None."""
        if artifact not in PRIVATE_UPDATABLE:
            raise ValueError("This artifact cannot be updated in place.")
        directory = self.root / name
        with self._locked_index() as db:
            if directory.is_symlink() or _published_owner(directory) != owner:
                raise PermissionError("This revision is unavailable.")
            path = directory / artifact
            if path.is_symlink():
                raise PermissionError("This revision is unavailable.")
            data = build(path)
            if data is not None:
                self._write_private(db, owner, path, path.with_suffix(".pending"), data)

    def _write_private(self, db, owner, path, pending, data):
        pending.unlink(missing_ok=True)
        self._check_quota(db, owner, len(data))
        try:
            with pending.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            pending.replace(path)
        finally:
            pending.unlink(missing_ok=True)

    def cleanup(self, limit, min_age_seconds, *, job_status=None):
        result = {
            "examined": 0, "removed": [], "protected": 0, "too_recent": 0, "queue_unavailable": 0,
        }
        if not self.index.is_file():
            return result
        oldest = max(0, time.time_ns() - min_age_seconds * 10**9)
        with self._locked_index() as db:
            rows = db.execute(
                "SELECT * FROM revisions WHERE state <> 'published' ORDER BY checked, id LIMIT ?",
                (limit,),
            ).fetchall()
            queue_unavailable = False
            for row in rows:
                result["examined"] += 1
                db.execute(
                    "UPDATE revisions SET checked = ? WHERE id = ?", (time.time_ns(), row["id"]),
                )
                if row["updated"] > oldest:
                    result["too_recent"] += 1
                    continue
                directory = self.root / row["name"]
                protected = directory.is_symlink() or os.path.lexists(directory / ".owner")
                if protected and not directory.is_symlink() and _published_owner(directory) == row["owner"]:
                    self._transition(db, row["id"], "published")
                    db.execute("UPDATE revisions SET input_bytes = 0 WHERE id = ?", (row["id"],))
                if not protected and directory.is_dir():
                    with _exclusive_file(directory / ".revision.lease", blocking=False) as acquired:
                        protected = not acquired
                if not protected and row["state"] in {"pending", "running"}:
                    job_status = job_status or _queued_job_status()
                    status = None if queue_unavailable else job_status(row["id"])
                    protected = (
                        status is None or status in {"queued", "scheduled", "deferred"}
                        or (status == "started" and row["state"] == "pending")
                    )
                    if status is None:
                        queue_unavailable = True
                        result["queue_unavailable"] += 1
                if protected or (directory.exists() and not directory.is_dir()):
                    result["protected"] += 1
                    continue
                if directory.is_dir():
                    shutil.rmtree(directory)
                    result["removed"].append(row["name"])
                db.execute("DELETE FROM revisions WHERE id = ?", (row["id"],))
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    cleanup = commands.add_parser("cleanup", help="Remove abandoned managed revisions")
    cleanup.add_argument("--root", type=Path, default=Path(UPLOAD_FOLDER))
    cleanup.add_argument("--limit", type=int, default=100)
    cleanup.add_argument("--min-age-seconds", type=int, default=3600)
    share = commands.add_parser("share", help="Move all saved projects to the shared owner")
    share.add_argument("--root", type=Path, default=Path(UPLOAD_FOLDER))
    args = parser.parse_args(argv)
    if args.command == "share":
        try:
            print(json.dumps({"moved": RevisionStore(args.root).share()}))
        except (OSError, sqlite3.Error) as error:
            parser.exit(1, f"Share failed: {error}\n")
        return 0
    if not 1 <= args.limit <= 1000 or args.min_age_seconds < 0:
        parser.error("limit must be between 1 and 1000 and minimum age must be nonnegative")
    try:
        result = RevisionStore(args.root).cleanup(args.limit, args.min_age_seconds)
    except (OSError, sqlite3.Error) as error:
        parser.exit(1, f"Cleanup failed: {error}\n")
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
