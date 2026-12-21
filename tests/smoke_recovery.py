"""Kill three actual RQ workhorses and exercise the public recovery CLI.

Run in the Linux project image:
  docker run --rm --network none -e PYTHONPATH=/app --entrypoint python \
    codevisor-m0:evidence-editor /app/tests/smoke_recovery.py
"""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from rq.job import Job

from recovery_support import (
    disposable_queue, eventually, file_bytes, process, read_revision, result,
    status, submit, workspace, zip_bytes,
)


SOURCES = {
    "Src/Entry.php": b"<?php\nfunction recovery_entry() {\n    return recovery_helper();\n}\n",
    "Src/Helper.php": b"<?php\nfunction recovery_helper() {\n    return 42;\n}\n",
}
STAGES = ("intake", "parser", "rendering")


def fork_worker():
    """Run an RQ Worker with checkpoints inherited only by its forked workhorses."""
    import zipfile

    from codevisor.pipeline import backend
    from graphviz import Digraph
    from rq import Worker, get_current_job
    from codevisor.pipeline.worker import conn, listen

    def checkpoint(stage):
        armed = Path(f"{stage}.armed")
        if not armed.is_file():
            return
        job = get_current_job()
        assert job is not None, "Checkpoint reached outside an RQ job"
        record = Path(f"{stage}.tmp")
        record.write_text(json.dumps({"pid": os.getpid(), "job": job.id}))
        record.replace(f"{stage}.ready")
        while armed.is_file():
            time.sleep(0.01)

    read = zipfile.ZipExtFile.read
    findend = backend.findend
    render = Digraph.render

    def read_member(stream, size=-1):
        block = read(stream, size)
        if not block and size == 64 * 1024:
            # Intake has written this member to staging and still owns the open writer.
            checkpoint("intake")
        return block

    def group_parsed_lines(parsed):
        # The parser has built opcode rows and is about to group the source lines.
        checkpoint("parser")
        return findend(parsed)

    def render_function(graph, *args, **kwargs):
        output = render(graph, *args, **kwargs)
        # Graphviz has generated a function SVG. Aggregate rendering is still pending.
        checkpoint("rendering")
        return output

    zipfile.ZipExtFile.read = read_member
    backend.findend = group_parsed_lines
    Digraph.render = render_function
    Worker(listen, connection=conn).work()


def arm(stage):
    Path(f"{stage}.ready").unlink(missing_ok=True)
    Path(f"{stage}.armed").touch()


def release(stage):
    Path(f"{stage}.armed").unlink(missing_ok=True)


def workhorse_at(stage, job_id, worker):
    path = Path(f"{stage}.ready")

    def reached():
        assert worker.poll() is None, "RQ worker exited before reaching its checkpoint"
        return path.is_file()

    eventually(reached, f"workhorse checkpoint for {stage}")
    record = json.loads(path.read_text())
    pid = record["pid"]
    children = Path(f"/proc/{worker.pid}/task/{worker.pid}/children").read_text().split()
    assert record["job"] == job_id and str(pid) in children, (record, children)
    return pid


def assert_stage(stage, revision):
    """Check that the phase marker coincides with real files from that phase."""
    if stage == "intake":
        assert not (revision / "source").exists()
        assert list(revision.glob(".archive-stage-*/Src/*.php"))
    elif stage == "parser":
        assert list(revision.glob("source/Src/*.txt"))
        assert not (revision / "functions.json").exists()
    else:
        assert list((revision / "graphs").glob("*.svg"))
        assert not (revision / "graphs" / "All.svg").exists()


def assert_hidden(browser, revision):
    name = revision.name
    listing = browser.get("/view_files")
    assert listing.status_code == 200 and name.encode() not in listing.data
    assert browser.get(f"/view_graph/{name}/-1").status_code == 302
    for artifact in ("analysis.json", "graphs/All.svg"):
        assert browser.get(f"/uploads/user_upload/{name}/{artifact}").status_code == 403


def assert_call(browser, revision, svg):
    response = browser.get(f"/uploads/user_upload/{revision}/functions.json")
    try:
        assert response.status_code == 200
        functions = {row["Name"]: row for row in response.get_json()["function"]}
    finally:
        response.close()
    target_id = functions["recovery_helper"]["ID"]
    caller = functions["recovery_entry"]
    assert caller["Lines"]["3"] == ["return recovery_helper();", target_id]
    assert ["recovery_helper", target_id] in caller["Depends"]
    assert f'/view_graph/{revision}/{target_id}'.encode() in svg


def cleanup(root, limit):
    completed = subprocess.run(
        [sys.executable, "-m", "codevisor.pipeline.revision_store", "cleanup",
         "--root", str(root), "--limit", str(limit), "--min-age-seconds", "0"],
        capture_output=True, text=True, check=False, timeout=30,
    )
    assert completed.returncode == 0, (completed.stdout, completed.stderr)
    summary = json.loads(completed.stdout)
    assert summary["examined"] <= limit, summary
    return summary


def run():
    archive = zip_bytes(SOURCES)
    script = str(Path(__file__).resolve())
    with disposable_queue() as (connection, browser, root):
        with process([sys.executable, script, "--worker"], Path("worker.log")) as worker:
            try:
                initial_job = submit(browser, archive)
                prior = result(browser, initial_job).get_json()["new"]
                original = read_revision(browser, prior, SOURCES)
                assert_call(browser, prior, original[1])
                abandoned = {}
                for stage in STAGES:
                    arm(stage)
                    job = submit(browser, archive, prior=prior)
                    revision = workspace(connection, job, root)
                    horse = workhorse_at(stage, job, worker)
                    assert status(browser, job).status_code == 202
                    assert_stage(stage, revision)
                    os.kill(horse, signal.SIGKILL)
                    result(browser, job, expected=404)
                    release(stage)
                    assert worker.poll() is None, "Workhorse kill stopped the RQ worker"
                    assert revision.is_dir() and not (revision / ".owner").exists()
                    assert_hidden(browser, revision)
                    assert read_revision(browser, prior, SOURCES) == original
                    abandoned[revision.name] = (job, file_bytes(revision))
                    print(f"{stage} workhorse killed; prior readable; abandoned revision hidden "
                          f"({abandoned[revision.name][1]} bytes)", flush=True)

                bounded = cleanup(root, limit=1)
                assert bounded["examined"] == 1 and len(bounded["removed"]) == 1, bounded
                reclaimed = bounded["removed"][0]
                assert reclaimed in abandoned and not (root / reclaimed).exists(), bounded

                arm("parser")
                active_job = submit(browser, archive, prior=prior)
                active = workspace(connection, active_job, root)
                workhorse_at("parser", active_job, worker)
                queued_job = submit(browser, archive, prior=prior)
                queued = workspace(connection, queued_job, root)
                assert status(browser, active_job).status_code == 202
                assert status(browser, queued_job).status_code == 202
                assert Job.fetch(active_job, connection=connection).get_status() == "started"
                assert Job.fetch(queued_job, connection=connection).get_status() == "queued"

                summary = cleanup(root, limit=20)
                remaining = set(abandoned) - {reclaimed}
                assert set(summary["removed"]) == remaining, summary
                assert summary["protected"] >= 2, summary
                assert all(not (root / name).exists() for name in abandoned)
                for job, _ in abandoned.values():
                    expired = status(browser, job)
                    assert expired.status_code == 410, (expired.status_code, expired.get_json())
                assert all(path.is_dir() for path in (active, queued))
                assert read_revision(browser, prior, SOURCES) == original
                repeated = cleanup(root, limit=20)
                assert repeated["removed"] == [], repeated

                release("parser")
                for job, revision in ((active_job, active), (queued_job, queued)):
                    assert result(browser, job).get_json()["new"] == revision.name
                    read_revision(browser, revision.name, SOURCES)
                assert result(browser, initial_job).get_json()["new"] == prior
                assert read_revision(browser, prior, SOURCES) == original
                assert cleanup(root, limit=20)["removed"] == []
                reclaimed_bytes = sum(size for _, size in abandoned.values())
                print(f"cleanup reclaimed {len(abandoned)} workspaces "
                      f"({reclaimed_bytes} logical file bytes); limit 1 honored; "
                      "active and queued revisions published; repeated cleanup removed nothing")
            finally:
                for stage in STAGES:
                    release(stage)


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        fork_worker()
    elif not sys.argv[1:]:
        run()
    else:
        raise SystemExit("Usage: python tests/smoke_recovery.py")
