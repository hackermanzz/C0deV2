"""Measure benign ZIP revisions through Flask, RQ, VLD, and Graphviz on Linux.

Timing runs from sending the upload to observing HTTP 201 on the status route.
Fixture construction, service startup, artifact reads, and deletion are outside
that interval. Each poll after upload samples the worker and its descendants.
Summed RSS counts pages shared by those processes in each process's RSS.
Polling can miss short-lived children and disk peaks. Disk measurements count
logical regular-file bytes within the revision workspace, once per inode.

Run in the Linux project image:
  docker run --rm --network none -e PYTHONPATH=/app --entrypoint python \
    codevisor-m0:evidence-editor /app/tests/benchmark_revisions.py
"""

import argparse
import json
import os
from pathlib import Path
from statistics import median
import time

from recovery_support import (
    disposable_queue, file_bytes, process, read_revision, result, submit, workspace,
    zip_bytes,
)
from tests.http_support import request_headers


SAMPLE_SECONDS = 0.02
SIZES = (4, 16, 48)


def fixture(count):
    """One constant-returning named function per generated PHP file."""
    return {
        f"src/Module{number:04d}.php": (
            f"<?php\nfunction benchmark_module_{number:04d}() {{\n"
            f"    return {number};\n}}\n"
        ).encode("ascii")
        for number in range(count)
    }


def process_tree(pid):
    yield pid
    try:
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    except (FileNotFoundError, ProcessLookupError):
        return
    for child in children:
        yield from process_tree(int(child))


def rss_kib(pid):
    try:
        fields = Path(f"/proc/{pid}/status").read_text().splitlines()
    except (FileNotFoundError, ProcessLookupError):
        return 0
    for field in fields:
        if field.startswith("VmRSS:"):
            return int(field.split()[1])
    return 0


def measure(connection, browser, worker, root, source_files, archive):
    peak_rss = 0
    peak_disk = 0
    child_samples = 0

    started = time.perf_counter()
    job = submit(browser, archive)
    revision = workspace(connection, job, root)

    def sample():
        nonlocal peak_rss, peak_disk, child_samples
        assert worker.poll() is None, "Benchmark worker exited"
        pids = list(process_tree(worker.pid))
        rss = [rss_kib(pid) for pid in pids]
        child_samples += int(any(rss[1:]))
        peak_rss = max(peak_rss, sum(rss))
        peak_disk = max(peak_disk, file_bytes(revision))

    published = result(browser, job, interval=SAMPLE_SECONDS, sample=sample)
    elapsed_ms = (time.perf_counter() - started) * 1000
    assert child_samples > 0, "No live RQ workhorse was sampled"
    assert published.get_json()["new"] == revision.name
    final_disk = file_bytes(revision)
    read_revision(browser, revision.name, source_files)
    assert browser.post(f"/delete_file/{revision.name}", headers=request_headers(browser)).status_code == 302
    assert not revision.exists()
    return {
        "elapsed_ms": round(elapsed_ms, 2),
        "sampled_peak_worker_tree_rss_kib": peak_rss,
        "sampled_peak_project_bytes": max(peak_disk, final_disk),
        "final_project_bytes": final_disk,
        "workhorse_samples": child_samples,
    }


def main():
    arguments = argparse.ArgumentParser(description=__doc__)
    arguments.add_argument("--repeats", type=int, default=3, help="Runs per fixture size")
    options = arguments.parse_args()
    if options.repeats < 1:
        arguments.error("--repeats must be positive")

    fields = (
        "elapsed_ms", "sampled_peak_worker_tree_rss_kib", "sampled_peak_project_bytes",
        "final_project_bytes",
    )
    with disposable_queue() as (connection, browser, root):
        with process(
            ["rq", "worker", "high", "medium", "low", "--url", os.environ["REDIS_URL"]],
            Path("worker.log"),
        ) as worker:
            warmup = fixture(2)
            warm_job = submit(browser, zip_bytes(warmup))
            warm_name = result(browser, warm_job).get_json()["new"]
            read_revision(browser, warm_name, warmup)
            assert browser.post(f"/delete_file/{warm_name}", headers=request_headers(browser)).status_code == 302
            for count in SIZES:
                source_files = fixture(count)
                archive = zip_bytes(source_files)
                runs = [
                    measure(connection, browser, worker, root, source_files, archive)
                    for _ in range(options.repeats)
                ]
                print(json.dumps({
                    "php_files": count,
                    "source_bytes": sum(len(content) for content in source_files.values()),
                    "zip_bytes": len(archive),
                    "status_poll_sleep_ms": round(SAMPLE_SECONDS * 1000),
                    "medians": {field: median(run[field] for run in runs) for field in fields},
                    "runs": runs,
                }), flush=True)


if __name__ == "__main__":
    main()
