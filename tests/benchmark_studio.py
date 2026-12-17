"""Alternate classic and compact ZIP uploads through one disposable RQ worker."""

from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
from time import perf_counter

from benchmark_revisions import fixture
from recovery_support import disposable_queue, file_bytes, process, result, workspace, zip_bytes
from tests.http_support import request_headers


def measure(connection, client, root, body, mode):
    headers = request_headers(client)
    started = perf_counter()
    response = client.post("/upload", headers=headers, data={
        "file": (BytesIO(body), "Suite.zip"), "review_provider": "off", "render_mode": mode,
    })
    assert response.status_code == 202
    job = response.get_data(as_text=True)
    completed = result(client, job, interval=.02).get_json()
    published = perf_counter()
    name = completed["new"]
    page = client.get(f"/studio/{name}")
    rendered = perf_counter()
    assert page.status_code == 200 and b"HTTP_X_LABEL" in page.data
    folder = workspace(connection, job, root)
    assert folder.name == name
    files = ("analysis.json", "instructions.json", "control_flow.json", "review.json", ".review-leads.json")
    digests = [sha256((folder / item).read_bytes()).hexdigest() for item in files]
    diagrams = len(list((folder / "graphs").glob("*.svg")))
    assert bool(diagrams) == (mode == "classic")
    metrics = {"publish_ms": (published - started) * 1000, "first_source_ms": (rendered - started) * 1000,
               "logical_bytes": file_bytes(folder), "svg": diagrams, "html_bytes": len(page.data)}
    assert client.post(f"/delete_file/{name}", headers=headers).status_code == 302
    return metrics, digests


def main():
    with disposable_queue() as (connection, client, root), process(
        ["rq", "worker", "high", "medium", "low", "--url", os.environ["REDIS_URL"]], Path("worker.log")
    ):
        for count in (2, 4, 48):
            files = fixture(count - 1)
            files["src/Profile.php"] = b"""<?php
function welcome() {
    $name = $_SERVER['HTTP_X_LABEL'];
    if ($name) {return $name;}
    return 'Guest';
}
"""
            body = zip_bytes(files)
            runs = {"classic": [], "studio": []}
            baseline = None
            for iteration in range(1 if count == 2 else 4):
                for mode in (list(runs) if iteration % 2 == 0 else list(reversed(runs))):
                    metrics, digests = measure(connection, client, root, body, mode)
                    if baseline is None:
                        baseline = digests
                    assert digests == baseline, "Static evidence changed"
                    runs[mode].append(metrics)
            for mode, rows in runs.items():
                print(json.dumps({"files": count, "mode": mode, "n": len(rows),
                                  "medians": {key: round(median(r[key] for r in rows), 2) for key in rows[0]},
                                  "first_source_ms": [round(r["first_source_ms"], 2) for r in rows]}), flush=True)


if __name__ == "__main__":
    main()
