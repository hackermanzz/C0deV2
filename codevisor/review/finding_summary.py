"""Worker job that asks the connected Claude Code provider for a short summary of a revision's findings.

The digest sent to the model holds finding ids, severities, classes, titles and locations, never source
text. The counts shown to the owner come from the saved report; the model writes the prose and groups
findings by id. The reply is validated against the digest before it is stored, and nothing from the
digest or the summary is logged.
"""

from hashlib import sha256
import json
import logging
import time
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
import os

import rq
from redis import RedisError

from codevisor.review.automatic_review import UnixModelConnection
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.review.review_protocol import CLAUDE_CODE_PROVIDERS
from codevisor.pipeline.revision_store import RevisionStore
from codevisor.review.summary_protocol import (SUMMARY_MAX_RESPONSE, SUMMARY_TIMEOUT, build_summary_input, parse_summary_result)

SUMMARY_NAME = ".findings-summary.json"
SUMMARY_PROVIDERS = CLAUDE_CODE_PROVIDERS
SOCKET_TIMEOUT = SUMMARY_TIMEOUT + 60
RETRY_DELAY = 3.0
ACTIVE_JOBS = {"queued", "started", "deferred", "scheduled"}
log = logging.getLogger(__name__)
EMPTY_OVERVIEW = "The scan found no potential issues in this revision. A clean scan is not proof of safety."


def summary_job_id(name):
    return "summary-" + sha256(name.encode("utf-8")).hexdigest()[:40]


def read_summary(folder, report_bytes=None):
    """The saved summary document, or None. With ``report_bytes`` a summary of another report is ignored."""
    try:
        path = Path(folder) / SUMMARY_NAME
        if path.is_symlink():
            return None
        document = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict) or document.get("schema") != 1 or not isinstance(document.get("state"), str):
        return None
    if report_bytes is not None and document.get("report_digest") != sha256(report_bytes).hexdigest():
        return None
    return document


def request_summary(path, provider, model, digest, timeout=SOCKET_TIMEOUT):
    """POST one digest to the broker. Returns (status, payload); payload is None unless status is 200."""
    connection = UnixModelConnection(path, timeout)
    try:
        body = json.dumps({"input": digest}, separators=(",", ":"))
        connection.request("POST", f"/summary/{provider}", body,
                           {"Content-Type": "application/json", "X-Codevisor-Model": model})
        with connection.getresponse() as response:
            status = response.status
            content = response.read(SUMMARY_MAX_RESPONSE + 1)
        if status != 200:
            return status, None
        if len(content) > SUMMARY_MAX_RESPONSE:
            raise ValueError("Summary response exceeded the supported size")
        return status, json.loads(content)
    finally:
        connection.close()


def _persist(folder, owner, store, report_bytes, record):
    document = {"schema": 1, "report_digest": sha256(report_bytes).hexdigest(), **record}
    with TemporaryDirectory(prefix=".summary-stage-", dir=folder) as stage:
        (Path(stage) / SUMMARY_NAME).write_text(json.dumps(document, separators=(",", ":")), encoding="utf-8")
        return store.install_explorer_artifacts(folder.name, owner, Path(stage), (SUMMARY_NAME,),
                                                expected_artifacts={FINDINGS_NAME: report_bytes})


def summarize_findings(folder, owner, provider, model, socket_path=None):
    """Write the summary for a revision's findings. Returns the final state."""
    folder = Path(folder)
    if provider not in SUMMARY_PROVIDERS:
        return "unsupported"
    socket_path = socket_path or os.getenv("CODEVISOR_CLOUD_SOCKET")
    store = RevisionStore(folder.parent)
    if not store.can_prepare_explorer(folder.name, owner):
        return "stale"
    try:
        report_bytes = (folder / FINDINGS_NAME).read_bytes()
        report = json.loads(report_bytes)
    except (OSError, ValueError):
        return "stale"
    if report.get("state") != "ready":
        return "stale"
    digest = build_summary_input(report)
    base = {"provider": provider, "model": model, "counts": digest["counts"], "total": digest["total"],
            "listed": digest["listed"], "created": time.time()}

    def save(**fields):
        try:
            return _persist(folder, owner, store, report_bytes, {**base, **fields})
        except PermissionError:
            return False
        except (OSError, ValueError) as error:
            log.warning("Could not save the findings summary (%s)", type(error).__name__)
            return False

    if digest["total"] == 0:
        summary = {"overview": EMPTY_OVERVIEW, "issues": [], "next_step": ""}
        return "done" if save(state="done", summary=summary, model=None, duration_ms=0, finished=time.time()) else "stale"
    if not save(state="running"):
        return "stale"
    if not socket_path:
        return "failed" if save(state="failed", error_code="unavailable", finished=time.time()) else "stale"
    started = time.monotonic()
    status = payload = None
    deadline = started + SUMMARY_TIMEOUT
    while True:
        try:
            status, payload = request_summary(socket_path, provider, model, digest)
        except TimeoutError:
            return "failed" if save(state="failed", error_code="timeout", finished=time.time()) else "stale"
        except (OSError, HTTPException, ValueError, RecursionError):
            return "failed" if save(state="failed", error_code="unreachable", finished=time.time()) else "stale"
        if status != 503 or time.monotonic() >= deadline:
            break
        time.sleep(RETRY_DELAY)
    elapsed = int((time.monotonic() - started) * 1000)
    if status != 200:
        code = {404: "unavailable", 409: "model_changed", 400: "rejected", 502: "provider_error",
                503: "busy"}.get(status, "provider_error")
        return "failed" if save(state="failed", error_code=code, duration_ms=elapsed, finished=time.time()) else "stale"
    try:
        result = parse_summary_result(digest, payload)
    except (ValueError, TypeError, KeyError, RecursionError):
        return "failed" if save(state="failed", error_code="invalid_summary", duration_ms=elapsed,
                                finished=time.time()) else "stale"
    return "done" if save(state="done", summary=result["summary"], model=result["model"],
                          duration_ms=result["duration_ms"] if result["duration_ms"] is not None else elapsed,
                          finished=time.time()) else "stale"


def summary_active(connection, name):
    try:
        return rq.job.Job.fetch(summary_job_id(name), connection=connection).get_status() in ACTIVE_JOBS
    except rq.exceptions.NoSuchJobError:
        return False


def enqueue_summary(folder, owner, provider, model, *, connection=None, queue=None):
    """Queue one summary job on the low queue. Returns False when one is already queued or running."""
    folder = Path(folder)
    parent = rq.get_current_job()
    connection = connection or (parent.connection if parent else None)
    if connection is None and queue is None:
        return False
    queue = queue or rq.Queue("low", connection=connection)
    try:
        if summary_active(queue.connection, folder.name):
            return False
        queue.enqueue_call(summarize_findings, args=(str(folder), owner, provider, model),
                           job_id=summary_job_id(folder.name), timeout=SUMMARY_TIMEOUT + 240,
                           result_ttl=86400, failure_ttl=86400)
    except RedisError:
        log.warning("Could not confirm summary enqueue")
        return False
    return True
