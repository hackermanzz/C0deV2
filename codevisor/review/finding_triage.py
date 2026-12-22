"""Worker job that asks the connected Claude Code provider to triage saved findings, one at a time.

Each finding gets a bounded bundle built from digest-verified project files. The broker relays it to the
Compose accounts service. Every verdict is validated again here before it is stored. Results are
installed after each finding through the revision store, so the owner sees them progressively. Nothing
from the bundle or the verdict is logged.
"""

from hashlib import sha256
import json
import logging
import os
import time
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory

import rq
from redis import RedisError

from codevisor.analysis.vuln_scan import all_findings
from codevisor.review.automatic_review import UnixModelConnection
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.review.review_protocol import CLAUDE_CODE_PROVIDERS
from codevisor.pipeline.revision_store import RevisionStore
from codevisor.review.triage_bundle import bundle_factory
from codevisor.review.triage_protocol import TRIAGE_MAX_RESPONSE, TRIAGE_TIMEOUT, parse_triage_result

TRIAGE_NAME = ".findings-triage.json"
TRIAGE_PROVIDERS = CLAUDE_CODE_PROVIDERS
TOP_LIMIT = 20
REMAINING_LIMIT = 100
SOCKET_TIMEOUT = TRIAGE_TIMEOUT + 60
PER_FINDING_SECONDS = 270
RETRY_DELAY = 3.0
ERROR_CODES = {404: "unavailable", 400: "rejected", 502: "provider_error", 503: "busy"}
ACTIVE_JOBS = {"queued", "started", "deferred", "scheduled"}
log = logging.getLogger(__name__)


def triage_job_id(name):
    return "triage-" + sha256(name.encode("utf-8")).hexdigest()[:40]


def read_triage(folder, report_ids=None):
    """Return the saved triage document or None. Verdicts for findings no longer in the report are dropped."""
    try:
        path = Path(folder) / TRIAGE_NAME
        if path.is_symlink():
            return None
        document = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict) or document.get("schema") != 1 or not isinstance(document.get("findings"), dict):
        return None
    if report_ids is not None:
        document["findings"] = {key: value for key, value in document["findings"].items() if key in report_ids}
    return document


def select_findings(report, triage, finding_ids=None, limit=TOP_LIMIT):
    """Highest priority findings without a stored verdict, or the requested ids that exist in the report."""
    findings = report.get("findings", [])
    if finding_ids is not None:
        wanted = set(finding_ids)
        return [item["id"] for item in findings if item["id"] in wanted][:limit]
    done = {key for key, value in (triage or {}).get("findings", {}).items() if value.get("state") == "done"}
    ranked = sorted(findings, key=lambda item: (-item.get("priority", 0), item["id"]))
    return [item["id"] for item in ranked if item["id"] not in done][:limit]


def request_bundle(path, route, model, bundle, timeout=SOCKET_TIMEOUT, limit=TRIAGE_MAX_RESPONSE):
    """POST one bundle to the broker. Returns (status, payload); payload is None unless status is 200."""
    connection = UnixModelConnection(path, timeout)
    try:
        body = json.dumps({"bundle": bundle}, separators=(",", ":"))
        connection.request("POST", route, body,
                           {"Content-Type": "application/json", "X-Codevisor-Model": model})
        with connection.getresponse() as response:
            status = response.status
            content = response.read(limit + 1)
        if status != 200:
            return status, None
        if len(content) > limit:
            raise ValueError("Broker response exceeded the supported size")
        return status, json.loads(content)
    finally:
        connection.close()


class _Run:
    def __init__(self, folder, owner, provider, model, job):
        self.folder, self.owner = Path(folder), owner
        self.store = RevisionStore(self.folder.parent)
        self.report_bytes = (self.folder / FINDINGS_NAME).read_bytes()
        self.report = json.loads(self.report_bytes)
        # Suppressed findings keep their verdicts: a rejected validator review brings them back.
        saved = read_triage(self.folder, {item["id"] for item in all_findings(self.report)})
        self.findings = dict(saved["findings"]) if saved else {}
        self.job = {"state": "running", "provider": provider, "model": model, "job": job,
                    "started": time.time(), "finished": None, "requested": 0, "done": 0, "failed": 0}

    def persist(self):
        document = {"schema": 1, "report_digest": sha256(self.report_bytes).hexdigest(),
                    "job": self.job, "findings": self.findings}
        with TemporaryDirectory(prefix=".triage-stage-", dir=self.folder) as stage:
            (Path(stage) / TRIAGE_NAME).write_text(json.dumps(document, separators=(",", ":")), encoding="utf-8")
            return self.store.install_explorer_artifacts(
                self.folder.name, self.owner, Path(stage), (TRIAGE_NAME,),
                expected_artifacts={FINDINGS_NAME: self.report_bytes})

    def mark(self, ident, state, **fields):
        record = {"state": state, "model": self.job["model"], "updated": time.time(), **fields}
        previous = self.findings.get(ident, {}).get("verdict")
        if previous is not None:
            # A re-check keeps the earlier verdict visible until a new one replaces it.
            record["verdict"] = previous
        self.findings[ident] = record


def triage_findings(folder, owner, provider, model, finding_ids=None, limit=TOP_LIMIT, socket_path=None):
    """Triage selected findings one by one. Returns the final job state."""
    folder = Path(folder)
    if provider not in TRIAGE_PROVIDERS:
        return "unsupported"
    socket_path = socket_path or os.getenv("CODEVISOR_CLOUD_SOCKET")
    store = RevisionStore(folder.parent)
    if not store.can_prepare_explorer(folder.name, owner):
        return "stale"
    try:
        current = rq.get_current_job()
        run = _Run(folder, owner, provider, model, current.id if current else triage_job_id(folder.name))
    except (OSError, ValueError, KeyError):
        return "stale"
    selected = select_findings(run.report, {"findings": run.findings}, finding_ids, limit)
    run.job["requested"] = len(selected)
    for ident in selected:
        run.mark(ident, "queued")
    final = _execute(run, selected, socket_path, provider, model)
    run.job.update(state=final, finished=time.time())
    for ident in selected:
        if run.findings[ident]["state"] in {"queued", "running"}:
            run.findings[ident]["state"] = "skipped"
    try:
        run.persist()
    except (PermissionError, OSError, ValueError):
        pass
    if final == "done":
        _start_confirmation(folder, owner, provider, model)
    return final


def _start_confirmation(folder, owner, provider, model):
    # Dynamic confirmation follows a finished triage. A failure to queue it never affects triage.
    try:
        from codevisor.sandbox.finding_confirm import enqueue_confirmation
        enqueue_confirmation(folder, owner, provider, model, trigger="auto")
    except Exception as error:
        log.warning("Could not start confirmation (%s)", type(error).__name__)


def _save(run):
    """False when the revision, its owner or the findings report changed under the job."""
    try:
        return run.persist()
    except PermissionError:
        return False
    except (OSError, ValueError) as error:
        log.warning("Could not save triage progress (%s)", type(error).__name__)
        return False


def _execute(run, selected, socket_path, provider, model):
    if not selected:
        return "done"
    if not socket_path:
        for ident in selected:
            run.mark(ident, "failed", error_code="unavailable")
        run.job["failed"] = len(selected)
        return "done" if _save(run) else "stale"
    if not _save(run):
        return "stale"
    try:
        make = bundle_factory(run.folder, run.report)
    except (OSError, ValueError, RecursionError) as error:
        log.warning("Could not prepare triage bundles (%s)", type(error).__name__)
        for ident in selected:
            run.mark(ident, "failed", error_code="bundle")
        run.job["failed"] = len(selected)
        return "done" if _save(run) else "stale"
    for ident in selected:
        if not run.store.can_prepare_explorer(run.folder.name, run.owner):
            return "stale"
        run.mark(ident, "running")
        if not _save(run):
            return "stale"
        outcome = _one(run, make, ident, socket_path, provider, model)
        if outcome == "model_changed":
            run.mark(ident, "skipped")
            return "model_changed"
        if outcome in {"done", "failed"}:
            run.job[outcome] += 1
        if not _save(run):
            return "stale"
    return "done"


def _one(run, make, ident, socket_path, provider, model):
    started = time.monotonic()
    try:
        bundle = make(ident)
    except (KeyError, OSError, ValueError, RecursionError):
        run.mark(ident, "skipped", error_code="bundle")
        return "skipped"
    status = None
    deadline = started + TRIAGE_TIMEOUT
    while True:
        try:
            status, payload = request_bundle(socket_path, f"/triage/{provider}", model, bundle)
        except TimeoutError:
            run.mark(ident, "failed", error_code="timeout")
            return "failed"
        except (OSError, HTTPException, ValueError, RecursionError):
            run.mark(ident, "failed", error_code="unreachable")
            return "failed"
        if status != 503 or time.monotonic() >= deadline:
            break
        time.sleep(RETRY_DELAY)
    elapsed = int((time.monotonic() - started) * 1000)
    if status == 409:
        return "model_changed"
    if status != 200:
        code = ERROR_CODES.get(status, "provider_error")
        run.mark(ident, "failed", error_code=code, duration_ms=elapsed)
        return "failed"
    try:
        result = parse_triage_result(bundle, payload)
    except (ValueError, TypeError, KeyError, RecursionError):
        run.mark(ident, "failed", error_code="invalid_verdict", duration_ms=elapsed)
        return "failed"
    run.findings[ident] = {"state": "done", "verdict": result["verdict"], "model": result["model"],
                           "duration_ms": result["duration_ms"] if result["duration_ms"] is not None else elapsed,
                           "tool_calls": result["tool_calls"], "updated": time.time()}
    return "done"


def triage_active(connection, name):
    try:
        return rq.job.Job.fetch(triage_job_id(name), connection=connection).get_status() in ACTIVE_JOBS
    except rq.exceptions.NoSuchJobError:
        return False


def enqueue_triage(folder, owner, provider, model, *, connection=None, queue=None, finding_ids=None, limit=TOP_LIMIT):
    """Queue one triage job on the low queue. Returns False when one is already queued or running."""
    folder = Path(folder)
    parent = rq.get_current_job()
    connection = connection or (parent.connection if parent else None)
    if connection is None and queue is None:
        return False
    queue = queue or rq.Queue("low", connection=connection)
    try:
        if triage_active(queue.connection, folder.name):
            return False
        queue.enqueue_call(
            triage_findings, args=(str(folder), owner, provider, model, finding_ids, limit),
            job_id=triage_job_id(folder.name), timeout=max(1, limit) * PER_FINDING_SECONDS + 300,
            result_ttl=86400, failure_ttl=86400)
    except RedisError:
        log.warning("Could not confirm triage enqueue")
        return False
    return True
