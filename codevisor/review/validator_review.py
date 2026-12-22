"""Worker job that asks the connected Claude Code provider to review project validators, one at a time.

Each function gets a bounded bundle built from digest-verified project files. The broker relays it to the
Compose accounts service. Every review is validated again here before it is stored. A second scan then
reads the saved reviews and installs the new findings report. Nothing from the bundle or the review is
logged.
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

from codevisor.analysis.input_inventory import source_bytes
from codevisor.analysis.taint_engine import describe_functions
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME, write_findings
from codevisor.pipeline.revision_store import RevisionStore
from codevisor.review.finding_summary import enqueue_summary, summary_active
from codevisor.review.finding_triage import (ACTIVE_JOBS, ERROR_CODES, enqueue_triage, request_bundle,
                                             triage_active)
from codevisor.review.review_protocol import CLAUDE_CODE_PROVIDERS
from codevisor.review.triage_bundle import function_bundle_factory
from codevisor.review.validator_protocol import (FUNCTION_ID, VALIDATOR_MAX_RESPONSE, VALIDATOR_TIMEOUT,
                                                 VALIDATORS_NAME, parse_validator_result, read_validators,
                                                 usable_reviews)
from codevisor.sandbox.finding_confirm import confirmation_active

AUTO_LIMIT = 20
SOCKET_TIMEOUT = VALIDATOR_TIMEOUT + 60
PER_FUNCTION_SECONDS = 270
RESCAN_SECONDS = 900
RETRY_DELAY = 3.0
# A reject saved between a read and a write of the reviews makes the write start again.
WRITE_ATTEMPTS = 3
log = logging.getLogger(__name__)


def validators_job_id(name):
    return "validators-" + sha256(name.encode("utf-8")).hexdigest()[:40]


def validators_active(connection, name):
    try:
        return rq.job.Job.fetch(validators_job_id(name), connection=connection).get_status() in ACTIVE_JOBS
    except rq.exceptions.NoSuchJobError:
        return False


def other_jobs_active(connection, name):
    """True while a job that stops when the findings report changes is queued or running."""
    return (triage_active(connection, name) or summary_active(connection, name)
            or confirmation_active(connection, name))


def enqueue_validator_review(folder, owner, provider, model, *, connection=None, queue=None, function_ids=None,
                             chain=False):
    """Queue one validator review on the low queue. False when it or one of the other jobs is active."""
    folder = Path(folder)
    if provider not in CLAUDE_CODE_PROVIDERS:
        return False
    parent = rq.get_current_job()
    connection = connection or (parent.connection if parent else None)
    if connection is None and queue is None:
        return False
    queue = queue or rq.Queue("low", connection=connection)
    count = AUTO_LIMIT if function_ids is None else len(function_ids)
    try:
        if validators_active(queue.connection, folder.name) or other_jobs_active(queue.connection, folder.name):
            return False
        queue.enqueue_call(
            review_validators, args=(str(folder), owner, provider, model, function_ids, chain),
            job_id=validators_job_id(folder.name), timeout=count * PER_FUNCTION_SECONDS + RESCAN_SECONDS,
            result_ttl=86400, failure_ttl=86400)
    except RedisError:
        log.warning("Could not confirm validator review enqueue")
        return False
    return True


def reject_reviews(store, name, owner, function_ids):
    """Mark saved reviews as rejected by the owner. The next scan ignores them."""
    def build(path):
        document = read_validators(path.parent)
        if document is None:
            return None
        found = [document["reviews"][ident] for ident in function_ids if ident in document["reviews"]]
        if not found:
            return None
        for record in found:
            record["rejected"] = True
        return json.dumps(document, separators=(",", ":")).encode("utf-8")
    store.update_private_artifact(name, owner, VALIDATORS_NAME, build)


class _Run:
    def __init__(self, folder, owner, provider, model, job):
        self.folder, self.owner = Path(folder), owner
        self.store = RevisionStore(self.folder.parent)
        self.report_bytes = (self.folder / FINDINGS_NAME).read_bytes()
        self.report = json.loads(self.report_bytes)
        # A failed report has no sources: a second pass over it would publish an empty "ready" report.
        if self.report.get("state") != "ready":
            raise ValueError("The findings report is not ready")
        self.job = {"state": "running", "provider": provider, "model": model, "job": job, "started": time.time(),
                    "finished": None, "requested": 0, "done": 0, "failed": 0}
        self.functions = {}
        self.unfinished = []

    def saved_bytes(self):
        try:
            return (self.folder / VALIDATORS_NAME).read_bytes()
        except FileNotFoundError:
            return None

    def install(self, stage, name, saved):
        """Install one staged file if the findings report and the saved reviews are still as they were read."""
        expected = {FINDINGS_NAME: self.report_bytes}
        if saved is not None:
            expected[VALIDATORS_NAME] = saved
        return self.store.install_explorer_artifacts(self.folder.name, self.owner, Path(stage), (name,),
                                                     expected_artifacts=expected)

    def save(self, changes=None):
        """Apply ``{function id: (state, fields)}`` to the records on disk, so a reject made meanwhile stays.

        False when the revision, its owner or the findings report changed under the job.
        """
        try:
            for _ in range(WRITE_ATTEMPTS):
                saved = self.saved_bytes()
                reviews = (read_validators(self.folder) or {}).get("reviews", {})
                for ident, (state, fields) in (changes or {}).items():
                    reviews[ident] = self.record(ident, reviews.get(ident, {}), state, fields)
                document = {"schema": 1, "job": self.job, "reviews": reviews}
                with TemporaryDirectory(prefix=".validators-stage-", dir=self.folder) as stage:
                    (Path(stage) / VALIDATORS_NAME).write_text(json.dumps(document, separators=(",", ":")),
                                                               encoding="utf-8")
                    if self.install(stage, VALIDATORS_NAME, saved):
                        return True
        except PermissionError:
            return False
        except (OSError, ValueError) as error:
            log.warning("Could not save validator review progress (%s)", type(error).__name__)
        return False

    def record(self, ident, previous, state, fields):
        function = self.functions.get(ident)
        record = {"name": previous.get("name", ""), "path": previous.get("path", ""),
                  "line": previous.get("line", 0), "digest": previous.get("digest", ""),
                  "rejected": previous.get("rejected", False), "state": state, "model": self.job["model"],
                  "updated": time.time()}
        if function:
            record.update(name=function["name"], path=function["path"], line=function["span"]["start_line"])
        # A re-review keeps the earlier review, with the digest it was made for, until a new one replaces it.
        if "review" in previous:
            record["review"] = previous["review"]
        elif function:
            record["digest"] = function["digest"]
        return {**record, **fields}

    def close(self, ident, state, **fields):
        """Save the outcome of one requested function."""
        self.unfinished.remove(ident)
        if state in {"done", "failed"}:
            self.job[state] += 1
        return self.save({ident: (state, fields)})


def review_validators(folder, owner, provider, model, function_ids=None, chain=False, socket_path=None):
    """Review validators, then scan again with the usable reviews. Returns the final job state."""
    folder = Path(folder)
    if provider not in CLAUDE_CODE_PROVIDERS:
        return "unsupported"
    store = RevisionStore(folder.parent)
    if not store.can_prepare_explorer(folder.name, owner):
        return "stale"
    try:
        current = rq.get_current_job()
        run = _Run(folder, owner, provider, model, current.id if current else validators_job_id(folder.name))
        state = _review_and_rescan(run, function_ids, socket_path or os.getenv("CODEVISOR_CLOUD_SOCKET"))
    except Exception as error:  # noqa: BLE001 - the chained jobs must still start
        log.warning("Validator review failed (%s)", type(error).__name__)
        state = "stale"
    if chain and store.can_prepare_explorer(folder.name, owner):
        for start in (enqueue_summary, enqueue_triage):
            try:
                start(folder, owner, provider, model)
            except Exception as error:  # noqa: BLE001 - one failure must not stop the other job
                log.warning("Could not start a job after the validator review (%s)", type(error).__name__)
    return state


def _review_and_rescan(run, function_ids, socket_path):
    try:
        state = _review(run, function_ids, socket_path)
    except Exception as error:  # noqa: BLE001 - earlier reviews still apply in the second pass
        log.warning("Could not review validators (%s)", type(error).__name__)
        for ident in list(run.unfinished):
            run.close(ident, "failed", error_code="internal")
        state = "done"
    if state != "stale":
        try:
            rescan = _rescan(run)
        except PermissionError:
            rescan = "stale"
        except Exception as error:  # noqa: BLE001 - the current findings stay
            log.warning("Could not apply validator reviews (%s)", type(error).__name__)
            rescan = "scan_failed"
        if rescan != "done":
            state = rescan
    run.job.update(state=state, finished=time.time())
    run.save({ident: ("skipped", {}) for ident in run.unfinished})
    return state


def _select(run, function_ids):
    """The requested function ids, or the report's candidates without a current review."""
    if function_ids is None:
        ids = [item["id"] for item in run.report.get("validators", {}).get("functions", [])]
    else:
        ids = list(dict.fromkeys(ident for ident in function_ids if FUNCTION_ID.fullmatch(str(ident))))
    if ids:
        sources = []
        for path, digest in run.report["sources"].items():
            data = source_bytes(run.folder, path, digest)
            if data is not None:
                sources.append((path, data))
        run.functions = describe_functions(sources, ids)
    if function_ids is not None:
        return ids
    saved = (read_validators(run.folder) or {}).get("reviews", {})

    def current(ident):
        record = saved.get(ident, {})
        return record.get("state") == "done" and record.get("digest") == run.functions.get(ident, {}).get("digest")

    return [ident for ident in ids if not current(ident)][:AUTO_LIMIT]


def _review(run, function_ids, socket_path):
    """Review the selected functions one by one. Returns "done", "model_changed" or "stale"."""
    selected = _select(run, function_ids)
    run.job["requested"] = len(selected)
    run.unfinished = list(selected)
    if not run.save({ident: ("queued", {}) for ident in selected}):
        return "stale"
    make = None
    for ident in selected:
        if not run.store.can_prepare_explorer(run.folder.name, run.owner):
            return "stale"
        if ident not in run.functions:
            saved = run.close(ident, "failed", error_code="unknown_function")
        elif not socket_path:
            saved = run.close(ident, "failed", error_code="unavailable")
        else:
            if not run.save({ident: ("running", {})}):
                return "stale"
            make = make or function_bundle_factory(run.folder, run.report)
            state, fields = _one(make, run.functions[ident], socket_path, run.job["provider"], run.job["model"])
            if state == "model_changed":
                return state
            saved = run.close(ident, state, **fields)
        if not saved:
            return "stale"
    return "done"


def _one(make, function, socket_path, provider, model):
    """(record state, record fields) for one function, or ("model_changed", {})."""
    try:
        bundle = make(function)
    except (KeyError, OSError, ValueError, RecursionError):
        return "skipped", {"error_code": "bundle"}
    deadline = time.monotonic() + VALIDATOR_TIMEOUT
    while True:
        try:
            status, payload = request_bundle(socket_path, f"/validator/{provider}", model, bundle,
                                             SOCKET_TIMEOUT, VALIDATOR_MAX_RESPONSE)
        except TimeoutError:
            return "failed", {"error_code": "timeout"}
        except (OSError, HTTPException, ValueError, RecursionError):
            return "failed", {"error_code": "unreachable"}
        if status != 503 or time.monotonic() >= deadline:
            break
        time.sleep(RETRY_DELAY)
    if status == 409:
        return "model_changed", {}
    if status != 200:
        return "failed", {"error_code": ERROR_CODES.get(status, "provider_error")}
    try:
        result = parse_validator_result(bundle, payload)
    except (ValueError, TypeError, KeyError, RecursionError):
        return "failed", {"error_code": "invalid_review"}
    return "done", {"review": result["review"], "model": result["model"], "digest": function["digest"],
                    "rejected": False}


def _rescan(run):
    """Scan again with the usable reviews and install the report. Returns "done", "scan_failed" or "stale"."""
    old = run.report
    sources = {"sources": [{"path": path, "sha256": digest} for path, digest in old["sources"].items()]}
    for _ in range(WRITE_ATTEMPTS):
        saved = run.saved_bytes()
        if not usable_reviews(read_validators(run.folder)) and not old.get("validators", {}).get("applied"):
            return "done"
        with TemporaryDirectory(prefix=".validators-stage-", dir=run.folder) as stage:
            report = write_findings(stage, run.folder, sources, skipped=old.get("skipped_files", 0))
            # A file that is gone now would remove its findings, so the current report stays.
            if report["state"] != "ready" or report["skipped_files"] > old.get("skipped_files", 0):
                return "scan_failed"
            data = (Path(stage) / FINDINGS_NAME).read_bytes()
            if run.install(stage, FINDINGS_NAME, saved):
                run.report_bytes = data
                return "done"
    return "stale"
