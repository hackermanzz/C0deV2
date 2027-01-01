"""Worker job that confirms saved findings dynamically through the host confirmation helper.

For each selected finding of a plugin the worker asks the upload's Claude provider for a spec (validated here). For a
page of a standalone application it builds the spec from the parsed code, without a model. Then it
sends the spec with the retained upload's digest to the helper through the broker. Results are validated
again and installed after every state change through the revision store. Nothing from bundles, specs or
results is logged.
"""

from hashlib import sha256
import json
import logging
import os
import time
import uuid
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote

import rq
from redis import RedisError

from codevisor.analysis.project_type import in_library
from codevisor.analysis.vuln_scan import all_findings
from codevisor.pipeline import finding_evidence as evidence
from codevisor.review.automatic_review import UnixModelConnection
from codevisor.sandbox.confirm_protocol import (LIMITS, ARCHIVE_NAME, AUTO_LIMIT, CONFIRM_MAX_RESPONSE, CONFIRM_NAME, CONFIRM_TIMEOUT,
                              PHP_CHOICES, SANDBOXES_NAME, SHA256, SPEC_ATTEMPTS, SPEC_MAX_RESPONSE, SPEC_TIMEOUT,
                              TRANSCRIPT_FILE_LIMIT, TRANSCRIPT_NAME, UPLOAD_NAME, finding_digest, is_testable,
                              make_result, oracles_for, spec_request, testable_entries, validate_run_request, validate_saved_answer,
                              validate_result, validate_spec, login_steps_problem)
from codevisor.pipeline.explorer_artifacts import FINDINGS_NAME
from codevisor.review.finding_triage import read_triage
from codevisor.review.review_protocol import CLAUDE_CODE_PROVIDERS
from codevisor.pipeline.revision_store import RevisionStore
from codevisor.review.triage_bundle import bundle_factory

CONFIRM_PROVIDERS = CLAUDE_CODE_PROVIDERS
AUTO_VERDICTS = ("likely_true_positive", "needs_human")
PER_FINDING_SECONDS = SPEC_ATTEMPTS * (SPEC_TIMEOUT + CONFIRM_TIMEOUT + 120)
RETRY_DELAY = 3.0
# Studio's button asks the workstation connector to start the sandbox helper; give it time to link up.
HELPER_WAIT = 90.0
HELPER_POLL = 3.0
MAX_UPLOAD_BYTES = 64 * 1024 * 1024
ACTIVE_JOBS = {"queued", "started", "deferred", "scheduled"}
log = logging.getLogger(__name__)


def confirm_job_id(name):
    return "confirm-" + sha256(name.encode("utf-8")).hexdigest()[:40]


def read_confirmation(folder, report_ids=None):
    """Return the saved confirmation document or None. Records for findings no longer in the report are dropped."""
    try:
        path = Path(folder) / CONFIRM_NAME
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


def is_standalone(folder):
    """True when the saved type of this revision is a standalone application."""
    from codevisor.sandbox import site_sandbox  # site_sandbox imports this module
    record = site_sandbox.read_record(folder)
    return record is not None and site_sandbox.effective_type(record) == "standalone"


def select_candidates(report, triage, confirmation, finding_ids=None, standalone=False):
    """Finding ids to confirm. Manual: the requested ids present in the report, in report order.
    Auto: triaged likely_true_positive or needs_human, testable, not yet confirmed; priority desc, id; AUTO_LIMIT.
    A finding in a bundled library folder of a standalone application gets only a manual test."""
    findings = report.get("findings", [])
    if finding_ids is not None:
        wanted = set(finding_ids)
        return [item["id"] for item in findings if item["id"] in wanted]
    triaged = (triage or {}).get("findings", {})
    done = {key for key, value in (confirmation or {}).get("findings", {}).items() if value.get("state") == "done"}
    ranked = sorted(findings, key=lambda item: (-item.get("priority", 0), item["id"]))
    chosen = [item["id"] for item in ranked
              if (triaged.get(item["id"]) or {}).get("state") == "done"
              and ((triaged[item["id"]].get("verdict") or {}).get("verdict")) in AUTO_VERDICTS
              and is_testable(item, standalone) and item["id"] not in done
              and not (standalone and any(in_library(item[part]["path"]) for part in ("source", "sink")))]
    return chosen[:AUTO_LIMIT]


def _broker_call(path, method, route, body, headers, limit, timeout):
    """One request to the broker. Returns (status, payload); payload is None unless status is 200."""
    connection = UnixModelConnection(path, timeout)
    try:
        encoded = None if body is None else json.dumps(body, separators=(",", ":"))
        connection.request(method, route, encoded, {"Content-Type": "application/json", **headers})
        with connection.getresponse() as response:
            status = response.status
            content = response.read(limit + 1)
        if status != 200:
            return status, None
        if len(content) > limit:
            raise ValueError("Response exceeded the supported size")
        return status, json.loads(content)
    finally:
        connection.close()


def helper_connected(socket_path=None):
    socket_path = socket_path or os.getenv("CODEVISOR_CLOUD_SOCKET")
    if not socket_path:
        return False
    try:
        status, payload = _broker_call(socket_path, "GET", "/confirm/status", None, {}, 1024, 5)
    except (OSError, HTTPException, ValueError, RecursionError):
        return False
    return status == 200 and isinstance(payload, dict) and payload.get("connected") is True


class _Run:
    def __init__(self, folder, owner, provider, model, job, trigger):
        self.folder, self.owner = Path(folder), owner
        self.store = RevisionStore(self.folder.parent)
        self.report_bytes = (self.folder / FINDINGS_NAME).read_bytes()
        self.report = json.loads(self.report_bytes)
        self.digest = sha256(self.report_bytes).hexdigest()
        # A validator review rewrites the report without a source change. Results stay with their findings,
        # suppressed ones too.
        self.sources_digest = evidence.source_key(self.report)
        saved = read_confirmation(self.folder, {item["id"] for item in all_findings(self.report)})
        same = saved and (saved.get("report_digest") == self.digest
                          or saved.get("sources_digest") == self.sources_digest)
        self.findings = dict(saved["findings"]) if same else {}
        self.job = {"state": "running", "provider": provider, "model": model, "job": job, "started": time.time(),
                    "finished": None, "requested": 0, "done": 0, "failed": 0, "trigger": trigger}
        self.helper = {"connected": False}
        self.keep = False
        self.php = None
        self.previous_sandbox = {}

    def record_transcript(self, ident, attempt, run_id, model, outcome):
        """Save what this attempt ran (plan, scripts, payloads, requests) for the owner to check."""
        transcript = outcome.get("transcript")
        if isinstance(transcript, dict) and outcome.get("schema"):
            # The database that the result applies to stays with what the attempt used.
            transcript = {**transcript, "schema": outcome["schema"]}
        entry = {"attempt": attempt, "run_id": run_id, "model": model, "result": outcome["result"],
                 "reason": outcome["reason"], "detail": str(outcome.get("rejection") or outcome.get("detail") or "")[:500],
                 "evidence_path": outcome.get("evidence_path"),
                 "transcript": transcript if isinstance(transcript, dict) else None}

        def build(path):
            found = read_transcripts(path.parent)
            previous = found.get(ident) if isinstance(found.get(ident), dict) else {}
            attempts = [item for item in previous.get("attempts", []) if isinstance(item, dict)] \
                if attempt > 1 else []
            found[ident] = {"updated": time.time(), "attempts": [*attempts, entry][-SPEC_ATTEMPTS:]}
            document = {"schema": 1, "findings": found}
            data = json.dumps(document, separators=(",", ":")).encode("utf-8")
            # Oldest findings' transcripts go first when the file grows too large.
            for oldest in sorted((key for key in found if key != ident), key=lambda key: found[key].get("updated", 0)):
                if len(data) <= TRANSCRIPT_FILE_LIMIT:
                    break
                del found[oldest]
                data = json.dumps(document, separators=(",", ":")).encode("utf-8")
            return data if len(data) <= TRANSCRIPT_FILE_LIMIT else None

        try:
            self.store.update_private_artifact(self.folder.name, self.owner, TRANSCRIPT_NAME, build)
        except (OSError, ValueError, PermissionError) as error:
            log.warning("Could not save the test transcript (%s)", type(error).__name__)

    def persist(self):
        document = {"schema": 1, "report_digest": self.digest, "sources_digest": self.sources_digest,
                    "job": self.job, "helper": self.helper, "findings": self.findings}
        with TemporaryDirectory(prefix=".confirm-stage-", dir=self.folder) as stage:
            (Path(stage) / CONFIRM_NAME).write_text(json.dumps(document, separators=(",", ":")), encoding="utf-8")
            return self.store.install_explorer_artifacts(
                self.folder.name, self.owner, Path(stage), (CONFIRM_NAME,),
                expected_artifacts={FINDINGS_NAME: self.report_bytes})

    def save(self):
        """False when the revision, its owner or the findings report changed under the job."""
        try:
            return self.persist()
        except PermissionError:
            return False
        except (OSError, ValueError) as error:
            log.warning("Could not save confirmation progress (%s)", type(error).__name__)
            return False

    def mark(self, ident, state, **fields):
        self.findings[ident] = {"state": state, "result": None, "reason": None, "detail": "", "attempts": 0,
                                "rejections": [], "spec": None, "environment": None, "observations": [],
                                "evidence_path": None, "run_id": None, "duration_ms": None,
                                "sandbox": None, "schema": None, "access": None,
                                "model": self.job["model"], "updated": time.time(), **fields}

    def finish(self, ident, result, reason, detail="", **fields):
        state = "failed" if result == "harness_error" or reason in ("spec_rejected", "provider_unavailable") \
            else "done"
        self.mark(ident, state, result=result, reason=reason, detail=detail[:500], **fields)
        self.job["failed" if state == "failed" else "done"] += 1


def confirm_findings(folder, owner, provider, model, finding_ids=None, trigger="auto", socket_path=None, php=None):
    """Confirm selected findings one by one. Returns the final job state.

    `php` is the operator's PHP version for a single finding started from Studio; it overrides the spec's.
    """
    folder = Path(folder)
    standalone = is_standalone(folder)
    if provider not in CONFIRM_PROVIDERS and not standalone:
        return "unsupported"
    socket_path = socket_path or os.getenv("CODEVISOR_CLOUD_SOCKET")
    if not RevisionStore(folder.parent).can_prepare_explorer(folder.name, owner):
        return "stale"
    try:
        current = rq.get_current_job()
        run = _Run(folder, owner, provider, model, current.id if current else confirm_job_id(folder.name), trigger)
        triage = read_triage(folder, {item["id"] for item in run.report.get("findings", [])})
    except (OSError, ValueError, KeyError):
        return "stale"
    selected = select_candidates(run.report, triage, {"findings": run.findings}, finding_ids, standalone)
    if not selected:
        return "done"
    run.job["requested"] = len(selected)
    run.keep = trigger == "manual" and finding_ids is not None and len(selected) == 1
    run.php = php if run.keep and php in PHP_CHOICES else None
    closed = read_closed_sandboxes(folder)
    for ident in selected:
        sandbox = (run.findings.get(ident) or {}).get("sandbox")
        if isinstance(sandbox, dict) and sandbox.get("state") == "open" and sandbox.get("run_id") not in closed:
            run.previous_sandbox[ident] = sandbox["run_id"]
    for ident in selected:
        run.mark(ident, "queued")
    final = _execute(run, selected, socket_path, provider, model, standalone)
    run.job.update(state=final, finished=time.time())
    for ident in selected:
        if run.findings[ident]["state"] in {"queued", "running"}:
            run.findings[ident]["state"] = "skipped"
    run.save()
    return final


def _wait_for_helper(socket_path, seconds):
    deadline = time.monotonic() + seconds
    while True:
        if helper_connected(socket_path):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(min(HELPER_POLL, max(0.0, deadline - time.monotonic())))


def _execute(run, selected, socket_path, provider, model, standalone):
    if not socket_path:
        for ident in selected:
            run.finish(ident, "harness_error", "helper_unavailable", "The review broker is not reachable.")
        return "done" if run.save() else "stale"
    run.helper = {"connected": helper_connected(socket_path)}
    if not run.save():
        return "stale"
    make = pages = None
    waited = False
    for index, ident in enumerate(selected):
        if not run.store.can_prepare_explorer(run.folder.name, run.owner):
            return "stale"
        finding = next(item for item in run.report["findings"] if item["id"] == ident)
        reason = _local_reason(finding, standalone)
        if reason is not None:
            run.finish(ident, "not_testable", reason[0], reason[1])
            if not run.save():
                return "stale"
            continue
        upload = _upload_record(run.folder)
        if isinstance(upload, str):
            run.finish(ident, "not_testable", "digest_mismatch", upload)
            if not run.save():
                return "stale"
            continue
        run.helper = {"connected": helper_connected(socket_path)}
        if not run.helper["connected"] and not waited:
            # Studio may have just asked the connector to start the helper: give it one chance to link.
            waited = True
            run.helper = {"connected": _wait_for_helper(socket_path, HELPER_WAIT)}
        if not run.helper["connected"]:
            for rest in selected[index:]:
                other = next(item for item in run.report["findings"] if item["id"] == rest)
                local = _local_reason(other, standalone)
                if local:
                    run.finish(rest, "not_testable", *local)
                else:
                    run.finish(rest, "harness_error", "helper_unavailable",
                               "No confirmation helper is connected on the workstation.")
            return "done" if run.save() else "stale"
        run.mark(ident, "running")
        if not run.save():
            return "stale"
        if standalone:
            pages = pages or _page_tests(run, upload)
            _one_page(run, pages, finding, upload, socket_path)
            if not run.save():
                return "stale"
            continue
        if make is None:
            try:
                make = bundle_factory(run.folder, run.report)
            except (OSError, ValueError, RecursionError) as error:
                log.warning("Could not prepare confirmation bundles (%s)", type(error).__name__)
                make = False
        if _one(run, make, finding, upload, socket_path, provider, model) == "model_changed":
            run.mark(ident, "skipped")
            return "model_changed"
        if not run.save():
            return "stale"
    return "done"


def _local_reason(finding, standalone=False):
    if "stored" in finding:
        return "no_oracle", "The dynamic test for stored cross-site scripting is not built yet."
    if not testable_entries(finding, standalone):
        return "no_template", "No reachable entry of this finding has a test template."
    if not oracles_for(finding, standalone):
        return "no_oracle", "No oracle exists for this class of finding."
    return None


def _upload_record(folder):
    """The retained upload's {"file", "sha256"} when it still matches the intake record, else a reason."""
    try:
        record_path = folder / UPLOAD_NAME
        if record_path.is_symlink():
            raise ValueError
        record = json.loads(record_path.read_bytes())
        if not isinstance(record, dict) or record.get("schema") != 1 \
                or not ARCHIVE_NAME.fullmatch(str(record.get("file"))) \
                or not SHA256.fullmatch(str(record.get("sha256"))):
            raise ValueError
        path = folder / record["file"]
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_UPLOAD_BYTES:
            raise ValueError
        digest = sha256()
        with path.open("rb") as handle:
            while block := handle.read(1 << 20):
                digest.update(block)
    except (OSError, ValueError, TypeError):
        return "The retained upload record is missing or unreadable."
    if digest.hexdigest() != record["sha256"]:
        return "The retained upload no longer matches its intake digest."
    return {"file": record["file"], "sha256": record["sha256"]}


def _page_tests(run, upload):
    """What the page tests of one application share: {"plan", "requests", "check"}, or {"reason"} when it cannot start."""
    from codevisor.analysis.page_request import PageRequests
    from codevisor.pipeline.explorer_artifacts import source_bytes
    from codevisor.sandbox import site_sandbox
    record = site_sandbox.read_record(run.folder)
    plan, problems = site_sandbox.site_plan(record, run.php)
    if problems:
        return {"reason": ("site_not_ready", " ".join(problems))}
    steps, note = _login_steps(record, plan)
    # The same files, under the same paths, as in the scan that made the findings.
    sources = {path: source_bytes(run.folder, path, digest) for path, digest in run.report["sources"].items()}
    return {"plan": plan, "requests": PageRequests(sources, login_steps=steps), "note": note,
            "check": site_sandbox.schema_statements((run.folder / upload["file"]).read_bytes(), upload["file"], plan)}


def _login_steps(record, plan):
    """(the owner's login steps with the application's URL folder or None, "" or why the steps are not used).

    The owner enters pages relative to the start page; the sandbox needs them from the top of its address.
    """
    from codevisor.sandbox import site_sandbox
    steps = site_sandbox.saved_login(record)
    if not steps or not plan["url_path"]:
        return steps, ""
    folder = quote(plan["url_path"], safe="/") + "/"
    steps = [step if step["path"].startswith(folder) else {**step, "path": folder + step["path"]} for step in steps]
    problem = login_steps_problem(steps)
    return (None, "Your login steps were not used. %s" % problem) if problem else (steps, "")


def _archive_path(path):
    """The path in the upload of a scanned file. The scan reads a ZIP from the folder `source`."""
    return path.removeprefix("source/")


def _one_page(run, pages, finding, upload, socket_path):
    """Test one finding in a page of a standalone application. The request comes from the finding and the code."""
    from codevisor.sandbox.confirm_standalone import site_target

    def served(path):
        target = site_target(_archive_path(path), pages["plan"]) or ""
        return target[len("html/"):] if target.startswith("html/") else None

    def url_for(path):
        return served(path) or pages["requests"].routed_url(path, served)

    ident, started, spec = finding["id"], time.monotonic(), None
    _end_previous(run, ident, socket_path)
    reason = pages.get("reason")
    if reason is None:
        page, spec, reason = pages["requests"].build(finding, url_for)
    if reason is None:
        if served(page["path"]) is None:
            page["route"] = url_for(page["path"])
        page["path"] = _archive_path(page["path"])
        request = {"run_id": uuid.uuid4().hex, "revision": run.folder.name, "archive": upload["file"],
                   "archive_sha256": upload["sha256"], "finding": finding_digest(finding, page), "spec": spec,
                   "app": pages["plan"], **({"keep": True} if run.keep else {})}
        if pages["check"] is not None:
            # The sandbox tests the supplied database first. It uses these only when the finding needs something else.
            request["schema_check"] = {**pages["check"], "repair": False}
        problem = validate_run_request(request)
        if problem is not None:
            reason = ("no_request", "The test request is not valid: %s" % problem)
    note = pages.get("note")
    if reason is not None:
        if note and reason[0] == "login_unknown":
            reason = (reason[0], "%s %s" % (note, reason[1]))
        run.finish(ident, "not_testable", *reason, spec=spec, model="", duration_ms=_elapsed(started))
        return
    outcome = _run(socket_path, request)
    if note and spec["login"]:
        outcome["detail"] = "%s %s" % (note, outcome["detail"])
    run.record_transcript(ident, 1, request["run_id"], "", outcome)
    _finish(run, ident, request, outcome, started, attempts=1, model="")


def _end_previous(run, ident, socket_path):
    """A new test replaces this finding's record, and with it the only link to the earlier open sandbox."""
    previous = run.previous_sandbox.pop(ident, None)
    if previous and close_sandbox(socket_path, previous) == "closed":
        try:
            mark_sandbox_closed(run.store, run.folder.name, run.owner, previous)
        except (OSError, ValueError, PermissionError):
            pass


def _finish(run, ident, request, outcome, started, **fields):
    """Save the result of the test that `request` started."""
    sandbox = outcome.get("sandbox")
    if isinstance(sandbox, dict) and sandbox.get("state") == "open":
        sandbox = {**sandbox, "run_id": request["run_id"]}
    run.finish(ident, outcome["result"], outcome["reason"], outcome["detail"], spec=request["spec"],
               environment=outcome["environment"], observations=outcome["observations"],
               evidence_path=outcome["evidence_path"], run_id=request["run_id"], sandbox=sandbox,
               schema=outcome.get("schema"), access=outcome.get("access"),
               duration_ms=outcome["duration_ms"] if outcome["duration_ms"] is not None else _elapsed(started),
               **fields)


def _one(run, make, finding, upload, socket_path, provider, model):
    ident = finding["id"]
    started = time.monotonic()
    if not make:
        run.finish(ident, "harness_error", "invalid_response", "The finding's source bundle could not be built.")
        return "failed"
    try:
        bundle = make(ident)
    except (KeyError, OSError, ValueError, RecursionError):
        run.finish(ident, "harness_error", "invalid_response", "The finding's source bundle could not be built.")
        return "failed"
    digest = finding_digest(finding)
    _end_previous(run, ident, socket_path)
    rejections, spec, spec_model = [], None, None
    for attempt in range(1, SPEC_ATTEMPTS + 1):
        status, payload = _call(socket_path, "POST", f"/spec/{provider}",
                                {"request": spec_request(finding, bundle, rejections)},
                                {"X-Codevisor-Model": model}, SPEC_MAX_RESPONSE, SPEC_TIMEOUT + 60, busy_wait=SPEC_TIMEOUT)
        if status == 409:
            return "model_changed"
        if status == 503:
            run.finish(ident, "harness_error", "busy", "Claude was busy with another request; run the test again.",
                       attempts=attempt, rejections=rejections, duration_ms=_elapsed(started))
            return "failed"
        if status != 200 or not isinstance(payload, dict):
            run.finish(ident, "not_testable", "provider_unavailable",
                       "The selected Claude helper could not write a spec.",
                       attempts=attempt, rejections=rejections, duration_ms=_elapsed(started))
            return "failed"
        spec, spec_model = payload.get("spec"), payload.get("model") if isinstance(payload.get("model"), str) else model
        problem = payload.get("rejection") if spec is None else validate_spec(spec, digest)
        if problem is None and not isinstance(spec, dict):
            problem = "The spec must be a JSON object."
        if problem is None:
            request = {"run_id": uuid.uuid4().hex, "revision": run.folder.name, "archive": upload["file"],
                       "archive_sha256": upload["sha256"], "finding": digest, "spec": spec}
            if run.keep:
                # The owner pressed Run dynamic test on this one finding: keep the sandbox open until End.
                request["keep"] = True
            if run.php:
                request["php"] = run.php
            problem = validate_run_request(request)
        if problem is not None:
            rejections.append(str(problem)[:200] if isinstance(problem, str) else "The spec was rejected.")
            # Nothing ran, but the owner can still see what Claude proposed and why it was refused.
            written = payload.get("spec")
            shown = written if len(json.dumps(written, default=str)) <= 64 * 1024 else "(too large to keep)"
            run.record_transcript(ident, attempt, None, spec_model, {
                "result": "not_testable", "reason": "spec_rejected", "rejection": rejections[-1],
                "transcript": {"spec": shown}})
            spec = None
            continue
        outcome = _run(socket_path, request)
        retry = (outcome["result"], outcome["reason"]) in {("not_testable", "spec_rejected"),
                                                           ("not_reproduced", "compare_silent")}
        # A fatal error may be the PHP version's: let Claude choose another one, unless the operator chose it.
        retry = retry or (outcome["reason"] == "plugin_crashed" and not run.php)
        run.record_transcript(ident, attempt, request["run_id"], spec_model, outcome)
        if retry and attempt < SPEC_ATTEMPTS:
            if (outcome.get("sandbox") or {}).get("state") == "open":
                # A retried attempt's kept sandbox is not the one the owner will look at: end it at once.
                close_sandbox(socket_path, request["run_id"])
            feedback = outcome["detail"] or "The helper rejected the spec."
            if outcome["reason"] == "plugin_crashed":
                feedback = "On PHP %s: %s" % ((outcome.get("environment") or {}).get("php") or "?", feedback)
            rejections.append(feedback[:LIMITS["reason"]])
            continue
        _finish(run, ident, request, outcome, started, attempts=attempt, rejections=rejections, model=spec_model)
        return "done"
    run.finish(ident, "not_testable", "spec_rejected", rejections[-1] if rejections else "",
               attempts=SPEC_ATTEMPTS, rejections=rejections, model=spec_model,
               duration_ms=_elapsed(started))
    return "failed"


def _elapsed(started):
    return int((time.monotonic() - started) * 1000)


def _call(socket_path, method, route, body, headers, limit, timeout, busy_wait=0):
    """Broker request; a busy (503) broker is retried for up to busy_wait seconds, the time its holder may take.

    Transport failures return status 0 (timeout: -1).
    """
    deadline = time.monotonic() + busy_wait
    while True:
        try:
            status, payload = _broker_call(socket_path, method, route, body, headers, limit, timeout)
        except TimeoutError:
            return -1, None
        except (OSError, HTTPException, ValueError, RecursionError):
            return 0, None
        if status != 503 or time.monotonic() >= deadline:
            return status, payload
        time.sleep(RETRY_DELAY)


def _failure(result, reason, detail):
    return {"result": result, "reason": reason, "detail": detail, "environment": None, "observations": [],
            "evidence_path": None, "duration_ms": None, "transcript": None, "sandbox": None,
            "schema": None, "access": None}


def _run(socket_path, request):
    status, payload = _call(socket_path, "POST", "/confirm/run", request, {}, CONFIRM_MAX_RESPONSE,
                            CONFIRM_TIMEOUT + 60, busy_wait=CONFIRM_TIMEOUT)
    if status == 200:
        try:
            return make_result_dict(validate_result(payload, request["run_id"]))
        except (ValueError, TypeError, KeyError, RecursionError):
            return _failure("harness_error", "invalid_response", "The helper returned an invalid result.")
    if status == -1:
        return _failure("harness_error", "timeout", "The confirmation run did not finish in time.")
    if status == 404 or status == 0:
        return _failure("harness_error", "helper_unavailable", "The confirmation helper is not connected.")
    if status == 503:
        return _failure("harness_error", "busy", "The confirmation helper is busy with another run.")
    if status == 400:
        return _failure("harness_error", "invalid_response", "The confirmation request was refused.")
    return _failure("harness_error", "sandbox_failed", "The confirmation helper failed.")


def make_result_dict(result):
    value = {key: result[key] for key in ("result", "reason", "detail", "environment", "observations",
                                           "evidence_path", "duration_ms")}
    value["transcript"] = result.get("transcript")
    value["sandbox"] = result.get("sandbox")
    value["schema"] = result.get("schema")
    value["access"] = result.get("access")
    return value


def close_sandbox(socket_path, run_id):
    """Ask the workstation helper to remove a kept sandbox: "closed", "busy", "unavailable" or "failed"."""
    if not socket_path:
        return "unavailable"
    status, payload = _call(socket_path, "POST", "/confirm/close", {"run_id": run_id}, {}, 1024, 240)
    if status == 200 and isinstance(payload, dict) and payload.get("closed") is True:
        return "closed"
    if status == 503:
        return "busy"
    if status in (0, 404):
        return "unavailable"
    return "failed"


def sandbox_running(socket_path, run_id):
    """Whether a kept sandbox's containers run: True or False, or None when that is not known."""
    if not socket_path:
        return None
    status, payload = _call(socket_path, "POST", "/confirm/state", {"run_id": run_id}, {}, 1024, 10)
    running = payload.get("running") if status == 200 and isinstance(payload, dict) else None
    return running if isinstance(running, bool) else None


def save_database(socket_path, run_id, revision, database):
    """Ask the sandbox service to keep the database of an open application.

    Returns {"saved": {"sha256", "bytes"} or None, "detail"}, or "busy", "unavailable" or "failed"."""
    if not socket_path:
        return "unavailable"
    status, payload = _call(socket_path, "POST", "/confirm/save-database",
                            {"run_id": run_id, "revision": revision, "database": database}, {}, 4096, 80)
    if status in (0, 404):
        return "unavailable"
    if status == 503:
        return "busy"
    try:
        return validate_saved_answer(payload) if status == 200 else "failed"
    except ValueError:
        return "failed"


def read_query_log(socket_path, run_id, search):
    """A kept sandbox's query log through the broker: ("ok", {"log", "matched", "shown"}), ("missing", None),
    ("unavailable", None) or ("failed", None)."""
    if not socket_path:
        return "unavailable", None
    status, payload = _call(socket_path, "POST", "/confirm/query-log", {"run_id": run_id, "search": search}, {},
                            CONFIRM_MAX_RESPONSE, 120)
    if status in (0, 404):
        return "unavailable", None
    if status != 200 or not isinstance(payload, dict) or not isinstance(payload.get("log"), str):
        return "failed", None
    if payload.get("found") is not True:
        return "missing", None
    return "ok", payload


def read_transcripts(folder):
    """{finding id: {"run_id", "attempts": [...]}} or {}."""
    try:
        path = Path(folder) / TRANSCRIPT_NAME
        if path.is_symlink():
            return {}
        document = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return {}
    if not isinstance(document, dict) or document.get("schema") != 1 or not isinstance(document.get("findings"), dict):
        return {}
    return document["findings"]


def read_closed_sandboxes(folder):
    """Run ids whose kept sandbox the owner ended."""
    try:
        path = Path(folder) / SANDBOXES_NAME
        if path.is_symlink():
            return set()
        document = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return set()
    closed = document.get("closed") if isinstance(document, dict) else None
    return {item for item in closed if isinstance(item, str)} if isinstance(closed, list) else set()


def mark_sandbox_closed(store, name, owner, run_id):
    def build(path):
        closed = read_closed_sandboxes(path.parent)
        if run_id in closed:
            return None
        ordered = sorted(closed | {run_id})[-500:]
        return json.dumps({"schema": 1, "closed": ordered}, separators=(",", ":")).encode("utf-8")
    store.update_private_artifact(name, owner, SANDBOXES_NAME, build)


def confirmation_active(connection, name):
    try:
        return rq.job.Job.fetch(confirm_job_id(name), connection=connection).get_status() in ACTIVE_JOBS
    except rq.exceptions.NoSuchJobError:
        return False


def enqueue_confirmation(folder, owner, provider, model, *, connection=None, queue=None, finding_ids=None,
                         trigger="auto", php=None):
    """Queue one confirmation job on the low queue. False when one is active, nothing qualifies or on error."""
    folder = Path(folder)
    standalone = is_standalone(folder)
    if provider not in CONFIRM_PROVIDERS and not standalone:
        return False
    parent = rq.get_current_job()
    connection = connection or (parent.connection if parent else None)
    if connection is None and queue is None:
        return False
    queue = queue or rq.Queue("low", connection=connection)
    try:
        report = json.loads((folder / FINDINGS_NAME).read_bytes())
        ids = {item["id"] for item in report.get("findings", [])}
        selected = select_candidates(report, read_triage(folder, ids), read_confirmation(folder, ids),
                                     finding_ids, standalone)
        if not selected or confirmation_active(queue.connection, folder.name):
            return False
        queue.enqueue_call(
            confirm_findings, args=(str(folder), owner, provider, model, finding_ids, trigger),
            kwargs={"php": php} if php else None,
            job_id=confirm_job_id(folder.name), timeout=len(selected) * PER_FINDING_SECONDS + 300,
            result_ttl=86400, failure_ttl=86400)
    except (RedisError, OSError, ValueError, KeyError):
        log.warning("Could not confirm confirmation enqueue")
        return False
    return True
