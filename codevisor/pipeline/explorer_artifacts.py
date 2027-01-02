"""Publish the indexed views of saved instruction and review evidence."""

from collections import defaultdict
from hashlib import sha256
import json
import logging
import time
from pathlib import Path
from tempfile import TemporaryDirectory

import rq
from redis import RedisError

from codevisor.review.automatic_review import apply_automatic_review
from codevisor.analysis.control_flow import build_control_flow
from codevisor.analysis.cross_file_flow import LIMITATIONS as CROSS_FILE_LIMITATIONS, build_cross_file_leads
from codevisor.analysis.explorer_index import INDEX_NAME, build_explorer_index, open_explorer_index
from codevisor.analysis.input_inventory import GLOBALS, build_input_inventory, source_bytes
from codevisor.analysis.php_symbols import inspect_source
from codevisor.analysis.review_assistance import build_candidates, build_model_packet, request_reference_locations
from codevisor.analysis.review_model import build_review_model
from codevisor.pipeline.revision_store import RevisionError, RevisionStore
from codevisor.analysis.variable_references import ReferenceBuilder
from codevisor.analysis.vuln_scan import count_findings, package_note, run_scan
from codevisor.review.validator_protocol import read_validators, usable_reviews


LEADS_NAME = ".review-leads.json"
FINDINGS_NAME = ".findings.json"
REVIEW_VERSION = 9


def stage_model_review(folder, provider, model, revision_id):
    """Record the requested review before making compact static evidence visible."""
    path = folder / LEADS_NAME
    report = json.loads(path.read_bytes())
    waiting = bool(report["items"] or report["inputs"]["items"] or report["inputs"].get("controls", {}).get("items"))
    job = "model-" + revision_id
    report["model"] = {**report["model"], "provider": provider, "model_id": model,
                       "state": "pending" if waiting else "no_evidence"}
    if waiting:
        report["model"].update(job=job, created=time.time())
    raw = json.dumps(report, separators=(",", ":")).encode()
    path.write_bytes(raw)
    return (job, sha256(raw).hexdigest()) if waiting else None


def enqueue_model_review(folder, owner, ticket):
    job, digest = ticket
    parent = rq.get_current_job()
    if parent is None:
        return finish_model_review(str(folder), owner, digest)
    try:
        rq.Queue("low", connection=parent.connection).enqueue_call(
            finish_model_review, args=(str(folder), owner, digest), job_id=job,
            timeout=180, result_ttl=86400, failure_ttl=86400)
    except RedisError:
        # The static revision is published. The web reader detects a missing job.
        logging.getLogger(__name__).warning("Could not confirm background model review enqueue")


def finish_model_review(folder, owner, digest):
    folder = Path(folder)
    store = RevisionStore(folder.parent)
    if not store.can_prepare_explorer(folder.name, owner):
        return
    raw = (folder / LEADS_NAME).read_bytes()
    if sha256(raw).hexdigest() != digest:
        return
    report = json.loads(raw)
    ticket = report["model"]
    if ticket["state"] != "pending":
        return
    model = ticket.get("model_id")
    result = apply_automatic_review(report["items"], report["inputs"]["items"], folder,
                                    ticket["provider"], expected_model=model,
                                    controls=report["inputs"].get("controls", {}).get("items", []))
    report["model"] = {**result, "model_id": model}
    if not store.can_prepare_explorer(folder.name, owner):
        return
    with TemporaryDirectory(prefix=".model-stage-", dir=folder) as stage:
        (Path(stage) / LEADS_NAME).write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")
        store.install_explorer_artifacts(folder.name, owner, Path(stage), (LEADS_NAME,), expected_report=raw)


def _scope_packets(instructions, review, leads):
    calls = defaultdict(list)
    for call in instructions["calls"]:
        calls[call["caller_key"]].append(call)
    sources = {entry["path"]: entry for entry in instructions["sources"]}
    by_id = {scope["id"]: scope for scope in review["scopes"]}
    refs = defaultdict(list)
    for item in leads["items"]:
        if not item.get("cross_file"):
            refs[item["scope_id"]].append(item)
    for scope in instructions["scopes"]:
        path = scope["path"]
        scope_model = {
            **instructions, "sources": [sources[path]], "scopes": [scope],
            "calls": calls[scope["key"]], "diagnostics": [],
        }
        scope_review = {**review, "scopes": [by_id[scope["id"]]], "calls": scope_model["calls"], "diagnostics": []}
        yield scope["id"], build_model_packet(scope_model, scope_review, scope["id"],
                                               candidate_refs=refs[scope["id"]])


def _saved_argument_shapes(folder, instructions):
    """Recover new syntax details for pre-upgrade revisions from original bytes."""
    folder = Path(folder).resolve()
    expected = {item["path"]: item["sha256"] for item in instructions["sources"]}
    cache = {}

    def arity(scope, call):
        path = scope["path"]
        if path not in cache:
            cache[path] = {}
            try:
                source_path = (folder / path).resolve(strict=True)
                if not source_path.is_relative_to(folder):
                    return None
                source = source_path.read_bytes()
            except (OSError, RuntimeError, ValueError):
                return None
            if sha256(source).hexdigest() == expected.get(path):
                symbols = inspect_source(source)
                if symbols.valid_ast:
                    cache[path] = {item.span["start_byte"]: item.positional_arity for item in symbols.calls}
        return cache[path].get(call["span"]["start_byte"])

    return arity


def write_review_leads(folder, source_folder, instructions, control_flow, review, review_provider="local",
                       expected_model=None):
    source_arity = _saved_argument_shapes(source_folder, instructions)
    cross_file, truncated, coverage = build_cross_file_leads(instructions, control_flow, review, source_arity)
    leads = build_candidates(instructions, review)
    leads["items"] = cross_file + leads["items"]
    leads["truncated"] |= truncated
    leads["review_version"] = REVIEW_VERSION
    locations = request_reference_locations(instructions)
    references = {name: len(lines) for name, lines in sorted(locations.items())}
    leads["coverage"] = {**coverage, "request_references": references}
    leads["limitations"] = [*CROSS_FILE_LIMITATIONS, *leads["limitations"]]
    if truncated:
        leads["limitations"].append("Cross-file results reached a work, path, or output limit.")
    references = ReferenceBuilder(instructions)
    leads["inputs"] = build_input_inventory(source_folder, instructions["sources"], references)
    global_names = {category: name.decode("ascii") for name, category in GLOBALS.items() if name != b"$_ENV"}
    global_names["headers"] = "$_SERVER"
    for entry in leads["inputs"]["items"]:
        if entry["rule"] in {"request_global", "server_header"} and entry["category"] in global_names:
            name = global_names[entry["category"]]
            position = (entry["path"], entry["span"]["start_line"])
            entry["compiled_read"] = {"name": name, "matched": position in locations.get(name, ())}
    leads["model"] = apply_automatic_review(
        leads["items"], leads["inputs"]["items"], source_folder, review_provider, expected_model=expected_model,
        controls=leads["inputs"]["controls"]["items"],
    )
    if expected_model:
        leads["model"]["model_id"] = expected_model
    with (Path(folder) / LEADS_NAME).open("w", encoding="utf-8") as stream:
        json.dump(leads, stream, separators=(",", ":"))
    return leads, references


def _upload_limitations(source_folder):
    """Say which files the upload left out, from the revision's analysis.json."""
    try:
        with (Path(source_folder) / "analysis.json").open(encoding="utf-8") as stream:
            manifest = json.load(stream)
    except (OSError, ValueError):
        return []
    notes = [package_note(folder) for folder in manifest.get("packages", ())]
    total = manifest.get("compile_skipped_total", 0)
    if not total:
        return notes
    names = ", ".join(entry["path"] for entry in manifest["compile_skipped"][:3])
    return [*notes, f"{total} PHP file(s) could not be compiled by PHP 8.2 and were left out of the analysis: {names}"
            + (", ..." if total > 3 else "")]


def write_findings(folder, source_folder, instructions, skipped=0):
    """Scan the digest-verified sources with the saved validator reviews of the revision.

    ``skipped`` counts files that an earlier pass already left out. A failure is recorded and never fails
    the revision.
    """
    from codevisor.sandbox.site_sandbox import declared_tables  # it imports this module through finding_confirm
    sources, digests = [], {}
    try:
        for entry in instructions["sources"]:
            data = source_bytes(source_folder, entry["path"], entry["sha256"])
            if data is None:
                skipped += 1
                continue
            sources.append((entry["path"], data))
            digests[entry["path"]] = entry["sha256"]
        report = run_scan(sources, reviews=usable_reviews(read_validators(source_folder)),
                          tables=declared_tables(source_folder))
        report.update(state="ready", sources=digests, skipped_files=skipped)
        if skipped:
            note = f"{skipped} source file(s) were missing or did not match their saved digest."
            report["limitations"].append(note)
            report["notices"].append(note)
    except Exception as exc:  # noqa: BLE001 - a scan problem must not fail the upload
        logging.getLogger(__name__).warning("Vulnerability scan failed: %s", type(exc).__name__)
        report = {"schema": 1, "state": "failed", "engines": {}, "findings": [], "coverage": {},
                  "entry_summary": {}, "counts": count_findings([]), "diagnostics": [],
                  "limitations": ["The vulnerability scan failed for this revision. Run review for this revision to retry."],
                  "notices": [], "truncated": False, "elapsed_ms": 0, "sources": {}, "skipped_files": skipped}
    left_out = _upload_limitations(source_folder)
    report["limitations"].extend(left_out)
    report["notices"] = list(dict.fromkeys([*report["notices"], *left_out]))
    with (Path(folder) / FINDINGS_NAME).open("w", encoding="utf-8") as stream:
        json.dump(report, stream, separators=(",", ":"))
    return report


def write_explorer_artifacts(folder, instructions, control_flow, review, review_provider="local"):
    folder = Path(folder)
    leads, references = write_review_leads(folder, folder, instructions, control_flow, review, review_provider)
    write_findings(folder, folder, instructions)
    build_explorer_index(folder, instructions, packets=_scope_packets(instructions, review, leads),
                         flow=control_flow, references=references)


def prepare_explorer(folder, owner, refresh_review=False):
    """Worker entry point for an already published revision."""
    folder = Path(folder)
    store = RevisionStore(folder.parent)
    if not store.can_prepare_explorer(folder.name, owner):
        return
    with open_explorer_index(folder) as index:
        needs_index = index is None
    if not needs_index and not refresh_review:
        return

    def read_model(name):
        try:
            with (folder / name).open(encoding="utf-8") as stream:
                model = json.load(stream)
        except (OSError, ValueError) as exc:
            raise RevisionError("Saved evidence for the explorer is unavailable.") from exc
        if not isinstance(model, dict) or model.get("schema") != 1:
            raise RevisionError("Saved evidence for the explorer is unavailable.")
        return model

    with TemporaryDirectory(prefix=".explorer-stage-", dir=folder) as stage:
        instructions = read_model("instructions.json")
        control_flow = build_control_flow(instructions)
        review = build_review_model(instructions, control_flow)
        try:
            saved = read_model(LEADS_NAME) if (folder / LEADS_NAME).is_file() else {}
        except RevisionError:
            saved = {}
        provider = saved.get("model", {}).get("provider", "local")
        leads, references = write_review_leads(stage, folder, instructions, control_flow, review, provider,
                                               saved.get("model", {}).get("model_id"))
        build_explorer_index(stage, instructions, packets=_scope_packets(instructions, review, leads),
                             flow=control_flow, references=references)
        write_findings(stage, folder, instructions)
        store.install_explorer_artifacts(folder.name, owner, Path(stage), (LEADS_NAME, INDEX_NAME, FINDINGS_NAME))
