"""One entry point for the vulnerability scan: taint findings, entry points, authorization and SARIF.

Pure static analysis over ``(path, bytes)`` pairs. Nothing is executed and no
source text is copied into the report beyond the labels the engines produce.
"""

import re
import time
from collections import Counter
from urllib.parse import quote

from codevisor.analysis.content_exposure import LIMITATIONS as CONTENT_LIMITATIONS, content_findings
from codevisor.analysis.entry_points import (_project_for, annotate_findings, authorization_findings,
                                             discover_entry_points, session_check_findings, open_check_findings)
from codevisor.analysis.page_conditions import php8_open_checks
from codevisor.analysis.sql_statements import statement_reader
from codevisor.analysis.stored_values import Database
from codevisor.analysis.taint_engine import scan_project
from codevisor.analysis.vuln_rules import CLASS_INFO, LIMITATIONS, STORED_LIMITATIONS

# PHP code that can do something for a request. A large file with none of it holds data, for example a font table.
ACTIVE_CODE = re.compile(rb"\$_|\b(?:function|fn|echo|print|include|require|eval|class)\b|<\?=", re.I)
DATA_FILE_BYTES = 50_000
SCHEMA = 1
TOOL_VERSION = "1"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SEVERITIES = ("high", "medium", "low")
CONFIDENCES = ("high", "medium", "low")
EXPOSURES = ("unauthenticated", "authenticated", "possibly_unauthenticated", "possibly_authenticated", "unknown")
LEVELS = {"high": "error", "medium": "warning", "low": "note"}
STORED_XSS_RULE = "php.xss.stored"
STORED_XSS_LABEL = "Stored cross-site scripting"
CLASS_LABELS = {**{name: info["title"] for name, info in CLASS_INFO.items()},
                "missing_authorization": "Missing authorization", "csrf": "Missing CSRF protection",
                "protected_content_exposure": "Protected content exposure"}
FINDING_TYPES = (*CLASS_LABELS.values(), STORED_XSS_LABEL)
MAX_DIAGNOSTICS = 300


def package_folders(paths):
    """The folders of Composer packages. Composer writes ``autoload.php`` and ``composer/autoload_real.php`` there."""
    paths = set(paths)
    folders = {path.removesuffix("composer/autoload_real.php") for path in paths
               if path.endswith("/composer/autoload_real.php")}
    return sorted(folder for folder in folders if folder + "autoload.php" in paths)


def package_note(folder):
    return f"The Composer packages in {folder} were not analysed."


def without_packages(sources):
    """(the application's own sources, the limitations for the parts that were left out).

    The parts are the folders of Composer packages and large files that hold only data. Composer writes ``autoload.php`` and ``composer/autoload_real.php`` into the folder of the packages.
    """
    folders = package_folders(path for path, _ in sources)
    kept = [item for item in sources if not item[0].startswith(tuple(folders))]
    active = [item for item in kept if len(item[1]) < DATA_FILE_BYTES or ACTIVE_CODE.search(item[1])]
    notes = [package_note(folder) for folder in folders]
    if len(active) < len(kept):
        notes.append(f"{len(kept) - len(active)} large file(s) that hold only data were not analysed.")
    return active, notes


def run_scan(sources, *, max_findings=2000, reviews=None, tables=None):
    """Return the merged, prioritized report for ``sources``.

    With ``reviews`` (also an empty list) the report has ``suppressed`` findings and ``validators`` candidates.
    ``tables`` is None unless the sources are a standalone application. Then it holds the tables of its SQL file
    (also none), and the scan connects database writes with output (stored cross-site scripting). The Composer
    packages of the application are then left out.
    """
    started = time.monotonic()
    sources, left_out = list(sources), []
    if tables is not None:
        sources, left_out = without_packages(sources)
    database = None if tables is None else Database(statement_reader(_project_for(sources), raw=True), tables)
    taint = scan_project(sources, max_findings=max_findings, reviews=reviews, database=database)
    outputs = {item["sink"]["path"] for item in all_findings(taint) if "stored" in item}
    checks = php8_open_checks(_project_for(sources))
    entries = discover_entry_points(sources, outputs | set(checks))
    authorization = [*authorization_findings(sources, entries), *session_check_findings(sources, entries, checks),
                     *open_check_findings(sources)]
    content = content_findings(sources, entries)
    merged, seen = [], set()
    for item in (*taint["findings"], *authorization, *content):
        if item["id"] not in seen:
            seen.add(item["id"])
            merged.append(item)
    report = annotate_findings({"findings": merged}, entries)
    findings = report["findings"]
    truncated = bool(taint.get("truncated"))
    # Notices describe this scan only. Limitations also hold the general limits of the engines.
    notices = [*left_out, *(text for text in taint["limitations"] if text not in (*LIMITATIONS, *STORED_LIMITATIONS))]
    if len(findings) > max_findings:
        findings = findings[:max_findings]
        truncated = True
        notices.append(f"Only the first {max_findings} findings were kept.")
    limitations = list(left_out)
    for text in (*taint["limitations"], *entries["limitations"], *CONTENT_LIMITATIONS):
        if text not in limitations:
            limitations.append(text)
    if truncated:
        limitations.append(f"The report was limited to {max_findings} findings; lower-priority results were dropped.")
    extra = {}
    if reviews is not None:
        suppressed = annotate_findings({"findings": taint["suppressed"]}, entries)["findings"]
        extra = {"suppressed": suppressed, "validators": taint["validators"]}
    return {
        "schema": SCHEMA,
        "engines": {"taint": taint["engine_version"], "entry_points": entries["schema"]},
        "findings": findings,
        **extra,
        "coverage": {**taint["coverage"], "entries": len(entries["entries"]),
                     "handlers_unresolved": entries["handlers_unresolved"]},
        "entry_summary": report["entry_summary"],
        "counts": count_findings(findings),
        "diagnostics": [*taint["diagnostics"], *entries["diagnostics"]][:MAX_DIAGNOSTICS],
        "limitations": limitations,
        "notices": notices,
        "truncated": truncated,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
    }


def all_findings(report):
    """The listed findings and the findings that a reviewed validator suppressed."""
    return [*report["findings"], *report.get("suppressed", [])]


def count_findings(findings):
    return {
        "by_class": dict(sorted(Counter(item["class"] for item in findings).items())),
        "by_severity": dict(sorted(Counter(item["severity"] for item in findings).items())),
        "by_confidence": dict(sorted(Counter(item["confidence"] for item in findings).items())),
        "by_exposure": dict(sorted(Counter(item.get("reachability", {}).get("exposure", "unknown")
                                           for item in findings).items())),
    }


def ai_summary(record):
    """The exported part of a saved triage record: no evidence text or tool details."""
    verdict = record.get("verdict") or {}
    return {"verdict": verdict.get("verdict"), "confidence": verdict.get("confidence"),
            "summary": verdict.get("summary"), "fpCause": verdict.get("fp_cause"), "model": record.get("model")}


def _uri(path):
    return quote(path, safe="/")


def _location(path, span, message=None):
    region = {"startLine": span["start_line"], "endLine": span["end_line"],
              "byteOffset": span["start_byte"], "byteLength": span["end_byte"] - span["start_byte"]}
    location = {"physicalLocation": {"artifactLocation": {"uri": _uri(path), "uriBaseId": "SRCROOT"},
                                     "region": region}}
    if message is not None:
        location["message"] = {"text": message}
    return location


def finding_type(finding):
    """The displayed vulnerability type. Stored and direct cross-site scripting are different types."""
    if finding.get("rule") == STORED_XSS_RULE:
        return STORED_XSS_LABEL
    return CLASS_LABELS.get(finding["class"]) or finding["class"].replace("_", " ").capitalize()


def finding_title(finding):
    """The displayed name: type - description.

    The saved title stays as it is, because owner decisions and saved scripts hash it.
    """
    kind = finding_type(finding)
    return f"{kind} - {finding['title'].removeprefix(kind + ': ')}"


def to_sarif(report, *, tool_version, triage=None, confirmation=None):
    """Build a SARIF 2.1.0 log. Messages use the engines' titles and labels, never source lines."""
    rules, indexes = [], {}
    for finding in all_findings(report):
        if finding["rule"] in indexes:
            continue
        indexes[finding["rule"]] = len(rules)
        rules.append({
            "id": finding["rule"],
            "shortDescription": {"text": f"{finding_type(finding)} ({finding['cwe']})"},
            "defaultConfiguration": {"level": LEVELS[finding["severity"]]},
            "properties": {"tags": [finding["cwe"], finding["class"]]},
        })
    results = []
    for finding in all_findings(report):
        reach = finding.get("reachability", {})
        flow = [{"location": _location(step["path"], step["span"], step["reason"])}
                for step in finding["steps"]]
        result = {
            "ruleId": finding["rule"],
            "ruleIndex": indexes[finding["rule"]],
            "level": LEVELS[finding["severity"]],
            "message": {"text": finding_title(finding)},
            "locations": [_location(finding["sink"]["path"], finding["sink"]["span"])],
            "relatedLocations": [{"id": 0, **_location(finding["source"]["path"], finding["source"]["span"],
                                                       f"Source: {finding['source']['label']}")}],
            "partialFingerprints": {"codeVisualizer/v1": finding["id"]},
            "properties": {"confidence": finding["confidence"], "priority": finding.get("priority", 0),
                           "exposure": reach.get("exposure", "unknown")},
        }
        stored = finding.get("stored")
        if stored:
            column = f"{stored['table']}.{stored['column']}"
            write = stored["writes"][0]
            result["relatedLocations"].append({"id": 1, **_location(write["path"], write["span"],
                                                                    f"Stored in {column}")})
            result["properties"]["storedIn"] = column
        record = (triage or {}).get(finding["id"])
        if record and record.get("verdict"):
            result["properties"]["aiTriage"] = ai_summary(record)
        confirmed = ((confirmation or {}).get("findings") or {}).get(finding["id"])
        if isinstance(confirmed, dict) and confirmed.get("result"):
            result["properties"]["codevisor/confirmation"] = {
                "result": confirmed["result"], "reason": confirmed.get("reason"),
                "evidence_path": confirmed.get("evidence_path")}
        if flow:
            result["codeFlows"] = [{"threadFlows": [{"locations": flow}]}]
        if finding.get("suppressed_by"):
            names = ", ".join(validator["name"] for validator in finding["suppressed_by"])
            result["suppressions"] = [{"kind": "external", "justification": f"Reviewed validator: {names}"}]
        results.append(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "code-visualizer", "version": str(tool_version), "rules": rules}},
            "results": results,
        }],
    }
