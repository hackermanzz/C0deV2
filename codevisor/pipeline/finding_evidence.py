"""Owner-entered QA observations and decisions. No execution or model exchange."""

from datetime import datetime, timezone
from hashlib import sha256
import json
import re
import stat

from codevisor.pipeline.revision_store import RevisionError


DECISIONS = {"pending": "Under review", "needs_fix": "Needs a fix", "in_progress": "Fix in progress",
             "fixed": "Fixed", "dismissed": "Dismissed", "accepted": "Risk accepted"}
RESULTS = {"none": "No QA result", "passed": "Passed", "failed": "Failed", "inconclusive": "Inconclusive"}
LIMITS = {"note": 2000, "versions": 240, "configuration": 500, "reference": 160, "revision": 255}
MAX_BYTES = 512 * 1024
MAX_ENTRIES = 512


class StaleEvidence(RevisionError):
    """The form no longer matches the report or the latest decision."""


class EvidenceFull(RevisionError):
    """The revision has reached its history limit."""


def fingerprint(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def source_key(report):
    return fingerprint(report["sources"])


def finding_key(filename, sources, finding):
    # Exclude scan timings and AI opinion. A change to the finding or any reported
    # source digest makes earlier decisions historical. A validator review that
    # suppresses a finding does not change the finding.
    return fingerprint([filename, sources, {key: value for key, value in finding.items() if key != "suppressed_by"}])


def fields(form):
    values = {key: form.get(key, "").strip() for key in LIMITS}
    if not values["note"]:
        raise ValueError("Describe the observation or the reason for your decision.")
    if any(len(value) > LIMITS[key] or "\x00" in value for key, value in values.items()):
        raise ValueError("Check the length and characters in your evidence.")
    result, decision = form.get("result"), form.get("decision")
    if result not in RESULTS or decision not in DECISIONS:
        raise ValueError("Choose a QA result and a review decision.")
    if result != "none" and not values["reference"]:
        raise ValueError("Name the QA check or report for this result.")
    if values["revision"] and decision != "fixed":
        raise ValueError("Only a fixed decision can link to a fix revision.")
    return dict(values, result=result, decision=decision)


def read(path):
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            raise ValueError
        data = json.loads(path.read_bytes())
        entries = data["entries"]
        if data["schema"] != 1 or not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
            raise ValueError
        for entry in entries:
            if (not isinstance(entry, dict) or not all(isinstance(v, str) for v in entry.values())
                    or not re.fullmatch("[a-f0-9]{32}", entry["id"])
                    or not re.fullmatch("[A-Za-z0-9]{1,40}", entry["finding"])
                    or not re.fullmatch("[a-f0-9]{64}", entry["key"])
                    or not re.fullmatch("[a-f0-9]{64}" if entry["revision"] else "", entry["fix_sources"])):
                raise ValueError
            datetime.fromisoformat(entry["saved"])
            if any(entry[k] != v for k, v in fields(entry).items()):
                raise ValueError
        return entries
    except FileNotFoundError:
        return []
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise RevisionError("Saved evidence is unavailable. The history was left untouched.") from exc


def append(path, entry, previous):
    entries = read(path)
    for old in reversed(entries):
        if old["id"] == entry["id"]:
            if all(old[k] == v for k, v in entry.items()):
                return None
            raise StaleEvidence("This form was already used. Reload the finding.")
    latest = next((e["id"] for e in reversed(entries) if e["finding"] == entry["finding"]), "")
    if latest != previous:
        raise StaleEvidence("Another review was saved. Reload the finding before adding yours.")
    entries.append(dict(entry, saved=datetime.now(timezone.utc).isoformat(timespec="seconds")))
    data = json.dumps({"schema": 1, "entries": entries}, ensure_ascii=False, separators=(",", ":")).encode()
    if len(entries) > MAX_ENTRIES or len(data) > MAX_BYTES:
        raise EvidenceFull("This revision has reached its evidence limit.")
    return data
