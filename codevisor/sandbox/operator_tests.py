"""The operator's own tests: a script for a bug that the scan did not report, and the operator's result.

Studio saves them beside the revision. They are not findings, and nothing here changes a finding or a CodeVisor result.
A script runs as an edited proof of concept does (finding_poc.py), in the sandbox of the project.
"""

from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import time

from codevisor.sandbox.finding_poc import starter_script
from codevisor.sandbox.poc_plan import clean_text

TESTS_NAME = ".operator-tests.json"
TESTS_FILE_LIMIT = 8 * 1024 * 1024
MAX_TESTS = 30
TEST_ID = re.compile(r"T[0-9a-f]{16}")
RESULTS = {"": "No result yet", "vulnerable": "Vulnerable", "not_vulnerable": "Not vulnerable", "unclear": "Unclear"}
LIMITS = {"title": 120, "path": 300, "note": 2000}


def read_tests(folder):
    """{test id: {"title", "path", "line", "script", "check", "result", "result_script", "note", "created"}} or {}."""
    path = Path(folder) / TESTS_NAME
    try:
        document = None if path.is_symlink() else json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return {}
    tests = document.get("tests") if isinstance(document, dict) and document.get("schema") == 1 else None
    if not isinstance(tests, dict):
        return {}
    return {ident: test for ident, test in tests.items()
            if TEST_ID.fullmatch(ident) and isinstance(test, dict) and isinstance(test.get("title"), str)}


def test_details(title, path="", line=""):
    """The checked name and place of a test. Raises ValueError with a sentence for the operator."""
    title, path, line = title.strip(), path.strip(), line.strip()
    if not title or not clean_text(title, LIMITS["title"]):
        raise ValueError("Enter a name of 1 to %d characters." % LIMITS["title"])
    if path and (not clean_text(path, LIMITS["path"]) or path.startswith("/") or "\\" in path
                 or any(part in ("", ".", "..") for part in path.split("/"))):
        raise ValueError("Enter the file from the page folder, for example admin/users.php.")
    if line and not re.fullmatch(r"[1-9][0-9]{0,6}", line):
        raise ValueError("The line must be a number.")
    return {"title": title, "path": path, "line": int(line) if line else None}


def test_result(result, note, script):
    """The operator's checked result for this saved script (None: not edited yet). Raises ValueError with a sentence for the operator."""
    note = note.replace("\r\n", "\n").strip()
    if result not in RESULTS:
        raise ValueError("Select one of the listed results.")
    if result and script is None:
        raise ValueError("Write and save your script before you set a result.")
    if note and not clean_text(note, LIMITS["note"], breaks="\n"):
        raise ValueError("The note can have at most %d printable characters." % LIMITS["note"])
    return {"result": result, "note": note, "result_script": script_digest(script) if result else None}


def script_digest(script):
    return sha256(script.encode("utf-8")).hexdigest()


def generated_script(ident, test, web_root):
    """The script that the editor shows before the first edit. `web_root` is the page folder of the application."""
    place = {"path": "/".join(part for part in ("source", web_root, test["path"]) if part) if test["path"] else None,
             "span": {"start_line": test["line"]}}
    return starter_script({"id": ident, "title": test["title"], "source": place, "sink": place}, web_root)


def add_test(store, name, owner, details):
    """Save a new test and return its id. Raises ValueError when the revision has too many tests."""
    ident = "T" + secrets.token_hex(8)

    def add(tests):
        if len(tests) >= MAX_TESTS:
            raise ValueError("A project can have at most %d own tests. Delete one first." % MAX_TESTS)
        tests[ident] = {**details, "script": None, "check": None, "result": "", "result_script": None, "note": "",
                        "created": time.time()}
    _update(store, name, owner, add)
    return ident


def change_test(store, name, owner, ident, **changes):
    """Save the given parts of one test. Raises KeyError when it does not exist."""
    _update(store, name, owner, lambda tests: tests[ident].update(changes))


def delete_test(store, name, owner, ident):
    _update(store, name, owner, lambda tests: tests.pop(ident, None))


def _update(store, name, owner, change):
    def build(path):
        tests = read_tests(path.parent)
        change(tests)
        data = json.dumps({"schema": 1, "tests": tests}, separators=(",", ":")).encode("utf-8")
        if len(data) > TESTS_FILE_LIMIT:
            raise ValueError("The own tests of this project are too large. Delete one first.")
        return data
    store.update_private_artifact(name, owner, TESTS_NAME, build)
