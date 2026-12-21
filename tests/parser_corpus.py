"""Measure legacy parser compatibility against hand-annotated PHP fixtures."""

from collections import defaultdict
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from codevisor.pipeline import backend
from codevisor.analysis.vld import VldError, generate_vld


CORPUS = Path(__file__).parent / "fixtures" / "parser_corpus"
FEATURES = {"namespaces", "classes", "closures", "mixed HTML", "calls", "branches", "malformed listings"}


def load_corpus(root=CORPUS):
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    if manifest["schema"] != 1:
        raise ValueError("Expected parser corpus schema 1")
    cases = manifest["cases"]
    by_id = {case["id"]: case for case in cases}
    if len(by_id) != len(cases):
        raise ValueError("Duplicate parser corpus case ID")
    for case in cases:
        case_id = case["id"]
        for key, suffix in (("source", ".php"), ("listing", ".vld")):
            name = case[key]
            if Path(name).name != name or not name.endswith(suffix) or not (root / name).is_file():
                raise ValueError(f"{case_id}: invalid {key} fixture {name!r}")
        names = {scope["name"] for scope in case["scopes"]}
        if "<file>" not in names or len(names) != len(case["scopes"]):
            raise ValueError(f"{case_id}: expected one file scope and unique scope names")
        source = (root / case["source"]).read_text(encoding="utf-8").splitlines()
        for scope in case["scopes"]:
            for line in scope["lines"]:
                number = line["line"]
                if not 1 <= number <= len(source) or source[number - 1] != line["text"]:
                    raise ValueError(f"{case_id}: incorrect oracle text at source line {number}")
            for call in scope["calls"]:
                number = call["line"]
                if not 1 <= number <= len(source) or call["target"] not in source[number - 1]:
                    raise ValueError(f"{case_id}: incorrect call spelling at source line {number}")
        if case["kind"] == "malformed":
            clean = by_id[case["listing_from"]]
            if clean["kind"] != "valid" or any(clean[key] != case[key] for key in ("source", "scopes")):
                raise ValueError(f"{case_id}: malformed listing must share the clean case's source and oracle")
            if (root / clean["listing"]).read_bytes() == (root / case["listing"]).read_bytes():
                raise ValueError(f"{case_id}: malformed listing matches the clean capture")
        elif case["kind"] != "valid":
            raise ValueError(f"{case_id}: unknown case kind {case['kind']!r}")
    return cases


def flatten_lines(group):
    for key, value in group.items():
        if isinstance(value, dict):
            yield from flatten_lines(value)
        elif key.isdecimal():
            yield int(key), value[0]


def compare_scopes(case, functions, page_name, credit):
    observed = defaultdict(list)
    for function in functions:
        name = function["Name"]
        if name == page_name:
            name = "<file>"
        elif function["Class"]:
            name = name.replace(".", "::", 1)
        observed[name].append(function)

    findings, reports = [], []
    for expected in case["scopes"]:
        name = expected["name"]
        matches = observed.pop(name, [])
        found = len(matches) == 1
        report = {"name": name, "observed": found, "matched": credit and found,
                  "lines": [], "calls": []}
        reports.append(report)
        actual_lines, actual_calls = {}, defaultdict(list)
        if found:
            function = matches[0]
            actual_lines = dict(flatten_lines(function["Lines"]))
            for target, number in function["Depends"]:
                actual_calls[number].append(target)
        elif credit:
            findings.append(f"scope {name} expected once, observed {len(matches)} times")

        for line in expected["lines"]:
            number = line["line"]
            actual = actual_lines.get(number)
            # Exact indentation is checked in load_corpus. The old UI trims it.
            same_text = actual == line["text"].strip()
            report["lines"].append(dict(line, observed=actual, matched=credit and same_text))
            if found and credit and not same_text:
                findings.append(f"scope {name} source line {number} observed {actual!r}")
        for call in expected["calls"]:
            number, target = call["line"], call["target"]
            targets = actual_calls[number]
            same_target = target in targets or target.replace("::", ".") in targets
            report["calls"].append(dict(call, observed=targets, matched=credit and same_target))
            if found and credit and not same_target:
                findings.append(f"scope {name} call {target!r} at line {number} observed {targets!r}")
    if credit:
        findings.extend(f"unexpected scope {name}" for name in sorted(observed))
    return reports, findings


def measure_case(root, case):
    source_name = case["source"]
    expected_listing = (root / case["listing"]).read_text(encoding="utf-8")
    malformed = case["kind"] == "malformed"
    with TemporaryDirectory(prefix="parser-corpus-") as directory:
        project = Path(directory)
        source = project / source_name
        source.write_bytes((root / source_name).read_bytes())
        listing = source.with_suffix(".txt")
        page_name = backend.get_self_filename(str(source), True)
        functions, findings = [], []
        error = None
        try:
            if malformed:
                listing.write_text(expected_listing.replace(source_name, str(source)), encoding="utf-8")
                backend.generate_data(str(source), str(listing), project_root=project)
                findings.append("accepted a malformed listing")
            else:
                backend.generate_data(str(source), generate_vld(source), project_root=project)
        except (ValueError, IndexError) as exc:
            error = str(exc).replace(page_name, source_name).replace(str(source), source_name)
            error = error.replace(str(project), ".")
            if not malformed:
                findings.append(f"rejected valid input: {error}")
            elif not error.startswith("Unsupported VLD listing "):
                findings.append(f"malformed listing raised {type(exc).__name__}: {error}")
        except VldError as exc:
            raise AssertionError(f"{case['id']}: the pinned PHP/VLD toolchain must compile the fixture") from exc

        if not malformed:
            capture = listing.read_text(encoding="utf-8").replace(str(source), source_name)
            if capture != expected_listing:
                raise AssertionError(f"{case['id']}: fresh VLD listing disagrees with {case['listing']}")

        sidecar = source.with_suffix(".json")
        if error is None:
            parsed = json.loads(sidecar.read_text(encoding="utf-8"))
            functions = parsed["function"]
            page_name = parsed["page"]["url"][0]
        elif sidecar.exists():
            raise AssertionError(f"{case['id']}: rejected input emitted a sidecar")

        scopes, differences = compare_scopes(case, functions, page_name, error is None and not malformed)
        findings.extend(differences)
        return {"id": case["id"], "source": source_name, "kind": case["kind"],
                "status": "rejected" if error is not None else "parsed", "error": error,
                "features": case["features"], "scopes": scopes, "findings": findings}


def summarize(reports):
    scopes = [scope for report in reports for scope in report["scopes"]]
    lines = [line for scope in scopes for line in scope["lines"]]
    calls = [call for scope in scopes for call in scope["calls"]]
    return {
        "cases": len(reports),
        "rejected": sum(report["status"] == "rejected" for report in reports),
        "rejected_valid": sum(report["kind"] == "valid" and report["status"] == "rejected" for report in reports),
        "accepted_malformed": sum(report["kind"] == "malformed" and report["status"] == "parsed" for report in reports),
        "matched_scopes": sum(scope["matched"] for scope in scopes), "expected_scopes": len(scopes),
        "matched_lines": sum(line["matched"] for line in lines), "expected_lines": len(lines),
        "matched_calls": sum(call["matched"] for call in calls), "expected_calls": len(calls),
    }


def main():
    cases = load_corpus()
    reports = [measure_case(CORPUS, case) for case in cases]
    print(json.dumps({"summary": summarize(reports), "cases": reports}, indent=2))
    return int(any(report["findings"] != case.get("legacy_findings", []) for case, report in zip(cases, reports)))


if __name__ == "__main__":
    raise SystemExit(main())
