"""Headless vulnerability scan for a PHP file, directory or ZIP archive.

    python scan.py <target> [--format text|json|sarif] [--output FILE]
                   [--fail-on high|medium|low|none] [--max-findings N] [--standalone]

``--standalone`` says that the target is a standalone PHP application. The scan then also reports stored
cross-site scripting, and it leaves out the Composer packages.

Static analysis only: PHP and VLD are never run. Exit status is 1 when a finding
reaches ``--fail-on``, 2 for input errors and 0 otherwise.
"""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from codevisor.pipeline.archive_intake import ArchiveIntakeError, MAX_MEMBER_BYTES, MAX_TOTAL_BYTES, extract_php_archive
from codevisor.analysis.project_type import detect_project
from codevisor.analysis.stored_values import table_columns
from codevisor.analysis.vuln_scan import SEVERITIES, TOOL_VERSION, run_scan, to_sarif
from codevisor.sandbox.confirm_plugin import read_members

RANK = {"high": 3, "medium": 2, "low": 1}


class ScanInputError(Exception):
    pass


def read_directory(root):
    """Collect ``*.php`` files below ``root`` without following symbolic links."""
    root = Path(root)
    sources, total = [], 0
    for current, directories, names in os.walk(root, followlinks=False):
        directories[:] = sorted(name for name in directories if not (Path(current) / name).is_symlink())
        for name in sorted(names):
            path = Path(current) / name
            if not name.lower().endswith(".php") or path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
            if size > MAX_MEMBER_BYTES:
                raise ScanInputError(f"{path.relative_to(root).as_posix()} exceeds the single-file size limit")
            total += size
            if total > MAX_TOTAL_BYTES:
                raise ScanInputError("PHP sources exceed the total size limit")
            sources.append((path.relative_to(root).as_posix(), path.read_bytes()))
    if not sources:
        raise ScanInputError("No PHP source files were found")
    return sorted(sources)


def load_sources(target):
    target = Path(target)
    if target.is_symlink():
        raise ScanInputError("Symbolic link targets are not followed")
    if target.is_dir():
        return read_directory(target)
    if not target.is_file():
        raise ScanInputError("Target does not exist")
    if target.suffix.lower() == ".zip":
        with tempfile.TemporaryDirectory(prefix="scan-") as scratch:
            try:
                root = extract_php_archive(str(target), scratch)
            except (ArchiveIntakeError, OSError) as error:
                raise ScanInputError(str(error)) from error
            except Exception as error:  # damaged archives raise zipfile errors
                raise ScanInputError(f"Archive could not be read: {type(error).__name__}") from error
            return read_directory(root)
    if target.suffix.lower() != ".php":
        raise ScanInputError("Target must be a .php file, a directory or a .zip archive")
    if target.stat().st_size > MAX_MEMBER_BYTES:
        raise ScanInputError("PHP source exceeds the single-file size limit")
    return [(target.name, target.read_bytes())]


def standalone_tables(target, sources):
    """The tables of the application's SQL file, chosen in the same way as at an upload.

    ``sources`` is the result of ``load_sources``. A single PHP file has no SQL file.
    """
    target = Path(target)
    members = dict(sources)
    if target.is_dir():
        for current, _, names in os.walk(target, followlinks=False):
            for name in names:
                path = Path(current) / name
                if name.lower().endswith(".sql") and not path.is_symlink() and path.is_file() \
                        and path.stat().st_size <= MAX_MEMBER_BYTES:
                    members[path.relative_to(target).as_posix()] = path.read_bytes()
    elif target.suffix.lower() == ".zip":
        try:
            found = read_members(target.read_bytes(), wanted=lambda name: name.lower().endswith(".sql"))
        except ValueError as error:
            raise ScanInputError(f"SQL files could not be read: {error}") from error
        members.update({name: data for name, data in found.items() if data is not None})
    sql_file = detect_project(members, target.name, standalone=True)["app"]["sql"]["file"]
    return table_columns(members[sql_file].decode("utf-8", "replace")) if sql_file else {}


def render_text(report):
    lines = []
    for item in report["findings"]:
        reach = item["reachability"]
        entry = next(iter(reach["entries"]), None)
        exposure = reach["exposure"].replace("_", " ") + (f" {entry['kind']}" if entry else "")
        lines.append(f"[{item['priority']}] {item['severity'].upper()}/{item['confidence']} {item['cwe']} "
                     f"{item['class']} {item['sink']['path']}:{item['sink']['span']['start_line']}  {item['title']} "
                     f"(source {item['source']['path']}:{item['source']['span']['start_line']}, {exposure})")
    coverage = report["coverage"]
    counts = report["counts"]["by_severity"]
    lines.append("")
    lines.append(f"{len(report['findings'])} finding(s): " + ", ".join(
        f"{counts.get(name, 0)} {name}" for name in SEVERITIES)
        + (" (truncated)" if report["truncated"] else ""))
    lines.append(f"Coverage: {coverage.get('files', 0)} files, {coverage.get('files_parsed', 0)} parsed, "
                 f"{coverage.get('files_with_syntax_errors', 0)} with syntax errors, {coverage.get('scopes', 0)} scopes, "
                 f"{coverage.get('entries', 0)} entry points; {report['elapsed_ms']} ms")
    lines.append("Findings are leads for review, not proof of exploitability.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("target")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--fail-on", choices=(*SEVERITIES, "none"), default="high")
    parser.add_argument("--max-findings", type=int, default=2000)
    parser.add_argument("--standalone", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exit_:
        return 2 if exit_.code else 0
    if not 1 <= args.max_findings <= 100_000:
        print("--max-findings must be between 1 and 100000", file=sys.stderr)
        return 2
    try:
        sources = load_sources(args.target)
        tables = standalone_tables(args.target, sources) if args.standalone else None
    except (ScanInputError, OSError) as error:
        print(f"scan: {error}", file=sys.stderr)
        return 2
    report = run_scan(sources, max_findings=args.max_findings, tables=tables)
    if args.format == "json":
        output = json.dumps(report, indent=2) + "\n"
    elif args.format == "sarif":
        output = json.dumps(to_sarif(report, tool_version=TOOL_VERSION), indent=2) + "\n"
    else:
        output = render_text(report)
    try:
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
    except OSError as error:
        print(f"scan: cannot write output: {error}", file=sys.stderr)
        return 2
    if args.fail_on != "none" and any(RANK[item["severity"]] >= RANK[args.fail_on] for item in report["findings"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
