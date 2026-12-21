"""Scan the benign vulnerability corpus as one project and score the engine.

Each fixture annotates expected results on the sink line with
``// expect: <class>[, <class>...]``; files marked ``// expect-none`` must
produce no findings.  Matching key: (path, sink start line, class).
"""

from pathlib import Path
import re
import unittest

from codevisor.analysis.taint_engine import scan_project
from codevisor.analysis.vuln_rules import CLASSES

CORPUS = Path(__file__).resolve().parent / "fixtures" / "vuln_corpus"
EXPECT = re.compile(r"//\s*expect:\s*([a-z_]+(?:\s*,\s*[a-z_]+)*)")
EXPECT_NONE = re.compile(r"//\s*expect-none\b")


def load_corpus():
    sources = []
    expected = set()
    safe_files = set()
    for path in sorted(CORPUS.glob("*.php")):
        data = path.read_bytes()
        relative = path.name
        sources.append((relative, data))
        for number, line in enumerate(data.decode("utf-8").splitlines(), start=1):
            match = EXPECT.search(line)
            if match:
                for cls in re.split(r"\s*,\s*", match.group(1)):
                    expected.add((relative, number, cls))
            if EXPECT_NONE.search(line):
                safe_files.add(relative)
    return sources, expected, safe_files


def score(report, expected):
    found = {(f["sink"]["path"], f["sink"]["span"]["start_line"], f["class"])
             for f in report["findings"]}
    rows = {}
    for cls in CLASSES:
        tp = {k for k in expected & found if k[2] == cls}
        fn = {k for k in expected - found if k[2] == cls}
        fp = {k for k in found - expected if k[2] == cls}
        rows[cls] = (tp, fp, fn)
    return rows


class VulnCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources, cls.expected, cls.safe_files = load_corpus()
        cls.report = scan_project(cls.sources)
        cls.rows = score(cls.report, cls.expected)

    def test_corpus_shape(self):
        names = {name for name, _ in self.sources}
        self.assertGreaterEqual(len(names), 25)
        self.assertGreaterEqual(len(self.safe_files), 8)
        wordpress = [(name, data) for name, data in self.sources if "wp_" in name]
        self.assertGreaterEqual(len(wordpress), 5)
        self.assertGreaterEqual(sum(b"$wpdb" in data for _, data in wordpress), 3)
        for cls in CLASSES:
            self.assertTrue(any(k[2] == cls for k in self.expected), "no expectation for " + cls)
        for name in self.safe_files:
            self.assertFalse([k for k in self.expected if k[0] == name], name)

    def test_scores_and_table(self):
        lines = ["", "%-18s %4s %4s %4s  %6s %9s" % ("class", "TP", "FP", "FN", "recall", "precision")]
        total = [0, 0, 0]
        for cls in CLASSES:
            tp, fp, fn = self.rows[cls]
            total[0] += len(tp)
            total[1] += len(fp)
            total[2] += len(fn)
            recall = len(tp) / (len(tp) + len(fn)) if tp or fn else 1.0
            precision = len(tp) / (len(tp) + len(fp)) if tp or fp else 1.0
            lines.append("%-18s %4d %4d %4d  %6.2f %9.2f" % (cls, len(tp), len(fp), len(fn), recall, precision))
        lines.append("%-18s %4d %4d %4d" % ("total", *total))
        lines.append("files=%d findings=%d unknown_calls=%d resolved=%d" % (
            len(self.sources), len(self.report["findings"]),
            self.report["coverage"]["unknown_calls"], self.report["coverage"]["project_calls_resolved"]))
        print("\n".join(lines))
        missing = sorted(k for cls in CLASSES for k in self.rows[cls][2])
        extra = sorted(k for cls in CLASSES for k in self.rows[cls][1])
        self.assertEqual(missing, [], "false negatives")
        self.assertEqual(extra, [], "false positives")
        self.assertEqual(total[2], 0)
        self.assertEqual(total[1], 0)
        self.assertGreater(total[0], 40)

    def test_safe_files_have_no_findings(self):
        flagged = sorted({f["sink"]["path"] for f in self.report["findings"]} & self.safe_files)
        self.assertEqual(flagged, [])

    def test_corpus_parses_cleanly(self):
        self.assertEqual(self.report["coverage"]["files_with_syntax_errors"], 0)
        self.assertEqual(self.report["diagnostics"], [])
        self.assertFalse(self.report["truncated"])

    def test_interprocedural_fixtures_cross_files(self):
        cross = [f for f in self.report["findings"] if f["interprocedural"]]
        pairs = {(f["source"]["path"], f["sink"]["path"]) for f in cross}
        self.assertIn(("flow_getter_a.php", "flow_getter_b.php"), pairs)
        self.assertIn(("flow_callee_use.php", "flow_callee_lib.php"), pairs)

    def test_rescan_is_identical(self):
        again = scan_project(list(reversed(self.sources)))
        self.assertEqual([f["id"] for f in again["findings"]], [f["id"] for f in self.report["findings"]])


if __name__ == "__main__":
    unittest.main()
