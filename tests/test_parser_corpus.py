"""Exercise the pinned fixture corpus in the reference Linux image."""

import unittest

from tests.parser_corpus import CORPUS, FEATURES, load_corpus, measure_case, summarize


class ParserCorpusTests(unittest.TestCase):
    def test_corpus_covers_the_required_features(self):
        cases = load_corpus()
        features = {feature for case in cases for feature in case["features"]}
        self.assertLessEqual(FEATURES, features)
        self.assertGreaterEqual(sum(case["kind"] == "malformed" for case in cases), 2)

    def test_parser_matches_documented_observations(self):
        cases = load_corpus()
        reports = []
        for case in cases:
            with self.subTest(case=case["id"]):
                report = measure_case(CORPUS, case)
                reports.append(report)
                self.assertEqual(report["findings"], case.get("legacy_findings", []))
                if report["kind"] == "malformed" or report["status"] == "rejected":
                    self.assertFalse(any(scope["matched"] for scope in report["scopes"]))

        expected = [scope for case in cases for scope in case["scopes"]]
        totals = summarize(reports)
        self.assertEqual(totals["expected_scopes"], len(expected))
        self.assertEqual(totals["expected_lines"], sum(len(scope["lines"]) for scope in expected))
        self.assertEqual(totals["expected_calls"], sum(len(scope["calls"]) for scope in expected))
