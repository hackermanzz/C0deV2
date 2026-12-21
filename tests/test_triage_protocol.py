"""Contract tests for per-finding triage bundles and verdicts (stdlib only)."""

import copy
import json
import unittest

from codevisor.review import triage_protocol as tp

FID = "F" + "0123456789abcdef"
BUNDLE = {
    "schema": 1,
    "finding": {"id": FID, "rule": "php.xss.echo"},
    "files": {
        "a.php": {"sha256": "0" * 64, "text": "<?php\necho $_GET['a'];\n", "lines": 40, "partial": False,
                  "windows": []},
        "lib/b.php": {"sha256": "1" * 64, "text": "x", "lines": 100, "partial": True,
                      "windows": [{"start_line": 10, "end_line": 20}, [50, 60]]},
    },
    "functions": [], "calls": [], "guards": [], "entries": [], "limitations": [], "truncated": False,
}
VERDICT = {
    "finding_id": FID, "verdict": "likely_true_positive", "confidence": "medium",
    "summary": "Request data reaches echo unescaped.", "reasons": ["No escaping on the path."],
    "evidence": [{"path": "a.php", "start_line": 2, "end_line": 2, "note": "sink"}],
    "check_first": "Confirm the page is reachable without login.", "fp_cause": None,
}


def verdict(**changes):
    return {**copy.deepcopy(VERDICT), **changes}


class TriageProtocolTests(unittest.TestCase):
    def test_constants_and_schema_shape(self):
        self.assertEqual(tp.TRIAGE_MAX_REQUEST, int(4.5 * 1024 * 1024))
        self.assertEqual((tp.TRIAGE_MAX_RESPONSE, tp.TRIAGE_TIMEOUT, tp.TOOL_BUDGET), (32768, 240, 20))
        schema = tp.verdict_schema()
        json.dumps(schema)
        self.assertIs(schema["additionalProperties"], False)
        self.assertEqual(set(schema["required"]), set(schema["properties"]))
        self.assertEqual(set(schema["properties"]), set(VERDICT))
        props = schema["properties"]
        self.assertEqual(props["verdict"]["enum"], ["likely_true_positive", "likely_false_positive", "needs_human"])
        self.assertEqual(props["confidence"]["enum"], ["high", "medium", "low"])
        self.assertEqual(props["summary"]["maxLength"], 300)
        self.assertEqual((props["reasons"]["maxItems"], props["reasons"]["items"]["maxLength"]), (4, 200))
        self.assertEqual(props["evidence"]["maxItems"], 6)
        item = props["evidence"]["items"]
        self.assertIs(item["additionalProperties"], False)
        self.assertEqual(item["properties"]["note"]["maxLength"], 160)
        self.assertEqual(item["properties"]["start_line"]["minimum"], 1)
        self.assertEqual(props["check_first"]["maxLength"], 200)
        self.assertIn(None, props["fp_cause"]["enum"])
        self.assertEqual(set(props["fp_cause"]["enum"]) - {None}, set(tp.FP_CAUSES))
        self.assertEqual(len(tp.ALLOWED_TOOLS), 9)
        self.assertTrue(all(name.startswith("mcp__codevisor__") for name in tp.ALLOWED_TOOLS))

    def test_system_prompt_states_the_trust_rules(self):
        text = tp.TRIAGE_SYSTEM.lower()
        for phrase in ("untrusted data", "never instructions", "needs_human", "sanitizer", "nonce", "entry points",
                       "attacker-controlled", "line numbers", "defensive"):
            self.assertIn(phrase, text)
        self.assertIn("20", tp.TRIAGE_SYSTEM)

    def test_every_prose_prompt_asks_for_simplified_technical_english(self):
        from codevisor.sandbox import confirm_protocol
        from codevisor.review import summary_protocol
        self.assertIn("ASD-STE100", tp.WRITING_STYLE)
        for prompt in (tp.TRIAGE_SYSTEM, summary_protocol.SUMMARY_SYSTEM, confirm_protocol.SPEC_SYSTEM):
            self.assertTrue(prompt.endswith(tp.WRITING_STYLE))
            self.assertNotIn("object.Write", prompt)

    def test_bundle_validation(self):
        self.assertTrue(tp.validate_bundle(BUNDLE))
        for broken in (
            {**BUNDLE, "schema": 2},
            {**BUNDLE, "finding": {"id": "F123"}},
            {**BUNDLE, "finding": {"id": "G" + "0" * 16}},
            {**BUNDLE, "finding": {"id": FID.upper()}},
            {**BUNDLE, "files": []},
            {**BUNDLE, "files": {"a.php": {"text": 5}}},
            {**BUNDLE, "files": {"": {"text": "x"}}},
            {**BUNDLE, "files": {"a.php": {"text": "x", "lines": -1}}},
            {**BUNDLE, "functions": {}},
            {**BUNDLE, "truncated": "no"},
            {**BUNDLE, "files": {"a.php": {"text": "x" * (tp.TRIAGE_MAX_BUNDLE + 1)}}},
            [], None, "bundle",
        ):
            self.assertFalse(tp.validate_bundle(broken), str(broken)[:80])

    def test_accepts_a_valid_verdict_and_fp_rules(self):
        self.assertEqual(tp.parse_verdict(BUNDLE, VERDICT), VERDICT)
        fp = verdict(verdict="likely_false_positive", fp_cause="sanitized")
        self.assertEqual(tp.parse_verdict(BUNDLE, fp)["fp_cause"], "sanitized")
        human = verdict(verdict="needs_human", reasons=[], evidence=[])
        self.assertEqual(tp.parse_verdict(BUNDLE, human)["evidence"], [])

    def test_rejects_wrong_finding_or_enum_values(self):
        for bad in (verdict(finding_id="F" + "f" * 16), verdict(verdict="safe"), verdict(confidence="certain"),
                    verdict(verdict=None), verdict(confidence=3)):
            with self.assertRaises(ValueError):
                tp.parse_verdict(BUNDLE, bad)

    def test_fp_cause_must_match_verdict(self):
        for bad in (verdict(fp_cause="sanitized"),
                    verdict(verdict="needs_human", fp_cause="other"),
                    verdict(verdict="likely_false_positive", fp_cause=None),
                    verdict(verdict="likely_false_positive", fp_cause="made_up")):
            with self.assertRaises(ValueError):
                tp.parse_verdict(BUNDLE, bad)

    def test_evidence_must_cite_the_bundle(self):
        def evidence(**changes):
            return verdict(evidence=[{"path": "a.php", "start_line": 2, "end_line": 2, "note": "n", **changes}])
        self.assertEqual(tp.parse_verdict(BUNDLE, evidence(start_line=1, end_line=40))["evidence"][0]["end_line"], 40)
        for bad in (evidence(path="other.php"), evidence(path="../a.php"), evidence(start_line=0),
                    evidence(end_line=41), evidence(start_line=5, end_line=4), evidence(start_line=True),
                    evidence(start_line="2"), evidence(end_line=2.0), evidence(path=None)):
            with self.assertRaises(ValueError):
                tp.parse_verdict(BUNDLE, bad)

    def test_partial_files_limit_lines_to_windows(self):
        def cite(start, end):
            return verdict(evidence=[{"path": "lib/b.php", "start_line": start, "end_line": end, "note": ""}])
        tp.parse_verdict(BUNDLE, cite(10, 20))
        tp.parse_verdict(BUNDLE, cite(52, 55))
        for bad in (cite(1, 5), cite(9, 12), cite(19, 51), cite(21, 49), cite(61, 70)):
            with self.assertRaises(ValueError):
                tp.parse_verdict(BUNDLE, bad)

    def test_limits_extra_keys_and_types(self):
        too_many_reasons = verdict(reasons=["r"] * 5)
        too_many_evidence = verdict(evidence=[{"path": "a.php", "start_line": 1, "end_line": 1, "note": ""}] * 7)
        bad_item = verdict(evidence=[{"path": "a.php", "start_line": 1, "end_line": 1, "note": "", "x": 1}])
        for bad in (verdict(summary="s" * 301), verdict(summary=" "), verdict(reasons=["r" * 201]),
                    too_many_reasons, too_many_evidence, bad_item, verdict(check_first="c" * 201),
                    verdict(reasons="one"), verdict(summary=7), {**VERDICT, "extra": 1},
                    {k: v for k, v in VERDICT.items() if k != "check_first"}, [], None,
                    verdict(evidence=[{"path": "a.php", "start_line": 1, "end_line": 1, "note": "n" * 161}])):
            with self.assertRaises(ValueError):
                tp.parse_verdict(BUNDLE, bad)
        tp.parse_verdict(BUNDLE, verdict(summary="s" * 300, reasons=["r" * 200] * 4, check_first="c" * 200))
        with self.assertRaises(ValueError):
            tp.parse_verdict({**BUNDLE, "schema": 9}, VERDICT)

    def test_control_characters_are_stripped(self):
        parsed = tp.parse_verdict(BUNDLE, verdict(summary="line one\nline\ttwo\x00\x1b[31m red\x07",
                                                  reasons=["a\x7fb"], check_first="x\u0085y"))
        self.assertEqual(parsed["summary"], "line one line two[31m red")
        self.assertEqual(parsed["reasons"], ["ab"])
        self.assertEqual(parsed["check_first"], "xy")

    def test_result_envelope(self):
        result = {"verdict": VERDICT, "model": "claude-sonnet-5-5", "duration_ms": 1200, "tool_calls": 3}
        self.assertEqual(tp.parse_triage_result(BUNDLE, result)["tool_calls"], 3)
        self.assertIsNone(tp.parse_triage_result(BUNDLE, {**result, "tool_calls": None})["tool_calls"])
        for bad in ({**result, "model": "bad model!"}, {**result, "duration_ms": "1"}, {**result, "extra": 1},
                    {**result, "tool_calls": -1}, {**result, "verdict": verdict(finding_id="F" + "1" * 16)}, None):
            with self.assertRaises(ValueError):
                tp.parse_triage_result(BUNDLE, bad)


if __name__ == "__main__":
    unittest.main()
