import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from codevisor.analysis.control_flow import build_control_flow
from codevisor.analysis.instruction_model import build_model
from codevisor.analysis.review_model import build_review_model, compare_reviews, slice_scope
from codevisor.analysis.vld import generate_vld


def revision(source, relative="inventory.php"):
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source)
        listing = Path(generate_vld(path)).read_text(encoding="utf-8")
        model = build_model([(relative, source, listing)])
    return build_review_model(model, build_control_flow(model))


def named(review, name):
    return next(scope for scope in review["scopes"] if scope["name"] == name)


def links(scope):
    return {(edge["definition"], edge["use"], edge["variable"]) for edge in scope["edges"]}


class ReviewModelTests(unittest.TestCase):
    def test_verified_merge_keeps_both_local_definitions_and_supports_slices(self):
        source = b"""<?php
function palette($bright) {
    $color = 'sky';
    if ($bright) {
        $color = 'blue';
    }
    $copy = $color;
    return $copy;
}
"""
        review = revision(source)
        scope = named(review, "palette")
        expected = {(0, 2, "$bright"), (1, 4, "$color"), (3, 4, "$color"), (4, 5, "$copy")}
        self.assertEqual(links(scope), expected)
        self.assertFalse(scope["diagnostics"])
        self.assertTrue(all(edge["reason"] for edge in scope["edges"]))
        event = scope["events"][4]
        self.assertEqual((event["line"], event["definitions"], event["uses"]), (7, ["$copy"], ["$color"]))
        span = event["span"]
        self.assertEqual(source[span["start_byte"]:span["end_byte"]], b"    $copy = $color;")
        span = scope["name_span"]
        self.assertEqual(source[span["start_byte"]:span["end_byte"]], b"palette")
        self.assertEqual(slice_scope(review, scope["id"], 5, "backward")["indices"], [1, 3, 4, 5])
        self.assertEqual(slice_scope(review, scope["id"], 1, "forward")["indices"], [1, 4, 5])
        with self.assertRaisesRegex(ValueError, "not in this scope"):
            slice_scope(review, scope["id"], 1000, "forward")
        with self.assertRaisesRegex(ValueError, "forward or backward"):
            slice_scope(review, scope["id"], 1, "incorrect")

    def test_overwrite_kills_previous_definition_and_literals_are_not_registers(self):
        review = revision(b"""<?php
function color() {
    $color = '!0, $0';
    $color = 'green';
    $copy = $color . ' paint';
    return $copy;
}
""")
        scope = named(review, "color")
        self.assertEqual(scope["events"][0]["uses"], [])
        self.assertIn((1, 2, "$color"), links(scope))
        self.assertNotIn((0, 2, "$color"), links(scope))
        self.assertEqual(slice_scope(review, scope["id"], 4, "backward")["indices"], [1, 2, 3, 4])

    def test_loop_fixpoint_includes_initial_and_iterated_definitions(self):
        review = revision(b"""<?php
function count_down($n) {
    while ($n > 0) {
        $n--;
    }
    return $n;
}
""")
        scope = named(review, "count_down")
        decrement = next(event["index"] for event in scope["events"] if event["opcode"] == "PRE_DEC")
        returned = next(event["index"] for event in scope["events"] if event["opcode"] == "RETURN")
        self.assertIn((decrement, decrement, "$n"), links(scope))
        self.assertIn((decrement, returned, "$n"), links(scope))
        self.assertIn((0, returned, "$n"), links(scope))
        self.assertEqual(slice_scope(review, scope["id"], returned, "backward")["indices"], [0, decrement, returned])

    def test_reference_parameter_capture_and_assignment_do_not_infer_other_writes(self):
        review = revision(b"""<?php
function retain(&$current, &$other) {
    $current = 'blue';
    return $other;
}
function hold() {
    $saved = 'yellow';
    return function () use (&$saved) { $result = $saved; return $result; };
}
function keep() {
    $stored = 'red';
    $alias =& $stored;
    $copy = $stored;
    return $copy;
}
""")
        for name in ("retain", "{closure}"):
            with self.subTest(name=name):
                scope = named(review, name)
                self.assertEqual(links(scope), set())
                self.assertIn("reference_context", {diagnostic["code"] for diagnostic in scope["diagnostics"]})
        scope = named(review, "keep")
        self.assertEqual(links(scope), set())
        self.assertTrue(any("ASSIGN_REF" in diagnostic["message"] for diagnostic in scope["diagnostics"]))

    def test_call_and_exception_boundaries_keep_prior_evidence_only(self):
        source = b"""<?php
function format_label($word) { return $word; }
function pick($word) {
    $copy = $word;
    format_label($copy);
    return $copy;
}
function guarded($word) {
    $copy = $word;
    try { $copy = format_label($copy); } finally { echo $copy; }
    return $copy;
}
"""
        review = revision(source, "nested/Protected.php")
        for name in ("pick", "guarded"):
            with self.subTest(name=name):
                scope = named(review, name)
                self.assertIn((0, 1, "$word"), links(scope))
                self.assertFalse(any(edge["use"] > 1 for edge in scope["edges"]))
                self.assertIn("unsupported_value_effect", {diagnostic["code"] for diagnostic in scope["diagnostics"]})
        self.assertIn("unsupported_exception_flow", {item["code"] for item in named(review, "guarded")["diagnostics"]})
        call = next(call for call in review["calls"] if call["caller_key"] == named(review, "pick")["key"])
        span = call["span"]
        self.assertEqual(source[span["start_byte"]:span["end_byte"]], b"format_label")
        self.assertEqual(call["targets"], [named(review, "format_label")["key"]])

    def test_comparison_tracks_scope_bytes_and_opcodes_separately(self):
        old = b"""<?php
function stable() { return 'same'; }
function changing() { return 'old'; }
function removed() { return 'old'; }
$sample = function () { return 'before'; };
"""
        new = b"""<?php

function stable() { return 'same'; }
function changing() { return 'new'; }
function added() { return 'new'; }
$sample = function () { return 'after'; };
"""
        before, after = revision(old), revision(new)
        comparison = compare_reviews(before, after)
        paired = {pair["after"]["name"]: pair for pair in comparison["paired"]}
        self.assertFalse(paired["stable"]["source_changed"])
        self.assertFalse(paired["stable"]["opcode_changed"])
        self.assertTrue(paired["stable"]["file_changed"])
        self.assertTrue(paired["changing"]["source_changed"])
        self.assertTrue(paired["changing"]["opcode_changed"])
        self.assertEqual([item["name"] for item in comparison["added"]], ["added"])
        self.assertEqual([item["name"] for item in comparison["removed"]], ["removed"])
        self.assertEqual([item["name"] for item in comparison["ambiguous"]], ["{closure}"])
        stable = named(after, "stable")
        self.assertEqual(stable["file_sha256"], hashlib.sha256(new).hexdigest())
        span = stable["span"]
        self.assertEqual(stable["source_sha256"], hashlib.sha256(new[span["start_byte"]:span["end_byte"]]).hexdigest())

    def test_work_and_slice_limits_report_incomplete_evidence(self):
        source = b"<?php function pick($word) { $copy = $word; return $copy; }\n"
        with patch("codevisor.analysis.review_model.MAX_WORK", 1):
            scope = named(revision(source), "pick")
        self.assertFalse(scope["edges"])
        self.assertEqual([diagnostic["code"] for diagnostic in scope["diagnostics"]], ["work_limit"])
        review = revision(source)
        with patch("codevisor.analysis.review_model.MAX_SLICE_INSTRUCTIONS", 2):
            selection = slice_scope(review, named(review, "pick")["id"], 2, "backward")
        self.assertEqual(selection["indices"], [1, 2])
        self.assertIn("slice_limit", {diagnostic["code"] for diagnostic in selection["diagnostics"]})
