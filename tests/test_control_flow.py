"""Hand-checked normal successors on the pinned compile-only toolchain."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from codevisor.analysis.control_flow import build_control_flow
from codevisor.analysis.instruction_model import build_model
from codevisor.analysis.vld import generate_vld


BRANCH = Path(__file__).parent / "fixtures" / "parser_corpus" / "branch.php"
LOOPS = b"""<?php
function cycle($n, $a, $b) {
    $total = 0;
    for ($i = 0; $i < $n; $i++) {
        if ($a || $b) { continue; }
        if ($i === 4 && $b) { return $total; }
        $total += $i;
    }
    do { $total--; } while ($total > 10);
    return $total;
}
function shortChoice($a, $b) {
    return $a ?: $b;
}
"""
FOREACH = b"""<?php
function readItems($items) {
    $total = 0;
    foreach ($items as $item) { $total += $item; }
    return $total;
}
function editItems($items) {
    foreach ($items as &$item) { $item++; }
    return $items;
}
"""
SWITCHES = b"""<?php
function counters($n) {
    switch ($n) {
        case -2: return 'a';
        case 1: return 'b';
        case 2: return 'c';
        case 3: return 'd';
        case 4: return 'e';
        case 5: return 'f';
        default: return 'g';
    }
}
function colors($name) {
    switch ($name) {
        case 'a': return 1;
        case 'b': return 2;
        case 'c': return 3;
        default: return 4;
    }
}
"""
UNSUPPORTED = b"""<?php
function select($id) {
    return match ($id) { 1 => 'a', 2 => 'b', 3 => 'c', default => 'd' };
}
function guard($input) {
    try { return $input; } finally { echo 'done'; }
}
function catcher($input) {
    try { throw new Exception($input); } catch (Exception $error) { return 0; }
}
function nullable($a, $b) {
    return $a ?? $b;
}
"""


class ControlFlowTests(unittest.TestCase):
    def compile_model(self, source):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.php"
            path.write_bytes(source)
            listing = Path(generate_vld(path)).read_text(encoding="utf-8")
        return build_model([(path.name, source, listing)])

    def flows_by_name(self, model):
        flow = build_control_flow(model)
        self.assertEqual(flow["schema"], 1)
        by_name = {}
        for scope, graph in zip(model["scopes"], flow["scopes"], strict=True):
            self.assertEqual((graph["id"], graph["key"]), (scope["id"], scope["key"]))
            indices = [row["index"] for row in scope["instructions"]]
            self.assertEqual(graph["entry"], 0 if 0 in indices else None)
            self.assertEqual(indices, [
                index for b in graph["blocks"] for index in range(b["start"], b["end"] + 1)
            ])
            starts = {b["start"] for b in graph["blocks"]}
            self.assertTrue(all(
                edge["target"] in starts and edge["reason"]
                for block in graph["blocks"] for edge in block["successors"]
            ))
            by_name[scope["name"]] = graph
        return by_name

    def assert_edges(self, graph, index, expected):
        block = next(block for block in graph["blocks"] if block["end"] == index)
        self.assertIsNone(block["terminal"])
        self.assertEqual([
            (edge["kind"], edge["target"], edge["backward"]) for edge in block["successors"]
        ], expected)

    def assert_terminal(self, graph, index, expected):
        block = next(block for block in graph["blocks"] if block["end"] == index)
        self.assertEqual(block["terminal"], expected)
        self.assertEqual(block["successors"], [])

    def test_branch_and_early_returns_have_no_source_order_edges(self):
        model = self.compile_model(BRANCH.read_bytes())
        function = self.flows_by_name(model)["swatch"]
        self.assertEqual([(b["start"], b["end"]) for b in function["blocks"]],
                         [(0, 1), (2, 2), (3, 3), (4, 4), (5, 5)])
        self.assert_edges(function, 1, [("true", 2, False), ("false", 4, False)])
        self.assert_edges(function, 3, [("jump", 5, False)])
        for index in (2, 4, 5):
            self.assert_terminal(function, index, "return")
        self.assertEqual(function["diagnostics"], [])

    def test_short_circuit_and_loop_backedges_keep_their_branch_outcomes(self):
        model = self.compile_model(LOOPS)
        graphs = self.flows_by_name(model)
        cycle = graphs["cycle"]
        self.assert_edges(cycle, 5, [("jump", 17, False)])
        self.assert_edges(cycle, 6, [("true", 8, False), ("false", 7, False)])
        self.assert_edges(cycle, 7, [("fallthrough", 8, False)])
        self.assert_edges(cycle, 9, [("jump", 16, False)])
        self.assert_edges(cycle, 11, [("true", 12, False), ("false", 13, False)])
        self.assert_terminal(cycle, 14, "return")
        self.assert_edges(cycle, 18, [("true", 6, True), ("false", 19, False)])
        self.assert_edges(cycle, 21, [("true", 19, True), ("false", 22, False)])
        self.assert_terminal(cycle, 22, "return")
        self.assertEqual(cycle["diagnostics"], [])
        self.assert_edges(graphs["shortChoice"], 2, [("true", 4, False), ("false", 3, False)])

    def test_foreach_exhaustion_and_backedge_for_value_and_reference_modes(self):
        graphs = self.flows_by_name(self.compile_model(FOREACH))
        for name, setup, fetch, repeat, cleanup in (
            ("readItems", 2, 3, 5, 6), ("editItems", 1, 2, 4, 5),
        ):
            with self.subTest(name=name):
                graph = graphs[name]
                self.assert_edges(graph, setup, [("jump", cleanup, False), ("fallthrough", fetch, False)])
                self.assert_edges(graph, fetch, [("jump", cleanup, False), ("fallthrough", fetch + 1, False)])
                self.assert_edges(graph, repeat, [("jump", fetch, True)])
                self.assertEqual(graph["diagnostics"], [])

    def test_switch_tables_include_default_and_type_fallback(self):
        graphs = self.flows_by_name(self.compile_model(SWITCHES))
        self.assert_edges(graphs["counters"], 1, [
            ("jump", 15, False), ("jump", 16, False), ("jump", 17, False), ("jump", 18, False),
            ("jump", 19, False), ("jump", 20, False), ("jump", 21, False), ("fallthrough", 2, False),
        ])
        self.assert_edges(graphs["colors"], 1, [
            ("jump", 9, False), ("jump", 10, False), ("jump", 11, False), ("jump", 12, False),
            ("fallthrough", 2, False),
        ])
        self.assertEqual(graphs["counters"]["diagnostics"], [])
        self.assertEqual(graphs["colors"]["diagnostics"], [])

    def test_incomplete_match_coalescing_and_exception_transfers_stay_unknown(self):
        model = self.compile_model(UNSUPPORTED)
        graphs = self.flows_by_name(model)
        unsupported = {
            "MATCH": "unsupported_transfer", "COALESCE": "unsupported_transfer",
            "FAST_CALL": "unsupported_exception_flow", "FAST_RET": "unsupported_exception_flow",
            "CATCH": "unsupported_exception_flow", "THROW": "unsupported_exception_flow",
        }
        seen = set()
        for scope in model["scopes"]:
            graph = graphs[scope["name"]]
            for row in scope["instructions"]:
                opcode, index = row["opcode"], row["index"]
                if opcode not in unsupported:
                    continue
                seen.add(opcode)
                self.assert_terminal(graph, index, "unknown")
                self.assertTrue(any(
                    entry["index"] == index and entry["code"] == unsupported[opcode]
                    for entry in graph["diagnostics"]
                ), opcode)
        self.assertEqual(seen, set(unsupported))

    def test_invalid_target_and_opcode_gap_prevent_invented_edges(self):
        model = self.compile_model(BRANCH.read_bytes())
        rows = model["scopes"][-1]["instructions"]
        rows[1]["operands"] = "!0, ->400"
        graph = self.flows_by_name(model)["swatch"]
        self.assert_terminal(graph, 1, "unknown")
        self.assertEqual(graph["diagnostics"][0]["code"], "invalid_branch_target")

        rows.pop(1)
        graph = self.flows_by_name(model)["swatch"]
        self.assert_terminal(graph, 0, "unknown")
        self.assertEqual(graph["diagnostics"][0]["code"], "instruction_gap")

    def test_unknown_opcode_and_missing_entry_have_diagnostics(self):
        model = self.compile_model(BRANCH.read_bytes())
        rows = model["scopes"][-1]["instructions"]
        rows[0]["opcode"] = "UNRECOGNIZED_FIXTURE_OPCODE"
        graph = self.flows_by_name(model)["swatch"]
        self.assert_terminal(graph, 0, "unknown")
        self.assertEqual(graph["diagnostics"][0]["code"], "unsupported_opcode")

        rows.pop(0)
        graph = self.flows_by_name(model)["swatch"]
        self.assertIsNone(graph["entry"])
        self.assertEqual(graph["diagnostics"][0]["code"], "missing_entry")
