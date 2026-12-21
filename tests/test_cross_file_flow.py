"""Compile benign multi-file fixtures and check exact flow endpoints."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from codevisor.analysis.control_flow import build_control_flow
from codevisor.analysis.cross_file_flow import build_cross_file_leads
from codevisor.analysis.instruction_model import build_model
from codevisor.analysis.review_assistance import request_reference_counts
from codevisor.analysis.review_model import build_review_model
from codevisor.analysis.vld import generate_vld


def analyze(files):
    with TemporaryDirectory() as directory:
        inputs = []
        for relative, text in files.items():
            source = Path(directory) / relative
            source.parent.mkdir(parents=True, exist_ok=True)
            content = text.encode("utf-8")
            source.write_bytes(content)
            listing = Path(generate_vld(source)).read_text(encoding="utf-8")
            inputs.append((relative, content, listing))
        model = build_model(inputs)
    control_flow = build_control_flow(model)
    return model, build_cross_file_leads(model, control_flow, build_review_model(model, control_flow))


def trace(files):
    return analyze(files)[1][0]


class CrossFileFlowTests(unittest.TestCase):
    def test_namespaced_static_method_arguments_and_returns_cross_files(self):
        model, (leads, truncated, coverage) = analyze({
            "input.php": """<?php
namespace Demo;
function Prepare() {
    $color = $_GET['color'];
    Badge :: show($color);
    $caption = \\Demo\\Badge::caption();
    echo $caption;
}
""",
            "output.php": """<?php
namespace Demo;
class Badge {
    public static function show($caption) { echo $caption; }
    public static function caption() { return $_POST['caption']; }
}
""",
        })
        self.assertFalse(truncated)
        self.assertEqual(coverage, {"resolved_cross_file_calls": 2, "eligible_cross_file_calls": 2})
        self.assertEqual(model["calls"][0]["spelling"], "Badge :: show")
        self.assertEqual(request_reference_counts(model), {"$_GET": 1, "$_POST": 1})
        endpoints = {(lead["origin"]["path"], lead["origin"]["line"], lead["sink"]["path"], lead["sink"]["line"])
                     for lead in leads}
        self.assertEqual(endpoints, {("input.php", 4, "output.php", 4), ("output.php", 5, "input.php", 7)})

    def test_named_static_call_leaves_input_visible_without_a_traced_frame(self):
        model, (leads, _, coverage) = analyze({
            "input.php": """<?php
function Prepare() {
    $color = $_GET['color'];
    Badge::show(caption: $color);
}
""",
            "output.php": """<?php
class Badge {
    public static function show($caption) { echo $caption; }
}
""",
        })
        self.assertEqual(leads, [])
        self.assertEqual(coverage, {"resolved_cross_file_calls": 1, "eligible_cross_file_calls": 0})
        self.assertEqual(request_reference_counts(model), {"$_GET": 1})

    def test_arg_and_return_paths_have_exact_distinct_endpoints(self):
        leads = trace({
            "input.php": """<?php
function Intake() {
    $paper = $_GET['paper'];
    Deliver($paper);
    $label = GetLabel();
    echo $label;
}
""",
            "output.php": """<?php
function Deliver($paper) {
    echo $paper;
}
function GetLabel() {
    return $_POST['label'];
}
""",
        })
        self.assertEqual(
            {(lead["origin"]["path"], lead["origin"]["line"], lead["sink"]["path"], lead["sink"]["line"])
             for lead in leads},
            {("input.php", 3, "output.php", 3), ("output.php", 6, "input.php", 6)},
        )
        self.assertTrue(all(lead["origin"]["scope_id"] != lead["sink"]["scope_id"] for lead in leads))
        reasons = [step["reason"] for lead in leads for step in lead["steps"]]
        self.assertTrue(any("Positional argument 1" in reason for reason in reasons))
        self.assertTrue(any("matched call result" in reason for reason in reasons))

    def test_returns_do_not_cross_into_a_different_callers_result(self):
        leads = trace({
            "first.php": """<?php
function Intake() {
    $paper = $_GET['paper'];
    $discard = LabelValue($paper);
}
""",
            "another.php": """<?php
function Display() {
    $fixed = LabelValue('fixed');
    echo $fixed;
}
""",
            "value.php": "<?php\nfunction LabelValue($value) { return $value; }\n",
        })
        self.assertEqual(leads, [])

    def test_named_and_ambiguous_calls_do_not_create_value_edges(self):
        sender = """<?php
function Intake() {
    $paper = $_GET['paper'];
    Deliver(Paper: $paper);
}
"""
        receiver = "<?php\nfunction Deliver($Paper) { echo $Paper; }\n"
        self.assertEqual(trace({"origin.php": sender, "output.php": receiver}), [])
        self.assertEqual(trace({"origin.php": sender.replace("Paper: ", ""),
                                "one.php": receiver, "two.php": receiver}), [])

    def test_multiple_boundaries_preserve_call_context(self):
        leads = trace({
            "input.php": """<?php
function Intake() {
    $paper = $_GET['paper'];
    $label = LabelValue($paper);
    Deliver($label);
}
""",
            "value.php": "<?php\nfunction LabelValue($paper) { return 'Tag: ' . $paper; }\n",
            "output.php": "<?php\nfunction Deliver($paper) { echo $paper; }\n",
        })
        self.assertEqual(len(leads), 1)
        self.assertIn("value.php", {step["path"] for step in leads[0]["steps"]})
        self.assertEqual(leads[0]["sink"]["path"], "output.php")

    def test_positional_arguments_only_reach_the_corresponding_parameter(self):
        files = {
            "input.php": """<?php
function Intake() {
    $paper = $_GET['paper'];
    Deliver('fixed', $paper);
}
""",
            "output.php": "<?php\nfunction Deliver($first, $second) { echo $first; }\n",
        }
        self.assertEqual(trace(files), [])
        files["output.php"] = files["output.php"].replace("echo $first", "echo $second")
        leads = trace(files)
        self.assertEqual(len(leads), 1)
        self.assertTrue(any("Positional argument 2" in step["reason"] for step in leads[0]["steps"]))
