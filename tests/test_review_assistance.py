import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from codevisor.analysis.control_flow import build_control_flow
from codevisor.analysis.instruction_model import build_model
from codevisor.analysis.review_assistance import build_candidates, build_model_packet
from codevisor.analysis.review_model import build_review_model
from codevisor.analysis.vld import generate_vld


FIXTURES = Path(__file__).parent / "fixtures"


def make_models(source, relative="review.php"):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source)
        listing = Path(generate_vld(path)).read_text(encoding="utf-8")
        instructions = build_model([(relative, source, listing)])
    review = build_review_model(instructions, build_control_flow(instructions))
    return instructions, review


class ReviewAssistanceTests(unittest.TestCase):
    def test_real_vld_request_read_concat_and_echo_is_anchored(self):
        source = (FIXTURES / "potential_taint.php").read_bytes()
        instructions, review = make_models(source, "nested/input.php")
        candidates = build_candidates(instructions, review)
        self.assertEqual(candidates["schema"], 1)
        self.assertEqual(len(candidates["items"]), 1)
        item = candidates["items"][0]
        self.assertEqual(item["path"], "nested/input.php")
        self.assertEqual(item["origin"]["label"], "$_GET read")
        self.assertEqual(item["sink"]["label"], "ECHO at show_input")
        self.assertEqual([step["label"].split()[0] for step in item["steps"]], ["Read", "FETCH_DIM_R", "ASSIGN", "CONCAT", "ASSIGN", "ECHO"])
        self.assertTrue(all(step["line"] for step in item["steps"]))
        packet = build_model_packet(instructions, review, item["scope_id"], candidate_refs=candidates)
        self.assertEqual(packet["scope"]["path"], "nested/input.php")
        self.assertEqual(packet["scope"]["file_sha256"], instructions["sources"][0]["sha256"])
        self.assertEqual(len(packet["candidate_refs"]), 1)
        self.assertTrue(all(anchor["id"].startswith("scope-" + str(item["scope_id"])) for anchor in packet["anchors"]))
        self.assertNotIn("source", packet)
        json.dumps(packet)

    def test_literal_echo_and_post_overwritten_before_echo_do_not_candidate(self):
        source = b"""<?php
function literal() { echo 'plain'; }
function overwritten() {
    $value = $_POST['message'];
    $value = 'safe literal';
    echo $value;
}
function compared() {
    $value = $_GET['message'] == 'expected';
    echo $value;
}
"""
        instructions, review = make_models(source)
        self.assertEqual(build_candidates(instructions, review)["items"], [])

    def test_scope_cutoff_still_reviews_every_admitted_scope(self):
        source = (FIXTURES / "potential_taint.php").read_bytes() + b"\nfunction later() { echo 'safe'; }\n"
        instructions, review = make_models(source)
        with patch("codevisor.analysis.review_assistance.MAX_ANALYSIS_SCOPES", 2):
            candidates = build_candidates(instructions, review)
        self.assertTrue(candidates["truncated"])
        self.assertEqual(len(candidates["items"]), 1)
        self.assertEqual(candidates["items"][0]["sink"]["label"], "ECHO at show_input")

    def test_unsupported_fetch_is_limited_and_does_not_candidate(self):
        source = b"""<?php
function indirect($key) {
    $value = $GLOBALS[$key];
    echo $value;
}
"""
        instructions, review = make_models(source)
        self.assertEqual(build_candidates(instructions, review)["items"], [])
        scope = next(item for item in review["scopes"] if item["name"] == "indirect")
        packet = build_model_packet(instructions, review, scope["id"])
        self.assertTrue(any("local effects are unverified" in message for message in packet["limitations"]))

    def test_packet_accepts_scope_partition_and_caps_anchors(self):
        instructions, review = make_models((FIXTURES / "potential_taint.php").read_bytes())
        scope_id = next(scope["id"] for scope in review["scopes"] if scope["name"] == "show_input")
        with self.subTest("partitioned input"):
            reduced_instructions = {**instructions, "scopes": [scope for scope in instructions["scopes"] if scope["id"] == scope_id]}
            reduced_review = {**review, "scopes": [scope for scope in review["scopes"] if scope["id"] == scope_id]}
            candidates = build_candidates(reduced_instructions, reduced_review)
            packet = build_model_packet(reduced_instructions, reduced_review, scope_id, candidate_refs=candidates)
            self.assertTrue(packet["candidate_refs"])
        from codevisor.analysis import review_assistance
        prior = review_assistance.MAX_PACKET_EVENTS
        review_assistance.MAX_PACKET_EVENTS = 2
        try:
            packet = build_model_packet(instructions, review, scope_id)
        finally:
            review_assistance.MAX_PACKET_EVENTS = prior
        self.assertEqual(len(packet["anchors"]), 2)
        self.assertTrue(packet["truncated"])


if __name__ == "__main__":
    unittest.main()
