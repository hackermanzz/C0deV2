"""State-change confirmation: the watched state must be the sink's own effect, change in the claimed direction,
and not change the same way under the plugin's ordinary use. Regression for pickybooking 1.0.36, where a booking
the anonymous form created for itself was reported as confirming that it could trash posts."""

import json
import os
import unittest

from codevisor.sandbox import confirm_harness as harness
from codevisor.sandbox import confirm_protocol as cp
from tests.test_confirm_harness import RUN, FakeSandbox


def trash_finding(sink="wp_trash_post"):
    return {"id": "F" + "0" * 16, "class": "missing_authorization", "rule": "php.authz.wp_ajax_nopriv",
            "entries": [{"id": "e1", "kind": "wp_ajax_nopriv", "hook": "wp_ajax_nopriv_cvm_book", "route": None,
                         "methods": None, "unauthenticated": True}],
            "sink": {"path": "a.php", "line": 9, "name": sink}}


POST_FIXTURE = {"kind": "create_post", "name": None, "key": None, "value": "target", "value_type": "string",
                "status": "publish"}


def spec(observe, params=None, fixtures=None, baseline=None, **override):
    value = {"template": "wp_ajax", "entry_id": "e1", "role": "anonymous", "action": "cvm_book", "route": None,
             "method": "POST", "shortcode": None, "nonce": None,
             "params": params if params is not None else [{"name": "name", "value": "{{MARKER}}", "location": "body"},
                                                          {"name": "replace", "value": "{{POST_ID}}",
                                                           "location": "body"}],
             "fixtures": fixtures if fixtures is not None else [dict(POST_FIXTURE)],
             "oracle": {"kind": "state_change", "compare_role": None, "observe": observe, "baseline": baseline},
             "rationale": "Test.",
         "manual": {"setup": [], "steps": ["Open {{SITE_URL}}.", "Send the request."], "vulnerable_if": "The marker appears.", "safe_if": "It does not."}, "screenshots": []}
    value.update(override)
    return value


POST_REMOVED = {"type": "post", "name": None, "key": None, "expect": "removed"}
# The spec Claude wrote for pickybooking, with the direction it would have needed to state.
PICKY_COUNT = {"type": "post_count", "name": "picky_booking", "key": None, "expect": "increased"}


class Validation(unittest.TestCase):
    def test_pickybooking_count_is_rejected_for_a_trash_sink(self):
        problem = cp.validate_spec(spec(PICKY_COUNT, fixtures=[], params=[
            {"name": "picky_booking_name", "value": "{{MARKER}}", "location": "body"}]), trash_finding())
        self.assertIn("wp_trash_post", problem)
        self.assertIn("post or post_count", problem)
        self.assertIn("removed or decreased", problem)

    def test_trashed_fixture_post_is_accepted(self):
        self.assertIsNone(cp.validate_spec(spec(POST_REMOVED), trash_finding()))
        decreased = {"type": "post_count", "name": "post", "key": None, "expect": "decreased"}
        self.assertIsNone(cp.validate_spec(spec(decreased), trash_finding()))

    def test_rising_count_needs_a_baseline_for_missing_authorization(self):
        count = {"type": "post_count", "name": "cvm_booking", "key": None, "expect": "increased"}
        params = [{"name": "name", "value": "{{MARKER}}", "location": "body"}]
        problem = cp.validate_spec(spec(count, params=params, fixtures=[]), trash_finding("wp_insert_post"))
        self.assertIn("baseline", problem)
        self.assertIsNone(cp.validate_spec(spec(count, params=params, fixtures=[], baseline=[]),
                                           trash_finding("wp_insert_post")))
        self.assertIsNone(cp.validate_spec(spec(count, params=params, fixtures=[],
                                                baseline=[{"name": "name", "value": None}]),
                                           trash_finding("wp_insert_post")))

    def test_baseline_rules(self):
        finding = trash_finding()
        for baseline, words in (([{"name": "other", "value": "1"}], "names one of the spec's params"),
                                ([{"name": "name", "value": "a"}, {"name": "name", "value": "b"}], "once"),
                                ([{"name": "name", "value": "{{NOPE}}"}], "Unknown placeholder"),
                                ([{"name": "name"}], "names one of the spec's params")):
            self.assertIn(words, cp.validate_spec(spec(POST_REMOVED, baseline=baseline), finding), baseline)
        csrf = dict(trash_finding("update_option"), **{"class": "csrf",
                                                       "entries": [dict(finding["entries"][0], kind="wp_ajax",
                                                                        hook="wp_ajax_cvm_book")]})
        option = {"type": "option", "name": "o", "key": None, "expect": "changed"}
        self.assertIn("only used by", cp.validate_spec(spec(option, role="administrator", baseline=[]), csrf))
        xss = {"id": "F" + "0" * 16, "class": "xss", "entries": finding["entries"]}
        marker = spec(None, params=[{"name": "q", "value": "{{MARKER_TAG}}", "location": "body"}], fixtures=[])
        marker["oracle"] = {"kind": "html_marker", "compare_role": None, "observe": None, "baseline": []}
        self.assertIn("only used by", cp.validate_spec(marker, xss))

    def test_observe_shape_and_direction(self):
        finding = trash_finding("wpdb->delete")  # unconstrained sink
        cases = (({"type": "post", "name": None, "key": None}, "expect"),
                 ({"type": "post_count", "name": None, "key": None, "expect": "increased"}, "post type"),
                 ({"type": "post_count", "name": "Bad Type", "key": None, "expect": "increased"}, "post type"),
                 ({"type": "post_count", "name": "post", "key": "x y", "expect": "decreased"}, "status"),
                 ({"type": "post_count", "name": "post", "key": None, "expect": "changed"}, "increased, decreased"),
                 ({"type": "option", "name": "o", "key": None, "expect": "increased"}, "changed, removed"),
                 ({"type": "post", "name": None, "key": "2", "expect": "removed"}, "1-based"),
                 ({"type": "post", "name": "x", "key": None, "expect": "removed"}, "name must be null"),
                 ({"type": "file", "name": "/etc/passwd", "key": None, "expect": "changed"}, "MARKER_WRITE"))
        for observe, words in cases:
            problem = cp.validate_spec(spec(observe, baseline=[] if observe.get("expect") == "increased" else None),
                                       finding)
            self.assertIsNotNone(problem, observe)
            self.assertIn(words, problem, observe)

    def test_post_observation_and_post_id_need_a_post_fixture(self):
        option_fixture = {"kind": "set_option", "name": "o", "key": None, "value": "1", "value_type": "string",
                          "status": None}
        self.assertIn("{{POST_ID}}", cp.validate_spec(spec(POST_REMOVED, fixtures=[option_fixture]),
                                                      trash_finding()))
        no_id = [{"name": "name", "value": "{{MARKER}}", "location": "body"}]
        self.assertIn("post fixture", cp.validate_spec(spec(POST_REMOVED, params=no_id, fixtures=[option_fixture]),
                                                       trash_finding()))
        second = dict(POST_REMOVED, key="2")
        self.assertIsNone(cp.validate_spec(spec(second, fixtures=[option_fixture, dict(POST_FIXTURE)]),
                                           trash_finding()))
        self.assertEqual(cp.observed_post(spec(second, fixtures=[option_fixture, dict(POST_FIXTURE)])), 1)
        self.assertEqual(cp.observed_post(spec(POST_REMOVED, fixtures=[option_fixture, dict(POST_FIXTURE)])), 1)

    def test_post_id_is_not_a_marker_and_not_for_fixture_content(self):
        finding = {"id": "F" + "0" * 16, "class": "xss", "entries": trash_finding()["entries"]}
        only_id = spec(None, params=[{"name": "q", "value": "{{POST_ID}}", "location": "body"}])
        only_id["oracle"] = {"kind": "html_marker", "compare_role": None, "observe": None}
        self.assertIn("marker placeholder", cp.validate_spec(only_id, finding))
        in_fixture = spec(POST_REMOVED, fixtures=[dict(POST_FIXTURE, value="{{POST_ID}}")])
        self.assertIn("marker placeholders", cp.validate_spec(in_fixture, trash_finding()))

    def test_schema_and_prompt_carry_the_rules(self):
        oracle = cp.spec_schema()["properties"]["oracle"]
        self.assertIn("baseline", oracle["required"])
        observe = oracle["properties"]["observe"]["anyOf"][0]
        self.assertEqual(observe["required"], ["type", "name", "key", "expect"])
        self.assertEqual(observe["properties"]["expect"]["enum"], list(cp.EXPECTATIONS))
        self.assertIn("post", observe["properties"]["type"]["enum"])
        request = {"finding": trash_finding(), "rejections": []}  # already in finding_digest's shape
        prompt = cp.spec_prompt(request)
        self.assertIn("Sink: wp_trash_post at a.php:9.", prompt)
        self.assertIn("observes post or post_count with expect removed or decreased", prompt)
        self.assertIn("{{POST_ID}}", prompt)
        self.assertIn("creates for itself", cp.SPEC_SYSTEM)


class StatefulSandbox(FakeSandbox):
    """Live-count model of a booking plugin: posts are {id: {type, status}}."""

    def __init__(self, handler):
        super().__init__(None)
        self.posts = {7: {"type": "post", "status": "publish"}}
        self.observed = []
        self.handler = lambda request: handler(self, request)

    def wp_eval(self, php, payload=None):
        if php is harness.PHP_FIXTURES:
            self.evals.append((php, payload))
            rows = []
            for item in payload["fixtures"]:
                post_id = max(self.posts) + 1
                self.posts[post_id] = {"type": "post", "status": item.get("status") or "publish",
                                       "author": payload["author"]}
                rows.append({"kind": item["kind"], "id": post_id})
            return "@@CVM@@" + json.dumps(rows)
        if php is harness.PHP_OBSERVE:
            self.evals.append((php, payload))
            self.observed.append(payload)
            if payload["type"] == "post":
                post = self.posts.get(payload["id"])
                return "@@CVM@@" + json.dumps({"v": None if post is None else {"status": post["status"]}})
            live = [p for p in self.posts.values() if p["type"] == payload["name"]
                    and (p["status"] == payload["key"] if payload["key"] else p["status"] != "trash")]
            return "@@CVM@@" + json.dumps({"v": len(live)})
        return super().wp_eval(php, payload)

    def book(self, request):
        self.posts[max(self.posts) + 1] = {"type": "cvm_booking", "status": "private"}


def safe_form(sandbox, request):
    sandbox.book(request)  # every request saves a booking; nothing else is touched
    return {"status": 200, "headers": {}, "body": '{"echo":5}', "error": None}


def trashing_form(sandbox, request):
    sandbox.book(request)
    target = int((request["body"] or {}).get("replace") or 0)
    if target in sandbox.posts:
        sandbox.posts[target]["status"] = "trash"
    return {"status": 200, "headers": {}, "body": '{"echo":5}', "error": None}


class HarnessFlow(unittest.TestCase):
    def test_booking_side_effect_does_not_confirm_trash_finding(self):
        sandbox = StatefulSandbox(safe_form)
        result = harness.run_test(sandbox, spec(POST_REMOVED), trash_finding(), RUN)
        self.assertEqual((result["result"], result["reason"]), ("not_reproduced", "oracle_silent"))
        self.assertEqual(len([p for p in sandbox.posts.values() if p["type"] == "cvm_booking"]), 1)
        self.assertEqual([r["label"] for r in sandbox.requests], ["marker"])
        oracle = json.loads(result["evidence"]["oracle.json"])
        self.assertEqual((oracle["expect"], oracle["before"], oracle["after"]),
                         ("removed", {"status": "publish"}, {"status": "publish"}))

    def test_trashing_the_fixture_post_confirms(self):
        sandbox = StatefulSandbox(trashing_form)
        result = harness.run_test(sandbox, spec(POST_REMOVED), trash_finding(), RUN)
        self.assertEqual((result["result"], result["reason"]), ("confirmed", "oracle_observed"))
        fixture_payload = next(p for php, p in sandbox.evals if php is harness.PHP_FIXTURES)
        self.assertEqual(fixture_payload["author"], 1)
        self.assertEqual(sandbox.requests[0]["body"]["replace"], "8")
        self.assertEqual({p["id"] for p in sandbox.observed}, {8})
        self.assertIn("Fixture post #8, expected to be removed", result["detail"])
        self.assertIn("status publish to status trash", result["detail"])
        values = json.loads(result["evidence"]["fixtures.json"])["values"]
        self.assertEqual(values["POST_ID"], "8")
        self.assertTrue(any(item["label"] == "Watched" for item in result["observations"]))

    def test_ordinary_booking_baseline_explains_a_rising_count(self):
        count = {"type": "post_count", "name": "cvm_booking", "key": None, "expect": "increased"}
        params = [{"name": "name", "value": "{{MARKER}}", "location": "body"}]
        sandbox = StatefulSandbox(safe_form)
        result = harness.run_test(sandbox, spec(count, params=params, fixtures=[], baseline=[]),
                                  trash_finding("wp_insert_post"), RUN)
        self.assertEqual((result["result"], result["reason"]), ("not_reproduced", "control_matched"))
        self.assertEqual([r["label"] for r in sandbox.requests], ["baseline", "marker"])
        self.assertNotEqual(sandbox.requests[0]["body"]["name"], sandbox.requests[1]["body"]["name"])
        self.assertEqual([p["name"] for p in sandbox.observed], ["cvm_booking"] * 3)

    def test_baseline_overrides_and_omissions(self):
        count = {"type": "post_count", "name": "cvm_booking", "key": None, "expect": "increased"}
        params = [{"name": "name", "value": "{{MARKER}}", "location": "body"},
                  {"name": "force", "value": "1", "location": "body"},
                  {"name": "mode", "value": "admin", "location": "body"}]

        def form(sandbox, request):
            if (request["body"] or {}).get("force") == "1":  # only the claimed path creates a post
                sandbox.book(request)
            return {"status": 200, "headers": {}, "body": "ok", "error": None}
        sandbox = StatefulSandbox(form)
        result = harness.run_test(sandbox, spec(count, params=params, fixtures=[],
                                                baseline=[{"name": "force", "value": None},
                                                          {"name": "mode", "value": "guest"}]),
                                  trash_finding("wp_insert_post"), RUN)
        baseline, marker = sandbox.requests
        self.assertNotIn("force", baseline["body"])
        self.assertEqual((baseline["body"]["mode"], marker["body"]["mode"], marker["body"]["force"]),
                         ("guest", "admin", "1"))
        self.assertEqual((result["result"], result["reason"]), ("confirmed", "oracle_observed"))
        self.assertIn("from 0 to 1", result["detail"])

    def test_baseline_transport_error_is_a_harness_error(self):
        count = {"type": "post_count", "name": "cvm_booking", "key": None, "expect": "increased"}
        params = [{"name": "name", "value": "{{MARKER}}", "location": "body"}]
        sandbox = StatefulSandbox(lambda s, r: {"status": None, "headers": {}, "body": "", "error": "boom"})
        result = harness.run_test(sandbox, spec(count, params=params, fixtures=[], baseline=[]),
                                  trash_finding("wp_insert_post"), RUN)
        self.assertEqual((result["result"], result["reason"]), ("harness_error", "sandbox_failed"))

    def test_missing_post_fixture_id_is_a_harness_error(self):
        class NoId(StatefulSandbox):
            def wp_eval(self, php, payload=None):
                if php is harness.PHP_FIXTURES:
                    return "@@CVM@@" + json.dumps([{"kind": "create_post", "id": None}])
                return super().wp_eval(php, payload)
        result = harness.run_test(NoId(trashing_form), spec(POST_REMOVED), trash_finding(), RUN)
        self.assertEqual((result["result"], result["reason"]), ("harness_error", "sandbox_failed"))
        self.assertIn("post fixture", result["detail"])

    def test_fixture_replay_matches_expected(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "confirm", "cvm-public-form",
                            "expected.json")
        with open(path, encoding="utf-8") as handle:
            doc = json.load(handle)
        for handler, variant in ((trashing_form, "vulnerable"), (safe_form, "sanitized")):
            result = harness.run_test(StatefulSandbox(handler), doc["spec"], doc["finding"], RUN)
            self.assertEqual({"result": result["result"], "reason": result["reason"]},
                             doc["variants"][variant]["expected"], variant)


if __name__ == "__main__":
    unittest.main()
