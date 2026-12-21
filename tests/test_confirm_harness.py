import json
import re
import subprocess
import unittest

from codevisor.sandbox import confirm_harness as harness
from codevisor.sandbox import confirm_protocol

RUN = "a" * 32


class FakeSandbox:
    """Duck-typed sandbox: records calls and answers each wp_eval from the PHP constant it receives."""

    base_url = "http://wp"

    def __init__(self, handler=None):
        self.users = {"subscriber": 3, "administrator": 1, "editor": 2}
        self.evals, self.requests, self.files, self.marks = [], [], {}, 0
        self.handler = handler or (lambda request: {"status": 200, "headers": {}, "body": "", "error": None})
        self.option = "initial"
        self.hits, self.log_text = [], ""
        self.raise_on_eval = None

    def wp_eval(self, php, payload=None):
        self.evals.append((php, payload))
        if self.raise_on_eval:
            raise self.raise_on_eval
        if php is harness.PHP_FIXTURES:
            rows = [{"kind": item["kind"], "id": 40 + index} for index, item in enumerate(payload["fixtures"])]
            return "notice\n@@CVM@@" + json.dumps(rows)
        if php is harness.PHP_SESSIONS:
            out = {}
            for session in payload["sessions"]:
                uid = session["user"]
                out[session["role"]] = {
                    "cookies": {"wordpress_x": "AUTH%d" % uid, "wordpress_logged_in_x": "LI%d" % uid} if uid else [],
                    "nonces": {action: "N%d%s" % (uid, action) for action in session["actions"]} or []}
            return "@@CVM@@" + json.dumps(out)
        if php is harness.PHP_OBSERVE:
            return "@@CVM@@" + json.dumps({"v": self.option})
        if php is harness.PHP_SCRATCH:
            for item in payload["files"]:
                self.files[item["path"]] = item["content"].encode()
            return "@@CVM@@" + json.dumps({"ok": True})
        raise AssertionError("unexpected PHP")

    def http(self, requests):
        self.requests.extend(requests)
        return [self.handler(request) for request in requests]

    def read_file(self, path):
        return self.files.get(path)

    def mark_query_log(self):
        self.marks += 1

    def query_log(self):
        return self.log_text

    def listener_hits(self):
        return self.hits

    def screenshot(self, item):
        self.shots = getattr(self, "shots", []) + [item]
        if getattr(self, "shot_error", None):
            raise self.shot_error
        return {"label": item["label"], "status": 200, "path": (item.get("request") or {}).get("path"),
                "png": "iVBORw0KGgo=", "error": None}


def entry(kind="wp_ajax_nopriv", hook="wp_ajax_nopriv_cvm_x", route=None, methods=None):
    return {"id": "e1", "kind": kind, "hook": hook, "route": route, "methods": methods, "unauthenticated": True}


def make_spec(**override):
    spec = {"template": "wp_ajax", "entry_id": "e1", "role": "anonymous", "action": "cvm_x", "route": None,
            "method": "POST", "shortcode": None, "nonce": None,
            "params": [{"name": "q", "value": "{{MARKER}}", "location": "body"}], "fixtures": [],
            "oracle": {"kind": "html_marker", "compare_role": None, "observe": None}, "rationale": "Test.",
         "manual": {"setup": [], "steps": ["Open {{SITE_URL}}.", "Send the request."], "vulnerable_if": "The marker appears.", "safe_if": "It does not."}, "screenshots": []}
    spec.update(override)
    return spec


def finding(cls="xss", **kw):
    return {"id": "F" + "0" * 16, "class": cls, "entries": [entry(**kw)]}


def respond(body):
    return lambda request: {"status": 200, "headers": {"content-type": "text/html"}, "body": body(request),
                            "error": None}


def sent_value(request, name="q"):
    return (request["body"] or {}).get(name) or request["query"].get(name)


class Templates(unittest.TestCase):
    def test_wp_ajax_marker_expanded_and_control_differs(self):
        sandbox = FakeSandbox(respond(lambda r: "<p>%s</p>" % sent_value(r)))
        result = harness.run_test(sandbox, make_spec(), finding(), RUN)
        control, marker = sandbox.requests
        self.assertEqual(control["path"], "/wp-admin/admin-ajax.php")
        self.assertEqual(control["method"], "POST")
        self.assertEqual(marker["body"]["action"], "cvm_x")
        self.assertRegex(marker["body"]["q"], r"^cvm[0-9a-f]{16}$")
        self.assertRegex(control["body"]["q"], r"^cvm[0-9a-f]{16}$")
        self.assertNotEqual(control["body"]["q"], marker["body"]["q"])
        self.assertEqual(result["result"], "not_reproduced")  # token echoed, but not the element

    def test_admin_post_get_moves_params_to_query(self):
        sandbox = FakeSandbox()
        spec = make_spec(template="admin_post", method="GET")
        harness.run_test(sandbox, spec, finding(kind="admin_post_nopriv", hook="admin_post_nopriv_cvm_x"), RUN)
        request = sandbox.requests[-1]
        self.assertEqual(request["path"], "/wp-admin/admin-post.php")
        self.assertEqual(request["query"]["action"], "cvm_x")
        self.assertIn("q", request["query"])
        self.assertIsNone(request["body"])

    def test_rest_route_template_and_nonce_header(self):
        sandbox = FakeSandbox()
        spec = make_spec(template="rest_route", action=None, route="/cvm/v1/save", role="subscriber",
                         params=[{"name": "value", "value": "{{MARKER}}", "location": "json"},
                                 {"name": "s", "value": "x", "location": "query"}],
                         oracle={"kind": "state_change", "compare_role": None,
                                 "observe": {"type": "option", "name": "cvm_rest_flag", "key": None,
                                             "expect": "changed"}})
        harness.run_test(sandbox, spec, finding("missing_authorization", kind="rest_route", hook=None,
                                                route="/cvm/v1/save", methods=["POST"]), RUN)
        request = sandbox.requests[0]
        self.assertEqual(request["path"], "/index.php")
        self.assertEqual(request["query"], {"rest_route": "/cvm/v1/save", "s": "x"})
        self.assertEqual(request["headers"]["X-WP-Nonce"], "N3wp_rest")
        self.assertRegex(request["json"]["value"], r"^cvm")
        self.assertEqual(request["cookies"]["wordpress_x"], "AUTH3")

    def test_rest_route_pretty_permalinks(self):
        sandbox = FakeSandbox()
        sandbox.pretty_permalinks = True
        spec = make_spec(template="rest_route", action=None, route="/cvm/v1/save", method="GET",
                         oracle={"kind": "html_marker", "compare_role": None, "observe": None})
        harness.run_test(sandbox, spec, finding(kind="rest_route", hook=None, route="/cvm/v1/save"), RUN)
        self.assertEqual(sandbox.requests[0]["path"], "/wp-json/cvm/v1/save")

    def test_shortcode_post_and_get(self):
        sandbox = FakeSandbox()
        spec = make_spec(template="shortcode_render", action=None, shortcode="cvm_echo", method="GET",
                         params=[{"name": "text", "value": 'say "{{MARKER_TAG}}" [x]', "location": "attribute"}])
        harness.run_test(sandbox, spec, finding(kind="shortcode", hook="cvm_echo"), RUN)
        php, payload = sandbox.evals[-2] if sandbox.evals[-1][0] is harness.PHP_SESSIONS else next(
            item for item in sandbox.evals if item[0] is harness.PHP_FIXTURES)
        post = payload["fixtures"][-1]
        self.assertEqual(post["status"], "publish")
        self.assertTrue(post["value"].startswith('[cvm_echo text="say &quot;<cvm-'), post["value"])
        self.assertIn("&#91;x&#93;", post["value"])
        self.assertEqual(sandbox.requests[0]["method"], "GET")
        control_post, marker_post = payload["fixtures"][-2:]
        self.assertNotEqual(control_post["value"], marker_post["value"])
        self.assertEqual([item["query"] for item in sandbox.requests[:2]], [{"p": "40"}, {"p": "41"}])

    def test_shortcode_requests_use_permalinks(self):
        class PermalinkSandbox(FakeSandbox):
            def wp_eval(self, php, payload=None):
                output = super().wp_eval(php, payload)
                if php is harness.PHP_FIXTURES:
                    rows = json.loads(output.split("@@CVM@@")[1])
                    for row in rows:
                        row["path"] = "/2026/12/16/cvm-fixture-%d/" % row["id"]
                    return "@@CVM@@" + json.dumps(rows)
                return output

        sandbox = PermalinkSandbox()
        spec = make_spec(template="shortcode_render", action=None, shortcode="cvm_echo", method="GET",
                         params=[{"name": "text", "value": "{{MARKER_TAG}}", "location": "attribute"}])
        harness.run_test(sandbox, spec, finding(kind="shortcode", hook="cvm_echo"), RUN)
        self.assertEqual([(item["path"], item["query"]) for item in sandbox.requests[:2]],
                         [("/2026/12/16/cvm-fixture-40/", {}), ("/2026/12/16/cvm-fixture-41/", {})])

    def test_marker_only_in_fixture_skips_identical_control(self):
        sandbox = FakeSandbox()
        spec = make_spec(params=[{"name": "s", "value": "Secret body", "location": "query"}],
                         fixtures=[{"kind": "create_protected_post", "name": None, "key": None,
                                    "value": "Secret body {{MARKER}}", "value_type": "string", "status": None}],
                         oracle={"kind": "differential_content", "compare_role": "administrator", "observe": None})
        harness.run_test(sandbox, spec, finding(cls="protected_content_exposure"), RUN)
        self.assertEqual([item["label"] for item in sandbox.requests], ["marker", "compare"])

    def test_shortcode_attribute_escape(self):
        self.assertEqual(harness.shortcode_markup("t", [("a-b", 'x"y]\n')]), '[t a-b="x&quot;y&#93; "]')


class SafetyAndEvidence(unittest.TestCase):
    def test_values_never_interpolated_into_php(self):
        sandbox = FakeSandbox()
        spec = make_spec(fixtures=[
            {"kind": "set_option", "name": "cvm_opt", "key": None, "value": "'; system('x'); //", "value_type": "string",
             "status": None},
            {"kind": "create_post", "name": None, "key": None, "value": "{{MARKER}}", "value_type": "string",
             "status": "publish"}])
        harness.run_test(sandbox, spec, finding(), RUN)
        for php, payload in sandbox.evals:
            self.assertIn(php, (harness.PHP_FIXTURES, harness.PHP_SESSIONS, harness.PHP_OBSERVE, harness.PHP_SCRATCH))
        payload = next(p for php, p in sandbox.evals if php is harness.PHP_FIXTURES)
        self.assertEqual(payload["fixtures"][0]["value"], "'; system('x'); //")
        self.assertRegex(payload["fixtures"][1]["value"], r"^cvm[0-9a-f]{16}$")

    def test_php_constants_have_no_format_slots(self):
        for php in (harness.PHP_FIXTURES, harness.PHP_SESSIONS, harness.PHP_OBSERVE, harness.PHP_SCRATCH):
            self.assertIn("json_decode(stream_get_contents(STDIN), true)", php)
            # %s only as $wpdb->prepare slots, which bind the decoded payload's values.
            self.assertNotIn("%s", re.sub(r"\$wpdb->prepare\(\"[^\"]*\"", "", php))

    def test_cookies_redacted_and_evidence_names(self):
        sandbox = FakeSandbox(respond(lambda r: "x" * 300000))
        spec = make_spec(role="subscriber")
        result = harness.run_test(sandbox, spec, finding(), RUN)
        evidence = result["evidence"]
        self.assertEqual(sorted(evidence), ["fixtures.json", "oracle.json", "requests/01-control.json",
                                            "requests/02-marker.json", "screenshots/01-marker-response.png",
                                            "spec.json", "transcript.json"])
        self.assertNotIn("AUTH3", evidence["transcript.json"])
        self.assertNotIn("LI3", evidence["transcript.json"])
        shown = json.loads(evidence["requests/02-marker.json"])
        self.assertEqual(set(shown["request"]["cookies"].values()), {"<redacted>"})
        self.assertNotIn("AUTH3", evidence["requests/02-marker.json"])
        self.assertEqual(len(shown["response"]["body"]), 256 * 1024)
        self.assertTrue(shown["response"]["body_truncated"])
        for item in result["observations"]:
            self.assertLessEqual(len(item["text"]), 400)
        self.assertLessEqual(len(result["observations"]), 12)

    def test_nonce_flow_for_roles(self):
        sandbox = FakeSandbox()
        nonce = {"action": "my_action", "param": "_wpnonce"}
        spec = make_spec(role="subscriber", nonce=nonce,
                         oracle={"kind": "differential_content", "compare_role": "administrator", "observe": None})
        harness.run_test(sandbox, spec, finding("protected_content_exposure"), RUN)
        sessions = next(p for php, p in sandbox.evals if php is harness.PHP_SESSIONS)["sessions"]
        self.assertEqual([(s["role"], s["user"], s["actions"]) for s in sessions],
                         [("subscriber", 3, ["my_action"]), ("administrator", 1, ["my_action"])])
        control, marker, compare = sandbox.requests
        self.assertEqual(marker["body"]["_wpnonce"], "N3my_action")
        self.assertEqual(compare["body"]["_wpnonce"], "N1my_action")
        self.assertEqual(compare["cookies"]["wordpress_x"], "AUTH1")

    def test_anonymous_nonce_uses_user_zero(self):
        sandbox = FakeSandbox()
        spec = make_spec(nonce={"action": "n", "param": "nonce"})
        harness.run_test(sandbox, spec, finding(), RUN)
        sessions = next(p for php, p in sandbox.evals if php is harness.PHP_SESSIONS)["sessions"]
        self.assertEqual(sessions[0]["user"], 0)
        self.assertEqual(sandbox.requests[1]["body"]["nonce"], "N0n")
        self.assertEqual(sandbox.requests[1]["cookies"], {})

    def test_csrf_sends_no_nonce(self):
        sandbox = FakeSandbox()
        spec = make_spec(role="administrator", oracle={"kind": "state_change", "compare_role": None,
                                                        "observe": {"type": "option", "name": "o", "key": None,
                                                                    "expect": "changed"}})
        harness.run_test(sandbox, spec, finding("csrf", kind="wp_ajax", hook="wp_ajax_cvm_x"), RUN)
        self.assertNotIn("nonce", json.dumps(sandbox.requests))

    def test_exception_becomes_harness_error(self):
        sandbox = FakeSandbox()
        sandbox.raise_on_eval = RuntimeError("boom " * 200)
        result = harness.run_test(sandbox, make_spec(), finding(), RUN)
        self.assertEqual((result["result"], result["reason"]), ("harness_error", "sandbox_failed"))
        self.assertLessEqual(len(result["detail"]), 500)

    def test_timeout_maps_to_timeout(self):
        sandbox = FakeSandbox()
        sandbox.raise_on_eval = subprocess.TimeoutExpired("wp", 5)
        self.assertEqual(harness.run_test(sandbox, make_spec(), finding(), RUN)["reason"], "timeout")

    def test_rejected_spec(self):
        result = harness.run_test(FakeSandbox(), make_spec(action="wrong"), finding(), RUN)
        self.assertEqual((result["result"], result["reason"]), ("not_testable", "spec_rejected"))

    def test_transport_error_on_marker_request(self):
        sandbox = FakeSandbox(lambda r: {"status": None, "headers": {}, "body": "", "error": "TimeoutError: timed out"})
        result = harness.run_test(sandbox, make_spec(), finding(), RUN)
        self.assertEqual((result["result"], result["reason"]), ("harness_error", "timeout"))

    def test_every_result_is_valid_under_protocol(self):
        for body in ("", "ok"):
            result = harness.run_test(FakeSandbox(respond(lambda r, b=body: b)), make_spec(), finding(), RUN)
            self.assertIn(result["reason"], confirm_protocol.REASONS[result["result"]])
            confirm_protocol.make_result(RUN, result["result"], result["reason"], result["detail"],
                                         observations=result["observations"])


class OracleFlows(unittest.TestCase):
    def test_xss_confirmed_when_element_echoed(self):
        spec = make_spec(params=[{"name": "q", "value": "{{MARKER_TAG}}", "location": "body"}])
        sandbox = FakeSandbox(respond(lambda r: "<p>%s</p>" % r["body"]["q"]))
        result = harness.run_test(sandbox, spec, finding(), RUN)
        self.assertEqual((result["result"], result["reason"]), ("confirmed", "oracle_observed"))

    def test_differential_confirmed(self):
        spec = make_spec(oracle={"kind": "differential_content", "compare_role": "administrator", "observe": None},
                         fixtures=[{"kind": "create_protected_post", "name": None, "key": None, "value": "{{MARKER}}",
                                    "value_type": "string", "status": None}])
        marker = {}

        def handler(request):
            body = request["body"]["q"]
            return {"status": 200, "headers": {}, "body": "[%s]" % body if "q" in request["body"] else "", "error": None}
        sandbox = FakeSandbox(handler)
        result = harness.run_test(sandbox, spec, finding("protected_content_exposure"), RUN)
        self.assertEqual(result["result"], "confirmed")
        fixture = json.loads(result["evidence"]["fixtures.json"])
        self.assertTrue(fixture["fixtures"][0]["password"])

    def test_query_log_marks_before_marker_request(self):
        spec = make_spec(params=[{"name": "q", "value": "{{MARKER_SQL}}", "location": "body"}],
                         oracle={"kind": "query_log", "compare_role": None, "observe": None})
        sandbox = FakeSandbox()
        order = []
        sandbox.mark_query_log = lambda: order.append("mark")
        original = sandbox.handler
        sandbox.handler = lambda r: (order.append("request"), original(r))[1]

        def log():
            marker = re.search(r"(cvm[0-9a-f]{16})'", json.dumps(sandbox.requests[-1]["body"])).group(1)
            return "1 Query\tSELECT 1 WHERE a LIKE '%%%s'/*%s*/%%'\n" % (marker, marker)
        sandbox.query_log = log
        result = harness.run_test(sandbox, spec, finding("sqli"), RUN)
        self.assertEqual(order, ["request", "mark", "request"])
        self.assertEqual(result["result"], "confirmed")
        self.assertIn("logs/query.log", result["evidence"])

    def crashing(self, sandbox, when):
        """Handler that logs a fatal like the probe mu-plugin for the requests `when` picks (count from 1)."""
        fatal = b'Uncaught Error: Undefined constant "WPLANG" in /var/www/html/wp-content/plugins/p/a.php:53\n'
        original, sent = sandbox.handler, []

        def handler(request):
            sent.append(request)
            if when(len(sent)):
                sandbox.files[harness.PHP_ERROR_LOG] = sandbox.files.get(harness.PHP_ERROR_LOG, b"") + fatal
            return original(request)
        return handler

    def test_fatal_during_the_marker_request_is_not_testable(self):
        spec = make_spec(params=[{"name": "q", "value": "{{MARKER_SQL}}", "location": "body"}],
                         oracle={"kind": "query_log", "compare_role": None, "observe": None})
        sandbox = FakeSandbox()
        sandbox.handler = self.crashing(sandbox, lambda number: True)
        result = harness.run_test(sandbox, spec, finding("sqli"), RUN)
        self.assertEqual((result["result"], result["reason"]), ("not_testable", "plugin_crashed"))
        self.assertIn('Undefined constant "WPLANG"', result["detail"])
        self.assertIn("PHP fatal error", [item["label"] for item in result["observations"]])
        self.assertEqual(json.loads(result["evidence"]["oracle.json"])["decision"]["reason"], "plugin_crashed")
        confirm_protocol.make_result(RUN, result["result"], result["reason"], result["detail"])

    def test_fatal_before_the_marker_request_does_not_count(self):
        spec = make_spec(params=[{"name": "q", "value": "{{MARKER_SQL}}", "location": "body"}],
                         oracle={"kind": "query_log", "compare_role": None, "observe": None})
        sandbox = FakeSandbox()
        sandbox.handler = self.crashing(sandbox, lambda number: number == 1)  # the control request only
        result = harness.run_test(sandbox, spec, finding("sqli"), RUN)
        self.assertEqual((result["result"], result["reason"]), ("not_reproduced", "oracle_silent"))

    def test_fatal_after_an_observed_effect_stays_confirmed(self):
        spec = make_spec(params=[{"name": "q", "value": "{{MARKER_TAG}}", "location": "body"}])
        sandbox = FakeSandbox(respond(lambda r: "<p>%s</p>" % r["body"]["q"]))
        sandbox.handler = self.crashing(sandbox, lambda number: True)
        result = harness.run_test(sandbox, spec, finding(), RUN)
        self.assertEqual((result["result"], result["reason"]), ("confirmed", "oracle_observed"))

    def test_listener_and_redirect(self):
        spec = make_spec(params=[{"name": "url", "value": "{{MARKER_URL}}", "location": "body"}],
                         oracle={"kind": "listener", "compare_role": None, "observe": None})
        sandbox = FakeSandbox()
        real = sandbox.listener_hits
        sandbox.listener_hits = lambda: [{"method": "GET", "path": "/" + sandbox.requests[-1]["body"]["url"].rsplit("/", 1)[1],
                                          "query": ""}]
        self.assertEqual(harness.run_test(sandbox, spec, finding("ssrf"), RUN)["result"], "confirmed")
        spec = make_spec(params=[{"name": "url", "value": "{{MARKER_URL}}", "location": "body"}],
                         oracle={"kind": "redirect", "compare_role": None, "observe": None})
        sandbox = FakeSandbox(lambda r: {"status": 302, "headers": {"location": r["body"]["url"]}, "body": "", "error": None})
        self.assertEqual(harness.run_test(sandbox, spec, finding("open_redirect"), RUN)["result"], "confirmed")

    def test_file_read_and_write_paths(self):
        spec = make_spec(params=[{"name": "f", "value": "{{MARKER_FILE}}", "location": "body"}],
                         oracle={"kind": "file_read", "compare_role": None, "observe": None})

        def handler(request):
            path = request["body"]["f"]
            return {"status": 200, "headers": {}, "body": sandbox.files[path].decode(), "error": None}
        sandbox = FakeSandbox(handler)
        result = harness.run_test(sandbox, spec, finding("path_traversal"), RUN)
        self.assertEqual(result["result"], "confirmed")
        values = json.loads(result["evidence"]["fixtures.json"])["values"]
        self.assertNotIn(values["MARKER"], values["MARKER_FILE"])
        spec = make_spec(params=[{"name": "f", "value": "{{MARKER_WRITE}}", "location": "body"}],
                         oracle={"kind": "file_write", "compare_role": None, "observe": None})

        def writer(request):
            sandbox.files[request["body"]["f"]] = b"cvm fixture"
            return {"status": 200, "headers": {}, "body": "written", "error": None}
        sandbox = FakeSandbox(writer)
        self.assertEqual(harness.run_test(sandbox, spec, finding("path_traversal"), RUN)["result"], "confirmed")

    def test_unserialize_serialized_value(self):
        spec = make_spec(params=[{"name": "d", "value": "{{MARKER_SERIALIZED}}", "location": "body"}],
                         oracle={"kind": "unserialize", "compare_role": None, "observe": None})
        sandbox = FakeSandbox()

        def handler(request):
            match = re.fullmatch(r'O:(\d+):"(Cvm_cvm[0-9a-f]{16})":0:\{\}', request["body"]["d"])
            assert match and int(match.group(1)) == len(match.group(2))
            if request is sandbox.requests[-1] and len(sandbox.requests) == 2:
                sandbox.files[harness.PROBE_LOG] = (match.group(2) + "\n").encode()
            return {"status": 200, "headers": {}, "body": "", "error": None}
        sandbox.handler = handler
        result = harness.run_test(sandbox, spec, finding("deserialization"), RUN)
        self.assertEqual(result["result"], "confirmed")
        self.assertIn("logs/probe.log", result["evidence"])

    def test_state_change_observes_before_and_after(self):
        spec = make_spec(role="subscriber",
                         oracle={"kind": "state_change", "compare_role": None,
                                 "observe": {"type": "option", "name": "cvm_authz_flag", "key": None,
                                             "expect": "changed"}})
        sandbox = FakeSandbox()

        def handler(request):
            sandbox.option = request["body"]["q"]
            return {"status": 200, "headers": {}, "body": "saved", "error": None}
        sandbox.handler = handler
        result = harness.run_test(sandbox, spec, finding("missing_authorization", kind="wp_ajax", hook="wp_ajax_cvm_x"), RUN)
        self.assertEqual(result["result"], "confirmed")
        unchanged = FakeSandbox()
        result = harness.run_test(unchanged, spec, finding("missing_authorization", kind="wp_ajax", hook="wp_ajax_cvm_x"), RUN)
        self.assertEqual((result["result"], result["reason"]), ("not_reproduced", "oracle_silent"))


class Markers(unittest.TestCase):
    def test_value_shapes(self):
        values = harness.build_values("cvm0123456789abcdef")
        self.assertEqual(values["MARKER_TAG"], "<cvm-0123456789abcdef></cvm-0123456789abcdef>")
        self.assertEqual(values["MARKER_SQL"], "cvm0123456789abcdef'/*cvm0123456789abcdef*/")
        self.assertEqual(values["MARKER_URL"], "http://cvm-listener:8080/cvm0123456789abcdef")
        self.assertEqual(values["MARKER_SERIALIZED"], 'O:23:"Cvm_cvm0123456789abcdef":0:{}')
        self.assertEqual(set(values), set(confirm_protocol.PLACEHOLDERS))

    def test_mu_plugin_dir(self):
        import os
        self.assertTrue(os.path.isfile(os.path.join(harness.MU_PLUGIN_DIR, "codevisor-probe.php")))


if __name__ == "__main__":
    unittest.main()


class Screenshots(unittest.TestCase):
    PAGES = [{"label": "Post list", "role": "administrator", "path": "/wp-admin/edit.php?post_status=all",
              "when": "before"},
             {"label": "Front page", "role": "editor", "path": "/?s={{MARKER}}", "when": "after"}]

    def run_with(self, sandbox, **override):
        spec = make_spec(screenshots=self.PAGES, **override)
        self.assertIsNone(confirm_protocol.validate_spec(spec, finding()))
        return harness.run_test(sandbox, spec, finding(), RUN), spec

    def test_pages_are_fetched_as_their_roles_around_the_requests(self):
        sandbox = FakeSandbox(respond(lambda r: "<p>%s</p>" % sent_value(r)))
        order = []
        sandbox.http = lambda requests, http=sandbox.http: order.append("request") or http(requests)
        sandbox.screenshot = lambda item, shot=sandbox.screenshot: order.append(item["label"]) or shot(item)
        result, _ = self.run_with(sandbox)
        self.assertEqual(order, ["Post list", "request", "request", "Marker response", "Front page"])
        before, response, after = sandbox.shots
        self.assertEqual(before["request"]["path"], "/wp-admin/edit.php")
        self.assertEqual(before["request"]["query"], {"post_status": "all"})
        self.assertEqual(before["request"]["cookies"]["wordpress_x"], "AUTH1")
        self.assertEqual(after["request"]["cookies"]["wordpress_x"], "AUTH2")
        self.assertRegex(after["request"]["query"]["s"], r"^cvm[0-9a-f]{16}$")
        self.assertEqual(response["html"], "<p>%s</p>" % sandbox.requests[-1]["body"]["q"])
        self.assertEqual(response["markers"], [after["request"]["query"]["s"]])
        shots = result["transcript"]["screenshots"]
        self.assertEqual([(shot["label"], shot["when"], shot["file"]) for shot in shots],
                         [("Post list", "before", "screenshots/01-post-list.png"),
                          ("Marker response", "after", "screenshots/02-marker-response.png"),
                          ("Front page", "after", "screenshots/03-front-page.png")])
        self.assertEqual(result["evidence"]["screenshots/01-post-list.png"], b"\x89PNG\r\n\x1a\n")
        self.assertTrue(all(confirm_protocol.SCREENSHOT_FILE.fullmatch(shot["file"]) for shot in shots))
        confirm_protocol.validate_transcript(result["transcript"])

    def test_failed_screenshot_never_changes_the_result(self):
        plain = FakeSandbox(respond(lambda r: "<cvm-%s></cvm-%s>" % (sent_value(r)[3:], sent_value(r)[3:])))
        expected = harness.run_test(plain, make_spec(), finding(), RUN)["result"]
        sandbox = FakeSandbox(plain.handler)
        sandbox.shot_error = RuntimeError("chromium crashed")
        result, _ = self.run_with(sandbox)
        self.assertEqual((expected, result["result"]), ("confirmed", "confirmed"))
        self.assertEqual({shot["error"] for shot in result["transcript"]["screenshots"]}, {"chromium crashed"})
        self.assertFalse(any(name.startswith("screenshots/") for name in result["evidence"]))

    def test_json_responses_are_not_rendered(self):
        sandbox = FakeSandbox(lambda r: {"status": 200, "headers": {"content-type": "application/json"},
                                         "body": "{}", "error": None})
        harness.run_test(sandbox, make_spec(), finding(), RUN)
        self.assertEqual(getattr(sandbox, "shots", []), [])


class ManualAndScreenshotSpec(unittest.TestCase):
    def check(self, **override):
        return confirm_protocol.validate_spec(make_spec(**override), finding())

    def test_schema_requires_both(self):
        schema = confirm_protocol.spec_schema()
        self.assertIn("manual", schema["required"])
        self.assertIn("screenshots", schema["required"])
        self.assertEqual(schema["properties"]["manual"]["required"], list(confirm_protocol.MANUAL_KEYS))

    def test_manual_is_required_and_bounded(self):
        spec = make_spec()
        del spec["manual"]
        self.assertIn("exactly", confirm_protocol.validate_spec(spec, finding()))
        good = make_spec()["manual"]
        self.assertIsNone(self.check(manual=dict(good, setup=["Log in as cvm_subscriber."])))
        self.assertIn("2 to", self.check(manual=dict(good, steps=["Only one."])))
        self.assertIn("plain text", self.check(manual=dict(good, safe_if="x" * 401)))
        self.assertIn("plain text", self.check(manual=dict(good, vulnerable_if="")))
        self.assertIn("exactly", self.check(manual={"steps": good["steps"]}))
        self.assertIn("Unknown placeholder TOKEN", self.check(manual=dict(good, steps=["a {{TOKEN}}", "b"])))
        self.assertIsNone(self.check(manual=dict(good, steps=["Open {{SITE_URL}}?q={{MARKER}}", "b"])))

    def test_screenshot_paths(self):
        shot = {"label": "Page", "role": "anonymous", "path": "/", "when": "after"}
        self.assertIsNone(self.check(screenshots=[shot]))
        for path in ("//evil.test/", "http://wp/", "wp-admin/", "/a b", "/x\\y", "/" + "a" * 300):
            self.assertIn("site-relative", self.check(screenshots=[dict(shot, path=path)]), path)
        self.assertIn("Unknown placeholder", self.check(screenshots=[dict(shot, path="/?p={{SITE_URL}}")]))
        self.assertIn("{{POST_ID}} needs", self.check(screenshots=[dict(shot, path="/?p={{POST_ID}}")]))
        self.assertIn("when", self.check(screenshots=[dict(shot, when="during")]))
        self.assertIn("at most", self.check(screenshots=[shot] * 5))

    def test_prompt_mentions_both(self):
        prompt = confirm_protocol.spec_prompt({"finding": finding(), "rejections": []})
        self.assertIn("manual:", prompt)
        self.assertIn("screenshots:", prompt)
        self.assertIn("{{SITE_URL}}", confirm_protocol.SPEC_SYSTEM)

    def test_prompt_offers_the_php_choices(self):
        prompt = confirm_protocol.spec_prompt({"finding": finding(), "rejections": []})
        self.assertIn("php: null runs the default", prompt)
        self.assertIn(", ".join(confirm_protocol.PHP_CHOICES), prompt)

