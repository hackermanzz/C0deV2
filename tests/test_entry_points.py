"""Entry-point discovery, authorization findings and reachability annotation.

Fixtures under tests/fixtures/entry_points are small owned WordPress-style
plugin files. They are only parsed, never executed.
"""

import copy
import unittest
from pathlib import Path

from codevisor.analysis import entry_points, vuln_scan
from codevisor.sandbox import confirm_protocol

FIXTURES = Path(__file__).parent / "fixtures" / "entry_points" / "plugin"


def load_sources() -> list[tuple[str, bytes]]:
    return [(path.relative_to(FIXTURES).as_posix(), path.read_bytes())
            for path in sorted(FIXTURES.rglob("*.php"))]


SOURCES = load_sources()
DATA = dict(SOURCES)
ENTRIES = entry_points.discover_entry_points(SOURCES)


def is_permission_phase(entry) -> bool:
    return (entry.get("inference") or {}).get("phase") == "permission_callback"


def entry_for(hook=None, route=None, kind=None, permission_phase=False):
    found = [e for e in ENTRIES["entries"]
             if is_permission_phase(e) == permission_phase
             and (hook is None or e["hook"] == hook) and (route is None or e["route"] == route)
             and (kind is None or e["kind"] == kind)]
    assert len(found) == 1, (hook, route, kind, [e["id"] for e in found])
    return found[0]


def handler_bytes(entry) -> bytes:
    h = entry["handler"]
    span = h["span"]
    return DATA[h["path"]][span["start_byte"]:span["end_byte"]]


class HandlerResolutionTests(unittest.TestCase):
    def assert_declaration(self, entry, path, marker: bytes, name: str):
        h = entry["handler"]
        self.assertEqual(h["path"], path)
        self.assertEqual(h["span"]["start_byte"], DATA[path].index(marker))
        body = handler_bytes(entry)
        self.assertTrue(body.startswith(marker), body[:40])
        self.assertTrue(body.endswith(b"}"))
        self.assertEqual(h["name"], name)

    def test_plain_string_function(self):
        entry = entry_for("wp_ajax_demo_plain")
        self.assert_declaration(entry, "demo-plugin.php", b"function demo_plain_handler", "demo_plain_handler")
        self.assertEqual(entry["handler"]["spelling"], "demo_plain_handler")

    def test_namespaced_string(self):
        entry = entry_for("admin_post_demo_ns")
        self.assert_declaration(entry, "includes/ns-handlers.php", b"function save_ns", "Demo\\Ns\\save_ns")

    def test_class_string(self):
        entry = entry_for("wp_ajax_demo_static")
        self.assert_declaration(entry, "includes/class-admin.php", b"public static function static_four",
                                "Demo_Admin::static_four")

    def test_array_this_and_short_array(self):
        self.assert_declaration(entry_for("wp_ajax_demo_this"), "includes/class-admin.php",
                                b"public function handle_this", "Demo_Admin::handle_this")
        self.assert_declaration(entry_for("wp_ajax_demo_short"), "includes/class-admin.php",
                                b"public function handle_short", "Demo_Admin::handle_short")

    def test_class_constant_forms(self):
        self.assert_declaration(entry_for("wp_ajax_demo_classname"), "includes/class-admin.php",
                                b"public static function static_one", "Demo_Admin::static_one")
        self.assert_declaration(entry_for("wp_ajax_demo_selfclass"), "includes/class-admin.php",
                                b"public static function static_two", "Demo_Admin::static_two")
        self.assert_declaration(entry_for("wp_ajax_demo_literal"), "includes/class-admin.php",
                                b"public static function static_three", "Demo_Admin::static_three")

    def test_object_forms_unique_by_method_name(self):
        self.assert_declaration(entry_for("wp_ajax_demo_new"), "includes/class-admin.php",
                                b"public function unique_new", "Demo_Admin::unique_new")
        self.assert_declaration(entry_for("wp_ajax_demo_obj"), "includes/class-admin.php",
                                b"public function unique_obj", "Demo_Admin::unique_obj")

    def test_ambiguous_object_method_is_unresolved(self):
        entry = entry_for("wp_ajax_demo_ambiguous")
        self.assertIsNone(entry["handler"]["path"])
        self.assertIsNone(entry["handler"]["span"])
        self.assertEqual(entry["handler"]["spelling"], "[ $this->helper, 'dup' ]")

    def test_closure_and_arrow_function_spans(self):
        closure = entry_for("wp_ajax_demo_closure")
        data = DATA["demo-plugin.php"]
        self.assertEqual(closure["handler"]["name"], "{closure}")
        self.assertEqual(handler_bytes(closure),
                         b"function () {\n\tdelete_option( 'demo_closure' );\n}")
        self.assertEqual(closure["handler"]["span"]["start_byte"], data.index(b"function () {"))
        arrow = entry_for("wp_ajax_demo_arrow")
        self.assertEqual(handler_bytes(arrow), b"fn() => wp_delete_post( 1 )")

    def test_unresolved_handlers_are_counted(self):
        missing = entry_for("wp_ajax_demo_missing")
        self.assertIsNone(missing["handler"]["path"])
        self.assertEqual(missing["handler"]["spelling"], "no_such_function")
        unresolved = [e for e in ENTRIES["entries"] if e["handler"]["path"] is None]
        self.assertEqual(ENTRIES["handlers_unresolved"], len(unresolved))
        self.assertGreaterEqual(ENTRIES["handlers_unresolved"], 2)

    def test_registration_span_is_the_call(self):
        entry = entry_for("wp_ajax_demo_missing")
        span = entry["registration"]["span"]
        text = DATA[entry["registration"]["path"]][span["start_byte"]:span["end_byte"]]
        self.assertEqual(text, b"add_action( 'wp_ajax_demo_missing', 'no_such_function' )")


class RestPermissionPhaseTests(unittest.TestCase):
    ROUTE = "permdemo/v1/order"

    def test_permission_callback_is_unauthenticated_entry(self):
        permission = entry_for(route=self.ROUTE, permission_phase=True)
        self.assertEqual((permission["kind"], permission["unauthenticated"], permission["methods"]),
                         ("rest_route", True, "GET"))
        self.assertEqual(permission["inference"]["phase"], "permission_callback")
        self.assertEqual(permission["handler"]["name"], "Demo_Perm_Routes::permission_check")
        handler = entry_for(route=self.ROUTE)
        self.assertEqual(handler["handler"]["name"], "Demo_Perm_Routes::get_order")
        self.assertIsNone(handler["unauthenticated"])
        self.assertNotIn("inference", handler)
        self.assertNotEqual(handler["id"], permission["id"])

    def test_permission_callbacks_own_capability_check_is_not_a_guard(self):
        permission = entry_for(route=self.ROUTE, permission_phase=True)
        self.assertEqual(permission["guards"]["capability"], [])
        self.assertTrue(entry_for(route=self.ROUTE)["guards"]["capability"] == [])
        sources = [("p.php", b"<?php\nclass P { function reg() { register_rest_route('p/v1', '/x', array("
                             b"'callback' => array($this, 'cb'), 'permission_callback' => array($this, 'perm'))); "
                             b"add_filter('p_hook', array($this, 'flt')); }\n"
                             b"function cb() {} function perm() { current_user_can('x'); return apply_filters('p_hook', 1); }\n"
                             b"function flt() { return current_user_can('y'); } }\n")]
        entries = entry_points.discover_entry_points(sources)["entries"]
        (perm,) = [e for e in entries if is_permission_phase(e)]
        self.assertEqual(len(perm["guards"]["capability"]), 1)
        self.assertEqual(perm["guards"]["capability"][0]["span"]["start_line"], 4)

    def test_registered_hook_callback_is_followed(self):
        reach = {(item["span"]["start_byte"], item["hops"]): item for item in
                 entry_for(route=self.ROUTE, permission_phase=True)["reach"]}
        data = DATA["includes/rest-permission.php"]
        callback = data.index(b"public function filter_permission")
        lookup = data.index(b"function lookup_order_by_code")
        self.assertTrue(any(start <= callback and hops == 1 for start, hops in reach if start <= callback < start + 400))
        self.assertTrue(any(item["hops"] == 2 and item["span"]["start_byte"] <= lookup < item["span"]["end_byte"]
                            for item in reach.values()))
        # apply_filters('demo_unregistered_hook') adds nothing: only permission_check, filter_permission, lookup
        paths = [item for item in entry_for(route=self.ROUTE, permission_phase=True)["reach"]
                 if item["path"] == "includes/rest-permission.php"]
        self.assertEqual(len(paths), 3)

    def test_source_scope_matches_when_sink_scope_is_unreached(self):
        data = DATA["includes/rest-permission.php"]
        source_start = data.index(b"$code = $params")
        scope = {"path": "standalone.php", "name": "elsewhere", "kind": "function",
                 "span": {"start_byte": 0, "end_byte": 5, "start_line": 1, "end_line": 1}}
        source = {"path": "includes/rest-permission.php",
                  "span": {"start_byte": source_start, "end_byte": source_start + 10,
                           "start_line": 1, "end_line": 1}}
        finding = {"id": "Fhook2", "severity": "high", "confidence": "high", "scope": scope, "source": source}
        no_source = {k: v for k, v in finding.items() if k != "source"} | {"id": "Fplain"}
        result = entry_points.annotate_findings({"findings": [finding, no_source]}, ENTRIES)
        by_id = {f["id"]: f for f in result["findings"]}
        plain = by_id["Fplain"]
        self.assertEqual(by_id["Fhook2"]["reachability"]["exposure"], "unauthenticated")
        self.assertTrue(any(e["route"] == self.ROUTE for e in by_id["Fhook2"]["reachability"]["entries"]))
        self.assertEqual(by_id["Fhook2"]["reachability"]["entries"][0]["hops"], 1)
        self.assertEqual(plain["reachability"], {"entries": [], "exposure": "unknown"})

    def test_permission_callback_without_state_change_adds_no_finding(self):
        findings = entry_points.authorization_findings(SOURCES, ENTRIES)
        self.assertEqual([f for f in findings
                          if f["source"]["path"] == "includes/rest-permission.php"], [])


class KindTests(unittest.TestCase):
    def test_nopriv_versus_authenticated(self):
        nopriv = entry_for("wp_ajax_nopriv_demo_plain")
        auth = entry_for("wp_ajax_demo_plain")
        self.assertEqual((nopriv["kind"], nopriv["unauthenticated"]), ("wp_ajax_nopriv", True))
        self.assertEqual((auth["kind"], auth["unauthenticated"]), ("wp_ajax", False))
        self.assertEqual(entry_for("admin_post_demo_ns")["kind"], "admin_post")

    def test_admin_post_nopriv_kind(self):
        entries = entry_points.discover_entry_points([
            ("a.php", b"<?php\nadd_action('admin_post_nopriv_go', 'go');\nfunction go() {}\n")])
        self.assertEqual(entries["entries"][0]["kind"], "admin_post_nopriv")
        self.assertIs(entries["entries"][0]["unauthenticated"], True)

    def test_other_hooks(self):
        init = entry_for("init")
        self.assertEqual((init["kind"], init["unauthenticated"]), ("wp_hook", True))
        self.assertEqual(entry_for("admin_init")["unauthenticated"], True)
        self.assertIsNone(entry_for("save_post")["unauthenticated"])

    def test_dynamic_hook_suffix_keeps_kind(self):
        dynamic = entry_for("wp_ajax_*")
        self.assertEqual(dynamic["kind"], "wp_ajax")
        self.assertTrue(any("dynamic hook" in d for d in ENTRIES["diagnostics"]))

    def test_shortcode(self):
        entry = entry_for("demo_tag", kind="shortcode")
        self.assertIsNone(entry["unauthenticated"])
        self.assertEqual(entry["handler"]["name"], "demo_shortcode")

    def test_rest_permission_cases(self):
        open_route = entry_for(route="demo/v1/open")
        self.assertEqual((open_route["permission_callback"], open_route["unauthenticated"]), ("__return_true", True))
        self.assertEqual(open_route["methods"], "POST")
        self.assertEqual(open_route["handler"]["name"], "Demo_Rest::open_cb")
        forgotten = entry_for(route="demo/v1/forgotten")
        self.assertEqual((forgotten["permission_callback"], forgotten["unauthenticated"]), ("missing", True))
        custom = entry_for(route="demo/v1/custom")
        self.assertEqual((custom["permission_callback"], custom["unauthenticated"]), ("custom", None))

    def test_rest_list_of_arrays(self):
        multi = [e for e in ENTRIES["entries"] if e["route"] == "demo/v1/multi" and not is_permission_phase(e)]
        self.assertEqual(len(multi), 2)
        by_name = {e["handler"]["name"]: e for e in multi}
        self.assertEqual(by_name["Demo_Rest::multi_get"]["permission_callback"], "__return_true")
        self.assertEqual(by_name["Demo_Rest::multi_get"]["methods"], "GET")
        self.assertEqual(by_name["Demo_Rest::multi_post"]["permission_callback"], "custom")
        self.assertNotEqual(by_name["Demo_Rest::multi_get"]["id"], by_name["Demo_Rest::multi_post"]["id"])
        spans = {(e["registration"]["span"]["start_byte"]) for e in multi}
        self.assertEqual(len(spans), 2)

    def test_script_without_guard_is_entry(self):
        script = [e for e in ENTRIES["entries"] if e["kind"] == "script"]
        self.assertEqual([e["registration"]["path"] for e in script], ["standalone.php"])
        entry = script[0]
        self.assertIs(entry["unauthenticated"], True)
        span = entry["registration"]["span"]
        self.assertEqual(DATA["standalone.php"][span["start_byte"]:span["end_byte"]], b"$_GET")
        self.assertEqual(entry["handler"]["name"], "{main}")

    def test_guarded_includes_are_not_scripts(self):
        paths = {e["registration"]["path"] for e in ENTRIES["entries"] if e["kind"] == "script"}
        for path in ("includes/lib-include.php", "includes/lib-wpinc.php", "includes/no-request.php",
                     "demo-plugin.php"):
            self.assertNotIn(path, paths)

    def test_summary_kinds_present(self):
        kinds = {e["kind"] for e in ENTRIES["entries"]}
        self.assertTrue({"wp_ajax", "wp_ajax_nopriv", "admin_post", "rest_route", "shortcode", "wp_hook",
                         "script"} <= kinds)


class GuardTests(unittest.TestCase):
    def test_guard_in_handler_has_exact_spans(self):
        entry = entry_for("wp_ajax_demo_safe")
        data = DATA["includes/class-admin.php"]
        nonce = entry["guards"]["nonce"]
        capability = entry["guards"]["capability"]
        self.assertEqual(len(nonce), 1)
        self.assertEqual(nonce[0]["path"], "includes/class-admin.php")
        s = nonce[0]["span"]
        self.assertEqual(data[s["start_byte"]:s["end_byte"]], b"check_ajax_referer")
        s = capability[0]["span"]
        self.assertEqual(data[s["start_byte"]:s["end_byte"]], b"current_user_can")
        self.assertEqual(entry["guards"]["logged_in"], [])

    def test_guard_two_hops_away_is_found(self):
        entry = entry_for("wp_ajax_demo_guarded")
        data = DATA["includes/class-admin.php"]
        for key, name in (("nonce", b"check_ajax_referer"), ("capability", b"current_user_can"),
                          ("logged_in", b"is_user_logged_in")):
            self.assertEqual(len(entry["guards"][key]), 1, key)
            s = entry["guards"][key][0]["span"]
            self.assertEqual(data[s["start_byte"]:s["end_byte"]], name)
            # the guard sits in demo_level_two(), two hops from the handler
            self.assertGreater(s["start_byte"], data.index(b"function demo_level_two"))
        hops = {item["hops"] for item in entry["reach"]}
        self.assertEqual(hops, {0, 1, 2})

    def test_guard_elsewhere_in_file_is_not_counted(self):
        entry = entry_for("wp_ajax_demo_unguarded")
        self.assertEqual(entry["guards"], {"nonce": [], "capability": [], "logged_in": []})

    def test_hop_limit(self):
        chain = b"<?php\n" + b"".join(
            f"function f{i}() {{ f{i + 1}(); }}\n".encode() for i in range(6)
        ) + b"function f6() { current_user_can('x'); }\nadd_action('wp_ajax_x', 'f0');\n"
        entries = entry_points.discover_entry_points([("c.php", chain)])
        self.assertEqual(entries["entries"][0]["guards"]["capability"], [])
        near = b"<?php\nfunction f0() { f1(); }\nfunction f1() { f2(); }\nfunction f2() { f3(); }\n" \
               b"function f3() { current_user_can('x'); }\nadd_action('wp_ajax_x', 'f0');\n"
        entries = entry_points.discover_entry_points([("c.php", near)])
        self.assertEqual(len(entries["entries"][0]["guards"]["capability"]), 1)


class RequestDispatchTests(unittest.TestCase):
    """includes/dispatch.php: $this->$fn() chosen by the request, $this->store->save() and secret responses."""

    @classmethod
    def setUpClass(cls):
        cls.nopriv = {e["handler"]["name"].split("::")[1]: e for e in ENTRIES["entries"]
                      if e["kind"] == "wp_ajax_nopriv" and e["hook"] == "wp_ajax_nopriv_dispatch_ajax"}
        cls.findings = [f for f in entry_points.authorization_findings(SOURCES, ENTRIES)
                        if f["sink"]["path"] == "includes/dispatch.php"]

    def nopriv_authz(self, method):
        return [f for f in self.findings if f["entry_id"] == self.nopriv[method]["id"]
                and f["class"] == "missing_authorization"]

    def test_one_entry_per_public_method_and_not_private_or_magic(self):
        self.assertEqual(sorted(self.nopriv), ["dispatch_ajax", "dispatch_get_key", "dispatch_guarded_update",
                                               "dispatch_save_settings"])
        derived = self.nopriv["dispatch_get_key"]
        self.assertEqual(derived["inference"]["dispatch"], "$this->$fn()")
        self.assertTrue(derived["unauthenticated"])
        self.assertNotIn("inference", self.nopriv["dispatch_ajax"])

    def test_guard_in_one_method_does_not_cover_the_others(self):
        self.assertTrue(self.nopriv["dispatch_guarded_update"]["guards"]["capability"])
        self.assertFalse(self.nopriv["dispatch_save_settings"]["guards"]["capability"])
        self.assertTrue(self.nopriv["dispatch_get_key"]["guards"]["nonce"])

    def test_property_receiver_resolves_to_its_class_not_the_other_save(self):
        (finding,) = self.nopriv_authz("dispatch_save_settings")
        self.assertEqual(finding["sink"]["name"], "$wpdb->update")
        self.assertEqual((finding["severity"], finding["interprocedural"]), ("high", True))
        self.assertIn("method selected by the request", finding["source"]["label"])

    def test_secret_returned_without_capability_check(self):
        (finding,) = self.nopriv_authz("dispatch_get_key")
        self.assertEqual((finding["cwe"], finding["severity"]), ("CWE-862", "high"))
        self.assertTrue(finding["title"].startswith("Secret returned by wp_send_json_success"))
        self.assertEqual([f for f in self.findings if f["entry_id"] == self.nopriv["dispatch_get_key"]["id"]
                          and f["class"] == "csrf"], [])

    def test_capability_guarded_method_is_not_flagged(self):
        self.assertEqual(self.nopriv_authz("dispatch_guarded_update"), [])

    def test_private_method_is_not_flagged(self):
        self.assertFalse(any(f["sink"]["span"]["start_line"] == 48 for f in self.findings))


class AuthorizationFindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = entry_points.authorization_findings(SOURCES, ENTRIES)

    def pick(self, rule, entry):
        found = [f for f in self.findings if f["rule"] == rule and f["entry_id"] == entry["id"]]
        return found

    def test_nopriv_missing_authorization_high(self):
        entry = entry_for("wp_ajax_nopriv_demo_plain")
        (finding,) = self.pick("php.authz.wp_ajax_nopriv", entry)
        self.assertEqual((finding["class"], finding["cwe"], finding["severity"], finding["confidence"]),
                         ("missing_authorization", "CWE-862", "high", "high"))
        data = DATA["demo-plugin.php"]
        s = finding["sink"]["span"]
        self.assertEqual(data[s["start_byte"]:s["end_byte"]], b"update_option")
        self.assertEqual(finding["sink"]["name"], "update_option")
        self.assertIsNone(finding["sink"]["argument"])
        self.assertEqual(finding["source"]["kind"], "entry_registration")
        self.assertEqual(finding["source"]["label"], "add_action('wp_ajax_nopriv_demo_plain', …)")
        self.assertEqual(finding["scope"]["name"], "demo_plain_handler")
        self.assertEqual(finding["scope"]["kind"], "function")
        self.assertFalse(finding["interprocedural"])
        self.assertEqual(self.pick("php.csrf.wp_ajax_nopriv", entry), [])  # unauthenticated: no csrf

    def test_finding_id_formula(self):
        import hashlib
        entry = entry_for("wp_ajax_nopriv_demo_plain")
        (finding,) = self.pick("php.authz.wp_ajax_nopriv", entry)
        raw = "|".join(str(x) for x in (finding["rule"], finding["sink"]["path"],
                                        finding["sink"]["span"]["start_byte"], finding["source"]["path"],
                                        finding["source"]["span"]["start_byte"]))
        self.assertEqual(finding["id"], "F" + hashlib.sha256(raw.encode()).hexdigest()[:16])

    def test_authenticated_ajax_gets_medium_authz_and_csrf(self):
        entry = entry_for("wp_ajax_demo_plain")
        (authz,) = self.pick("php.authz.wp_ajax", entry)
        (csrf,) = self.pick("php.csrf.wp_ajax", entry)
        self.assertEqual((authz["severity"], authz["class"]), ("medium", "missing_authorization"))
        self.assertEqual((csrf["severity"], csrf["class"], csrf["cwe"]), ("medium", "csrf", "CWE-352"))

    def test_nonce_and_capability_suppress_findings(self):
        entry = entry_for("wp_ajax_demo_safe")
        self.assertEqual([f for f in self.findings if f["entry_id"] == entry["id"]], [])

    def test_nonce_only_emits_authz_but_not_csrf(self):
        entry = entry_for("admin_post_demo_nonce_only")
        self.assertEqual(len(self.pick("php.authz.admin_post", entry)), 1)
        self.assertEqual(self.pick("php.csrf.admin_post", entry), [])

    def test_guards_two_hops_away_suppress_findings(self):
        entry = entry_for("wp_ajax_demo_guarded")
        self.assertEqual([f for f in self.findings if f["entry_id"] == entry["id"]], [])

    def test_unguarded_handler_finding_direct_confidence(self):
        entry = entry_for("wp_ajax_demo_unguarded")
        (finding,) = self.pick("php.authz.wp_ajax", entry)
        self.assertEqual(finding["confidence"], "high")
        self.assertEqual(finding["scope"]["kind"], "method")

    def test_interprocedural_confidence_medium(self):
        sources = [("a.php", b"<?php\nfunction h() { helper(); }\nfunction helper() { unlink('x'); }\n"
                             b"add_action('wp_ajax_nopriv_z', 'h');\n")]
        entries = entry_points.discover_entry_points(sources)
        (finding,) = entry_points.authorization_findings(sources, entries)
        self.assertEqual((finding["confidence"], finding["interprocedural"]), ("medium", True))
        s = finding["sink"]["span"]
        self.assertEqual(sources[0][1][s["start_byte"]:s["end_byte"]], b"unlink")
        self.assertEqual(len(finding["steps"]), 3)

    def test_rest_cases(self):
        open_route = entry_for(route="demo/v1/open")
        (finding,) = self.pick("php.authz.rest_route", open_route)
        self.assertEqual((finding["severity"], finding["confidence"]), ("high", "medium"))
        self.assertTrue(any("intentionally public" in text for text in finding["limitations"]))
        for route in ("demo/v1/custom", "demo/v1/forgotten"):
            entry = entry_for(route=route)
            self.assertEqual([f for f in self.findings if f["entry_id"] == entry["id"]], [])
        self.assertEqual(self.pick("php.csrf.rest_route", open_route), [])

    def test_init_hook_requires_request_read(self):
        init = entry_for("init")
        (finding,) = self.pick("php.authz.wp_hook", init)
        self.assertEqual(finding["severity"], "high")
        version = [e for e in ENTRIES["entries"] if e["hook"] == "admin_init"][0]
        self.assertEqual([f for f in self.findings if f["entry_id"] == version["id"]], [])

    def test_script_finding(self):
        script = [e for e in ENTRIES["entries"] if e["kind"] == "script"][0]
        (finding,) = self.pick("php.authz.script", script)
        self.assertEqual(finding["scope"]["kind"], "file")
        self.assertEqual(finding["scope"]["name"], "{main}")

    def test_namespaced_leading_backslash_call(self):
        entry = entry_for("admin_post_demo_ns")
        (finding,) = self.pick("php.authz.admin_post", entry)
        s = finding["sink"]["span"]
        self.assertEqual(DATA["includes/ns-handlers.php"][s["start_byte"]:s["end_byte"]], b"\\update_option")

    def test_user_meta_for_current_user_is_skipped(self):
        sources = [("a.php", b"<?php\nfunction h() { update_user_meta( get_current_user_id(), 'k', 1 );"
                             b" update_user_meta( $_POST['u'], 'k', 1 ); }\nadd_action('wp_ajax_nopriv_q', 'h');\n")]
        entries = entry_points.discover_entry_points(sources)
        findings = entry_points.authorization_findings(sources, entries)
        self.assertEqual(len(findings), 1)

    def test_wpdb_and_role_calls(self):
        sources = [("a.php", b"<?php\nfunction h() { global $wpdb; $wpdb->insert('t', []); $u->set_role('x');"
                             b" $wpdb->get_results('s'); }\nadd_action('wp_ajax_nopriv_q', 'h');\n")]
        entries = entry_points.discover_entry_points(sources)
        names = [f["sink"]["name"] for f in entry_points.authorization_findings(sources, entries)]
        self.assertEqual(sorted(names), ["$u->set_role", "$wpdb->insert"])

    def test_deterministic_ids(self):
        again = entry_points.discover_entry_points(load_sources())
        self.assertEqual([e["id"] for e in again["entries"]], [e["id"] for e in ENTRIES["entries"]])
        self.assertTrue(all(e["id"].startswith("E") and len(e["id"]) == 13 for e in ENTRIES["entries"]))
        second = entry_points.authorization_findings(load_sources(), again)
        self.assertEqual([f["id"] for f in second], [f["id"] for f in self.findings])
        self.assertEqual(len({f["id"] for f in self.findings}), len(self.findings))


class AnnotationTests(unittest.TestCase):
    SOURCES = [
        ("main.php", b"<?php\nadd_action('wp_ajax_nopriv_go', 'go');\nadd_action('wp_ajax_admin_go', 'admin_go');\n"
                     b"function go() { run_it(); }\n"
                     b"function admin_go() { if (!current_user_can('manage_options')) { return; } run_it(); }\n"),
        ("lib/run.php", b"<?php\nfunction run_it() { $x = $_GET['a']; mysqli_query($c, $x); }\n"
                        b"function unrelated() { mysqli_query($c, $_GET['b']); }\n"),
    ]

    @staticmethod
    def taint_finding(path, data, marker, severity="high", confidence="high"):
        start = data.index(marker)
        scope_start = data.rindex(b"function", 0, start)
        scope_end = data.index(b"}\n", start) + 1
        line = lambda b: data.count(b"\n", 0, b) + 1
        span = {"start_byte": scope_start, "end_byte": scope_end,
                "start_line": line(scope_start), "end_line": line(scope_end)}
        return {"id": "Ftaint" + marker.decode()[:4], "rule": "php.sqli.mysqli_query", "class": "sqli",
                "severity": severity, "confidence": confidence,
                "scope": {"path": path, "name": "x", "kind": "function", "span": span}}

    def test_reachability_across_two_files(self):
        entries = entry_points.discover_entry_points(self.SOURCES)
        data = dict(self.SOURCES)["lib/run.php"]
        reached = self.taint_finding("lib/run.php", data, b"$x = $_GET['a']")
        orphan = self.taint_finding("lib/run.php", data, b"mysqli_query($c, $_GET['b'])", "low", "low")
        orphan["id"] = "Forphan"
        report = {"findings": [orphan, reached], "meta": 1}
        original = copy.deepcopy(report)
        result = entry_points.annotate_findings(report, entries)
        self.assertEqual(report, original)  # input is not mutated
        self.assertEqual(result["meta"], 1)
        self.assertEqual(result["entry_summary"], {"wp_ajax": 1, "wp_ajax_nopriv": 1})
        first, second = result["findings"]
        self.assertIs(first, result["findings"][0])
        self.assertEqual(first["id"], reached["id"])
        reach = first["reachability"]
        self.assertEqual(reach["exposure"], "unauthenticated")
        self.assertEqual([(e["kind"], e["hops"]) for e in reach["entries"]],
                         [("wp_ajax_nopriv", 1), ("wp_ajax", 1)])
        self.assertEqual(reach["entries"][1]["guards"], {"nonce": False, "capability": True, "logged_in": False})
        # high 50 + high 25 + unauthenticated 25; one entry lacks a capability guard so no penalty
        self.assertEqual(first["priority"], 100)
        self.assertEqual(second["reachability"], {"entries": [], "exposure": "unknown"})
        self.assertEqual(second["priority"], 5 + 15)

    def test_capability_penalty_when_all_entries_guarded(self):
        sources = [("m.php", b"<?php\nadd_action('wp_ajax_a', 'h');\n"
                             b"function h() { if (!current_user_can('x')) { return; } mysqli_query($c, $_GET['a']); }\n")]
        entries = entry_points.discover_entry_points(sources)
        finding = self.taint_finding("m.php", sources[0][1], b"mysqli_query", "medium", "medium")
        result = entry_points.annotate_findings({"findings": [finding]}, entries)
        out = result["findings"][0]
        self.assertEqual(out["reachability"]["exposure"], "authenticated")
        self.assertEqual(out["priority"], 30 + 15 + 10 - 10)

    def test_script_main_scope_matches_script_entry(self):
        sources = [("s.php", b"<?php\n$q = $_GET['q'];\nmysqli_query($c, $q);\n")]
        entries = entry_points.discover_entry_points(sources)
        data = sources[0][1]
        scope = {"path": "s.php", "name": "{main}", "kind": "file",
                 "span": {"start_byte": 0, "end_byte": len(data), "start_line": 1, "end_line": 4}}
        finding = {"id": "Fs", "severity": "high", "confidence": "medium", "scope": scope}
        out = entry_points.annotate_findings({"findings": [finding]}, entries)["findings"][0]
        self.assertEqual([e["kind"] for e in out["reachability"]["entries"]], ["script"])
        self.assertEqual(out["priority"], 50 + 15 + 25)

    def test_sorted_by_priority_then_id(self):
        entries = entry_points.discover_entry_points([])
        findings = [{"id": "Fb", "severity": "low", "confidence": "low"},
                    {"id": "Fa", "severity": "low", "confidence": "low"},
                    {"id": "Fc", "severity": "high", "confidence": "high"}]
        result = entry_points.annotate_findings({"findings": findings}, entries)
        self.assertEqual([f["id"] for f in result["findings"]], ["Fc", "Fa", "Fb"])
        self.assertEqual(result["entry_summary"], {})

    def test_authorization_findings_are_annotated(self):
        findings = entry_points.authorization_findings(SOURCES, ENTRIES)
        result = entry_points.annotate_findings({"findings": findings}, ENTRIES)
        self.assertTrue(all(0 <= f["priority"] <= 100 for f in result["findings"]))
        priorities = [f["priority"] for f in result["findings"]]
        self.assertEqual(priorities, sorted(priorities, reverse=True))
        top = result["findings"][0]
        self.assertEqual(top["reachability"]["exposure"], "unauthenticated")


def findings_for(php: str) -> list[dict]:
    sources = [("a.php", php.encode())]
    return entry_points.authorization_findings(sources, entry_points.discover_entry_points(sources))


class HookRequestDependenceTests(unittest.TestCase):
    def test_upgrade_routine_is_low(self):
        (finding,) = findings_for(
            "<?php\nfunction up() { if (get_option('v') < 2) { update_option('v', 2); }"
            " $x = $_GET['a']; }\nadd_action('init', 'up');\n")
        self.assertEqual((finding["severity"], finding["confidence"]), ("low", "low"))
        self.assertTrue(any("does not depend on request data" in t for t in finding["limitations"]))

    def test_condition_on_request_keeps_severity(self):
        (finding,) = findings_for(
            "<?php\nfunction up() { if (isset($_POST['x'])) update_option('a', 1); }\n"
            "add_action('init', 'up');\n")
        self.assertEqual((finding["severity"], finding["confidence"]), ("high", "medium"))

    def test_argument_reads_request(self):
        (finding,) = findings_for(
            "<?php\nfunction up() { update_option('a', $_POST['v']); }\nadd_action('init', 'up');\n")
        self.assertEqual(finding["severity"], "high")

    def test_request_variable_condition_on_chain(self):
        (finding,) = findings_for(
            "<?php\nfunction up() { $a = $_GET['a']; if ($a === 'go') { helper(); } }\n"
            "function helper() { unlink('x'); }\nadd_action('init', 'up');\n")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["confidence"], "low")  # one hop: existing wp_hook rule

    def test_ajax_entries_are_unchanged(self):
        (finding,) = findings_for(
            "<?php\nfunction h() { update_option('a', 1); $x = $_GET['a']; }\n"
            "add_action('wp_ajax_nopriv_z', 'h');\n")
        self.assertEqual(finding["severity"], "high")


class WrapperGuardTests(unittest.TestCase):
    NONCE = ("class A { function check_ajax_nonce() { check_ajax_referer('a', 'n'); } }\n"
             "class B { function check_ajax_nonce() { check_ajax_referer('a', 'n'); } }\n")

    def csrf(self, php: str) -> list[dict]:
        return [f for f in findings_for("<?php\n" + php) if f["class"] == "csrf"]

    def test_chained_receiver_nonce_wrapper_counts(self):
        php = self.NONCE + ("function h() { UM()->admin()->check_ajax_nonce(); update_option('a', 1); }\n"
                            "add_action('wp_ajax_x', 'h');\n")
        self.assertEqual(self.csrf(php), [])

    def test_one_method_without_check_keeps_finding(self):
        php = ("class A { function check_ajax_nonce() { check_ajax_referer('a', 'n'); } }\n"
               "class B { function check_ajax_nonce() { return true; } }\n"
               "function h() { UM()->admin()->check_ajax_nonce(); update_option('a', 1); }\n"
               "add_action('wp_ajax_x', 'h');\n")
        self.assertEqual(len(self.csrf(php)), 1)

    def test_capability_wrapper_counts(self):
        php = ("class A { function check_caps() { current_user_can('manage_options'); } }\n"
               "class B { function check_caps() { if (!current_user_can('x')) die(); } }\n"
               "function h() { UM()->check_caps(); update_option('a', 1); }\n"
               "add_action('wp_ajax_x', 'h');\n")
        findings = findings_for("<?php\n" + php)
        self.assertEqual([f for f in findings if f["class"] == "missing_authorization"], [])


class AssumedPathTests(unittest.TestCase):
    """Exposure through an ambiguous method call: ``$o->run()`` with several project classes that have run()."""

    @staticmethod
    def scan(php: str):
        sources = [("a.php", ("<?php\n" + php).encode())]
        return vuln_scan.run_scan(sources), entry_points.discover_entry_points(sources)["entries"]

    def xss(self, php: str) -> dict:
        (finding,) = [f for f in self.scan(php)[0]["findings"] if f["class"] == "xss"]
        return finding

    A = "class A { function run() { echo $_GET['a']; } }\n"
    B = "class B { function run() { return 1; } }\n"
    HANDLER = "function h($o) { $o->run(); }\n"

    def test_hook_decides_the_possible_exposure(self):
        for hook, exposure, points in (("wp_ajax_nopriv_x", "possibly_unauthenticated", 8),
                                       ("wp_ajax_x", "possibly_authenticated", 4), ("the_content", "unknown", 0)):
            with self.subTest(hook=hook):
                finding = self.xss(f"add_action('{hook}', 'h');\n" + self.HANDLER + self.A + self.B)
                reach = finding["reachability"]
                self.assertEqual(reach["exposure"], exposure)
                self.assertEqual([(e["hook"], e["hops"], e["assumed"]) for e in reach["entries"]], [(hook, 1, True)])
                base = (entry_points.SEVERITY_POINTS[finding["severity"]]
                        + entry_points.CONFIDENCE_POINTS[finding["confidence"]])
                self.assertEqual(finding["priority"], base + points)
                self.assertIn("No proven call path from an entry point reaches this code. The nearest path assumes "
                              "that $o->run() at a.php:3 runs A::run().", finding["limitations"])

    def test_every_assumed_exposure_scores_below_every_proven_one(self):
        points = entry_points.EXPOSURE_POINTS
        self.assertLess(points["possibly_unauthenticated"], points["authenticated"])
        self.assertLess(points["possibly_authenticated"], points["possibly_unauthenticated"])
        self.assertEqual(set(points), set(vuln_scan.EXPOSURES))

    def test_everything_after_an_assumed_call_is_assumed(self):
        finding = self.xss("add_action('wp_ajax_nopriv_x', 'h');\n" + self.HANDLER + self.B
                           + "class A { function run() { show(); } }\nfunction show() { echo $_GET['a']; }\n")
        self.assertEqual(finding["reachability"]["exposure"], "possibly_unauthenticated")
        self.assertEqual(finding["reachability"]["entries"][0]["hops"], 2)

    def test_two_guesses_on_one_path_are_both_named(self):
        finding = self.xss("add_action('wp_ajax_nopriv_x', 'h');\n" + self.HANDLER + self.B
                           + "class A { function run($p) { $p->show(); } function show() {} }\n"
                             "class C { function show() { echo $_GET['a']; } }\n")
        self.assertTrue(any("runs A::run() and that $p->show() at a.php:5 runs C::show()." in text
                            for text in finding["limitations"]), finding["limitations"])

    def test_a_proven_path_wins_even_when_it_is_longer_or_less_exposed(self):
        finding = self.xss("add_action('wp_ajax_nopriv_x', 'h');\nadd_action('wp_ajax_y', 'y');\n"
                           "function y() { z(); }\nfunction z() { A::run(); }\n" + self.HANDLER + self.A + self.B)
        self.assertEqual(finding["reachability"]["exposure"], "authenticated")
        self.assertEqual([(e["hook"], e["hops"]) for e in finding["reachability"]["entries"]], [("wp_ajax_y", 2)])
        self.assertNotIn("assumed", finding["reachability"]["entries"][0])
        self.assertFalse(any("No proven call path" in text for text in finding["limitations"]))

    def test_a_proven_path_with_unknown_login_wins(self):
        finding = self.xss("add_action('wp_ajax_nopriv_x', 'h');\nadd_action('the_content', 'y');\n"
                           "function y() { A::run(); }\n" + self.HANDLER + self.A + self.B)
        self.assertEqual(finding["reachability"]["exposure"], "unknown")
        self.assertEqual([e["hook"] for e in finding["reachability"]["entries"]], ["the_content"])

    def test_candidate_limit(self):
        three = self.B + "class C { function run() {} }\n"
        start = "add_action('wp_ajax_nopriv_x', 'h');\n" + self.HANDLER + self.A
        self.assertEqual(self.xss(start + three)["reachability"]["exposure"], "possibly_unauthenticated")
        four = self.xss(start + three + "class D { function run() {} }\n")
        self.assertEqual(four["reachability"], {"entries": [], "exposure": "unknown"})

    def test_hop_limit(self):
        chain = "function one($o) { two($o); }\nfunction two($o) { %s }\nfunction three($o) { $o->run(); }\n"
        for body, exposure in (("$o->run();", "possibly_unauthenticated"), ("three($o);", "unknown")):
            finding = self.xss("add_action('wp_ajax_nopriv_x', 'h');\nfunction h($o) { one($o); }\n"
                               + chain % body + self.A + self.B)
            self.assertEqual(finding["reachability"]["exposure"], exposure)

    def test_calls_that_cannot_run_a_project_method_are_not_followed(self):
        for call in ("WP_CLI::run();", "\\Other\\Tool::run();", "$wpdb->run();", "$this->wpdb->run();", "parent::run();"):
            with self.subTest(call=call):
                finding = self.xss("add_action('wp_ajax_nopriv_x', array('H', 'h'));\n"
                                   f"class H extends Base {{ function h() {{ {call} }} }}\n" + self.A + self.B)
                self.assertEqual(finding["reachability"], {"entries": [], "exposure": "unknown"})

    def test_an_assumed_path_changes_no_guard_and_no_authorization_finding(self):
        start = "add_action('wp_ajax_nopriv_x', 'h');\n" + self.HANDLER + self.B
        guard = "class A { function run() { current_user_can('x'); check_ajax_referer('n'); update_option('a', $_GET['a']); } }\n"
        report, (entry,) = self.scan(start + guard)
        self.assertEqual([f["class"] for f in report["findings"]
                          if f["class"] in ("missing_authorization", "csrf")], [])
        self.assertEqual(entry["guards"], {"nonce": [], "capability": [], "logged_in": []})
        self.assertEqual([item["hops"] for item in entry["reach"]], [0])
        # The state change in the handler itself is reported although the assumed target has both guards.
        report, _ = self.scan(start.replace("$o->run();", "$o->run(); update_option('b', $_GET['b']);") + guard)
        self.assertEqual([f["class"] for f in report["findings"] if f["rule"].startswith("php.authz")],
                         ["missing_authorization"])

    def test_assumed_request_read_does_not_open_a_hook(self):
        report, _ = self.scan("add_action('init', 'h');\nfunction h($o) { $o->run(); update_option('v', 2); }\n"
                              + self.A + self.B)
        self.assertEqual([f["class"] for f in report["findings"]], ["xss"])

    def test_a_guard_on_an_assumed_path_does_not_lower_the_priority(self):
        finding = self.xss("add_action('wp_ajax_x', 'h');\n"
                           "function h($o) { current_user_can('x'); $o->run(); }\n" + self.A + self.B)
        base = entry_points.SEVERITY_POINTS[finding["severity"]] + entry_points.CONFIDENCE_POINTS[finding["confidence"]]
        self.assertTrue(finding["reachability"]["entries"][0]["guards"]["capability"])
        self.assertEqual(finding["priority"], base + 4)

    def test_an_assumed_entry_never_starts_a_dynamic_test(self):
        php = "add_action('wp_ajax_nopriv_x', 'h');\n" + self.HANDLER + self.A
        proven, assumed = self.xss(php), self.xss(php + self.B)
        self.assertTrue(confirm_protocol.is_testable(proven))
        self.assertEqual(confirm_protocol.testable_entries(assumed), [])
        self.assertFalse(confirm_protocol.is_testable(assumed))


if __name__ == "__main__":
    unittest.main()
