import unittest

from codevisor.sandbox import confirm_oracles as oracles
from codevisor.sandbox import confirm_protocol

MARKER = "cvm0123456789abcdef"
CONTROL = "cvmfedcba9876543210"


def response(body="", status=200, headers=None):
    return {"status": status, "headers": headers or {}, "body": body, "error": None}


def base(**extra):
    obs = {"marker": MARKER, "control_token": CONTROL,
           "values": {"MARKER_TAG": "<cvm-%s></cvm-%s>" % (MARKER[3:], MARKER[3:]),
                      "MARKER_URL": "http://cvm-listener:8080/" + MARKER}}
    obs.update(extra)
    return obs


class DecisionShape(unittest.TestCase):
    def check(self, decision):
        result, reason, detail = decision
        self.assertIn(reason, confirm_protocol.REASONS[result])
        self.assertLessEqual(len(detail), confirm_protocol.LIMITS["detail"])
        return result, reason


class Differential(DecisionShape):
    def test_confirmed_and_compare_reported(self):
        decision = oracles.differential_content(base(marker_response=response("x " + MARKER),
                                                     compare=response(MARKER), control=response("none")))
        self.assertEqual(self.check(decision), ("confirmed", "oracle_observed"))
        self.assertIn("also saw", decision[2])

    def test_compare_without_marker_is_reported(self):
        decision = oracles.differential_content(base(marker_response=response(MARKER), compare=response("")))
        self.assertIn("did not show", decision[2])

    def test_silent(self):
        decision = oracles.differential_content(base(marker_response=response("[]"), compare=response(MARKER)))
        self.assertEqual(self.check(decision), ("not_reproduced", "oracle_silent"))

    def test_compare_silent_means_request_missed_the_path(self):
        decision = oracles.differential_content(base(marker_response=response("No results!"),
                                                     compare=response("No  results!\n")))
        self.assertEqual(self.check(decision), ("not_reproduced", "compare_silent"))
        self.assertIn("No results!", decision[2])

    def test_control_matched(self):
        decision = oracles.differential_content(base(marker_response=response(MARKER), control=response(MARKER)))
        self.assertEqual(self.check(decision), ("not_reproduced", "control_matched"))


class StateChange(DecisionShape):
    def test_changed_and_unchanged(self):
        changed = oracles.state_change(base(before="a", after=MARKER, marker_response=response()))
        same = oracles.state_change(base(before="a", after="a", marker_response=response("-1", 403)))
        self.assertEqual(self.check(changed), ("confirmed", "oracle_observed"))
        self.assertEqual(self.check(same), ("not_reproduced", "oracle_silent"))

    def test_absent_to_present(self):
        self.assertEqual(oracles.state_change(base(before=None, after="x", marker_response=response()))[0],
                         "confirmed")

    def test_pickybooking_replay_new_booking_is_not_a_trashed_post(self):
        # pickybooking 1.0.36: the count rose from 4 to 5 because the form saved a booking. The finding claims
        # posts can be trashed, so only a fall counts.
        decision = oracles.state_change(base(before=4, after=5, expect="decreased", observed="Live posts",
                                             marker_response=response()))
        self.assertEqual(self.check(decision), ("not_reproduced", "oracle_silent"))
        self.assertIn("not the claimed change", decision[2])
        self.assertEqual(self.check(oracles.state_change(base(before=5, after=4, expect="decreased",
                                                              marker_response=response()))),
                         ("confirmed", "oracle_observed"))

    def test_counts_must_be_integers(self):
        for before, after in ((None, 1), ("4", "5"), (True, 2)):
            decision = oracles.state_change(base(before=before, after=after, expect="increased",
                                                 marker_response=response()))
            self.assertEqual(decision[0], "not_reproduced", (before, after))

    def test_removed_covers_trash_and_deletion_only(self):
        live = {"status": "publish", "title": "t"}
        for after, expected in (({"status": "trash", "title": "t"}, "confirmed"), (None, "confirmed"),
                                ({"status": "draft", "title": "t"}, "not_reproduced"), (live, "not_reproduced")):
            decision = oracles.state_change(base(before=live, after=after, expect="removed",
                                                 marker_response=response()))
            self.assertEqual(self.check(decision)[0], expected, after)
        already = oracles.state_change(base(before={"status": "trash"}, after=None, expect="removed",
                                            marker_response=response()))
        self.assertEqual(already[0], "not_reproduced")

    def test_baseline_making_the_same_change_is_normal_behaviour(self):
        decision = oracles.state_change(base(before=0, baseline_after=1, after=2, expect="increased",
                                             observed="Number of booking posts", marker_response=response()))
        self.assertEqual(self.check(decision), ("not_reproduced", "control_matched"))
        self.assertIn("normal behaviour", decision[2])

    def test_change_after_quiet_baseline_is_measured_from_the_baseline(self):
        decision = oracles.state_change(base(before=0, baseline_after=0, after=1, expect="increased",
                                             marker_response=response()))
        self.assertEqual(self.check(decision), ("confirmed", "oracle_observed"))
        self.assertIn("from 0 to 1", decision[2])

    def test_detail_is_bounded(self):
        decision = oracles.state_change(base(before="a" * 900, after="b" * 900, observed="x" * 600,
                                             marker_response=response()))
        self.assertLessEqual(len(self.check(decision) and decision[2]), 500)


class QueryLog(DecisionShape):
    def log(self, sql):
        return "2026-12-16T10:00:00.123456Z\t 12 Query\t%s\n" % sql

    def run_log(self, sql):
        return self.check(oracles.query_log(base(query_log=self.log(sql))))

    def test_quote_breaks_out(self):
        sql = "SELECT ID FROM wp_posts WHERE post_title LIKE '%{m}'/*{m}*/%' LIMIT 5".format(m=MARKER)
        self.assertEqual(self.run_log(sql), ("confirmed", "oracle_observed"))

    def test_backslash_escaped_quote(self):
        sql = "SELECT ID FROM wp_posts WHERE post_title LIKE '%{m}\\'/*{m}*/%' LIMIT 5".format(m=MARKER)
        self.assertEqual(self.run_log(sql), ("not_reproduced", "oracle_silent"))

    def test_doubled_quote(self):
        sql = "SELECT 1 WHERE a LIKE '%{m}''/*{m}*/%'".format(m=MARKER)
        self.assertEqual(self.run_log(sql), ("not_reproduced", "oracle_silent"))

    def test_unquoted_context_with_quote(self):
        sql = "SELECT 1 FROM t WHERE id = {m}'/*{m}*/".format(m=MARKER)
        self.assertEqual(self.run_log(sql), ("confirmed", "oracle_observed"))

    def test_comment_outside_string(self):
        sql = "SELECT 1 FROM t WHERE id = 1 /*{m}*/".format(m=MARKER)
        self.assertEqual(self.run_log(sql), ("confirmed", "oracle_observed"))

    def test_comment_text_inside_string_is_not_a_comment(self):
        sql = "INSERT INTO t VALUES ('{m} /*{m}*/ more')".format(m=MARKER)
        self.assertEqual(self.run_log(sql), ("not_reproduced", "oracle_silent"))

    def test_marker_in_double_quoted_string_with_single_quote(self):
        sql = "SELECT \"{m}'/*{m}*/\"".format(m=MARKER)
        self.assertEqual(self.run_log(sql), ("not_reproduced", "oracle_silent"))

    def test_no_marker_in_log(self):
        self.assertEqual(self.run_log("SELECT 1"), ("not_reproduced", "oracle_silent"))

    def test_entries_do_not_leak_quote_state(self):
        log = (self.log("SELECT 'unterminated") +
               self.log("SELECT 1 WHERE a = '%s'/*%s*/" % (MARKER, MARKER)))
        self.assertEqual(self.check(oracles.query_log(base(query_log=log))), ("confirmed", "oracle_observed"))

    def test_prepared_insert_of_escaped_value(self):
        sql = "INSERT INTO wp_options VALUES ('x', '{m}\\'/*{m}*/')".format(m=MARKER)
        self.assertEqual(self.run_log(sql), ("not_reproduced", "oracle_silent"))

    def test_headerless_log_is_split_by_line(self):
        log = "SELECT 'broken\nSELECT 1 WHERE a = '%s'/*%s*/\n" % (MARKER, MARKER)
        self.assertEqual(self.check(oracles.query_log(base(query_log=log))), ("confirmed", "oracle_observed"))


class HtmlMarker(DecisionShape):
    TAG = "<cvm-%s></cvm-%s>" % (MARKER[3:], MARKER[3:])

    def test_verbatim(self):
        decision = oracles.html_marker(base(marker_response=response("<p>" + self.TAG + "</p>",
                                                                       headers={"content-type": "text/html; charset=UTF-8"})))
        self.assertEqual(self.check(decision), ("confirmed", "oracle_observed"))

    def test_escaped(self):
        decision = oracles.html_marker(base(marker_response=response("<p>&lt;cvm-%s&gt;</p>" % MARKER[3:])))
        self.assertEqual(self.check(decision), ("not_reproduced", "oracle_silent"))
        self.assertIn("escaped", decision[2])

    def test_json_response_is_not_html(self):
        decision = oracles.html_marker(base(marker_response=response(self.TAG, headers={"content-type": "application/json"})))
        self.assertEqual(self.check(decision), ("not_reproduced", "oracle_silent"))

    def test_control_matched(self):
        decision = oracles.html_marker(base(marker_response=response(self.TAG), control=response(self.TAG)))
        self.assertEqual(self.check(decision), ("not_reproduced", "control_matched"))


class Others(DecisionShape):
    def test_listener(self):
        hits = [{"method": "GET", "path": "/" + MARKER, "query": "", "body": ""}]
        self.assertEqual(self.check(oracles.listener(base(hits=hits))), ("confirmed", "oracle_observed"))
        other = [{"method": "GET", "path": "/" + CONTROL, "query": "", "body": ""}]
        self.assertEqual(self.check(oracles.listener(base(hits=other))), ("not_reproduced", "oracle_silent"))
        self.assertEqual(oracles.listener(base(hits=[]))[0], "not_reproduced")

    def test_listener_query_carries_token(self):
        hits = [{"method": "GET", "path": "/", "query": "t=" + MARKER}]
        self.assertEqual(oracles.listener(base(hits=hits))[0], "confirmed")

    def test_file_read(self):
        self.assertEqual(oracles.file_read(base(marker_response=response("CVM-FILE " + MARKER)))[0], "confirmed")
        self.assertEqual(oracles.file_read(base(marker_response=response("missing")))[0], "not_reproduced")
        decision = oracles.file_read(base(marker_response=response(MARKER), control=response(MARKER)))
        self.assertEqual(self.check(decision), ("not_reproduced", "control_matched"))

    def test_file_write(self):
        self.assertEqual(oracles.file_write(base(write_exists=True))[0], "confirmed")
        self.assertEqual(oracles.file_write(base(write_exists=False))[0], "not_reproduced")

    def test_unserialize(self):
        self.assertEqual(oracles.unserialize(base(probe_log="Cvm_other\nCvm_%s\n" % MARKER))[0], "confirmed")
        self.assertEqual(oracles.unserialize(base(probe_log="Cvm_%s2\n" % MARKER))[0], "not_reproduced")
        self.assertEqual(oracles.unserialize(base(probe_log=""))[0], "not_reproduced")

    def test_redirect(self):
        url = "http://cvm-listener:8080/" + MARKER
        ok = response("", 302, {"location": url})
        self.assertEqual(self.check(oracles.redirect(base(marker_response=ok))), ("confirmed", "oracle_observed"))
        fallback = response("", 302, {"Location": "http://wp/wp-admin/"})
        self.assertEqual(oracles.redirect(base(marker_response=fallback))[0], "not_reproduced")
        not_redirect = response(url, 200, {"location": url})
        self.assertEqual(oracles.redirect(base(marker_response=not_redirect))[0], "not_reproduced")


class Dispatch(unittest.TestCase):
    def test_every_protocol_oracle_has_a_function(self):
        pages = {kind for kinds in confirm_protocol.PAGE_ORACLES.values() for kind in kinds}
        self.assertEqual(set(oracles.ORACLES), set(confirm_protocol.ORACLES) | pages)

    def test_missing_input_is_not_an_exception(self):
        self.assertEqual(oracles.decide("redirect", {})[0], "harness_error")
        self.assertEqual(oracles.decide("nope", {})[:2], ("not_testable", "no_oracle"))


if __name__ == "__main__":
    unittest.main()
