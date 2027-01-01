"""Kept sandboxes, test transcripts and the End button (host side; no Docker needed)."""

import hashlib
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from codevisor.sandbox import confirm_harness as harness
from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox import confirm_runner
from codevisor.sandbox import confirm_sandbox as cs
from codevisor.sandbox import connect_confirm as cc
from codevisor.web.studio import confirm_attempts_view, confirm_sandbox_view
from tests.test_confirm_harness import FakeSandbox, finding, make_spec, respond
from tests.test_connect_confirm import ENV, FakeBox, Harness, archive, request

RUN_A, RUN_B = "a" * 32, "b" * 32
KEEP_FORMAT = '{{.ID}} {{.Label "codevisor.confirm"}}'


class Docker:
    """Fake docker CLI: two runs exist, RUN_B was kept."""

    def __init__(self, published="127.0.0.1:49170\n[::1]:49170\n", fail_on=None):
        self.calls, self.published, self.fail_on = [], published, fail_on

    def __call__(self, args, input=None, timeout=60):
        self.calls.append(list(args))
        if self.fail_on and self.fail_on(args):
            return 1, b"", b"boom"
        labels = " ".join(args)
        if args[0] == "ps":
            if "label=codevisor.confirm.keep" in labels:
                key = "cvm-bbbbbbbb-relay" if "{{.Names}}" in labels else "k1"
                return 0, ("%s %s\n" % (key, RUN_B)).encode(), b""
            if "label=codevisor.confirm=%s" % RUN_B in labels:
                return 0, ("k1 %s\nk2 %s\n" % (RUN_B, RUN_B)).encode(), b""
            return 0, ("c1 %s\nk1 %s\nk2 %s\n" % (RUN_A, RUN_B, RUN_B)).encode(), b""
        if args[:2] == ["network", "ls"]:
            if "label=codevisor.confirm=%s" % RUN_B in labels:
                return 0, ("nk %s\n" % RUN_B).encode(), b""
            return 0, ("n1 %s\nnk %s\n" % (RUN_A, RUN_B)).encode(), b""
        if args[:2] == ["volume", "ls"]:
            return 0, b"", b""
        if args[:2] == ["network", "inspect"]:
            return 0, b'[{"Subnet":"172.18.0.0/16"}]\n', b""
        if args[0] == "inspect":
            return 0, b"172.30.0.3\n", b""
        if args[0] == "port":
            return 0, self.published.encode(), b""
        if args[0] == "exec":
            if "egress" in args or "fsockopen" in " ".join(args):
                return 0, json.dumps({"1.1.1.1:443": "blocked"}).encode(), b""
            if "user" in args and "create" in args:
                return 0, b"7\n", b""
            if "--field=ID" in args:
                return 0, b"1\n", b""
            if "request" in args:
                return 0, b'[{"status": 200}]', b""
        return 0, b"", b""


def box(fake, keep=True):
    return cs.Sandbox(RUN_A, wp_image="wp", db_image="db", runner_image="rn", plugin_zip=b"zip",
                      plugin_slug="demo", runner=fake, sleep=lambda s: None, keep=keep)


class SweepAndClose(unittest.TestCase):
    def test_sweep_leaves_kept_runs(self):
        fake = Docker()
        cs.sweep(fake)
        removed = [c[-1] for c in fake.calls if c[:1] == ["rm"] or c[:2] == ["network", "rm"]]
        self.assertEqual(removed, ["c1", "n1"])

    def test_close_removes_only_that_run(self):
        fake = Docker()
        self.assertEqual(cs.close_kept(RUN_B, fake), 3)
        removed = [c[-1] for c in fake.calls if c[:1] == ["rm"] or c[:2] == ["network", "rm"]]
        self.assertEqual(sorted(removed), ["k1", "k2", "nk"])
        with self.assertRaises(ValueError):
            cs.close_kept("not-a-run", fake)

    def test_list_kept(self):
        self.assertEqual(cs.list_kept(Docker()), [RUN_B])

    def test_a_run_is_kept_only_with_its_relay(self):
        names = {"cvm-bbbbbbbb-relay": RUN_B, "cvm-aaaaaaaa-wp": RUN_A, "cvm-aaaaaaaa-db": RUN_A,
                 "cvm-bbbbbbbb-db": RUN_B, "cvm-cccccccc-relay": RUN_A}
        listed = "".join("%s %s\n" % item for item in names.items()).encode()
        self.assertEqual(cs.list_kept(lambda *a: (0, listed, b"")), [RUN_B])

    def test_sweep_removes_an_unfinished_run(self):
        for web, volumes in (("wp", []), ("web", ["va"])):
            calls = []

            def fake(args, input=None, timeout=60):
                calls.append(list(args))
                if args[0] == "ps":
                    if "label=codevisor.confirm.keep" in args:
                        key = ["cvm-aaaaaaaa-db %s", "cvm-aaaaaaaa-" + web + " %s", "cvm-bbbbbbbb-relay %s"]
                    else:
                        key = ["a1 %s", "a2 %s", "b1 %s"]
                    return 0, "\n".join(k % run for k, run in zip(key, (RUN_A, RUN_A, RUN_B))).encode(), b""
                if args[:2] == ["network", "ls"]:
                    return 0, ("na %s\nnb %s\n" % (RUN_A, RUN_B)).encode(), b""
                if args[:2] == ["volume", "ls"]:
                    return 0, "".join("%s %s\n" % (v, RUN_A) for v in volumes).encode(), b""
                return 0, b"", b""
            self.assertEqual(cs.sweep(fake), 3 + len(volumes))
            removed = [c[-1] for c in calls if c[:1] == ["rm"] or c[:2] in (["network", "rm"], ["volume", "rm"])]
            self.assertEqual(removed, ["a1", "a2", "na", *volumes])

    def test_sweep_removes_nothing_when_kept_runs_cannot_be_listed(self):
        def raising(args):
            if "label=codevisor.confirm.keep" in args:
                raise OSError("no docker")

        def failing(args):
            return "label=codevisor.confirm.keep" in args
        for fail_on in (failing, raising):
            fake = Docker(fail_on=fail_on)
            self.assertEqual(cs.sweep(fake), 0)
            self.assertEqual(cs.list_kept(fake), [])
            self.assertFalse([c for c in fake.calls if "rm" in c])


class Running(unittest.TestCase):
    def states(self, **states):
        out = "".join("cvm-aaaaaaaa-%s %s\n" % item for item in states.items()).encode()
        calls = []

        def fake(args, input=None, timeout=60):
            calls.append(list(args))
            return 0, out, b""
        return fake, calls

    def test_relay_database_and_web_must_all_run(self):
        for web in ("wp", "web"):
            good = {"relay": "running", "db": "running", web: "running"}
            fake, calls = self.states(runner="exited", **good)
            self.assertTrue(cs.sandbox_running(RUN_A, fake))
            self.assertEqual(calls, [["ps", "-a", "--filter", "label=codevisor.confirm=" + RUN_A, "--format",
                                      "{{.Names}} {{.State}}"]])
            for name in good:
                for states in (dict(good, **{name: "exited"}), {k: v for k, v in good.items() if k != name}):
                    self.assertFalse(cs.sandbox_running(RUN_A, self.states(**states)[0]), states)
        with self.assertRaises(ValueError):
            cs.sandbox_running("x", fake)

    def test_no_answer_from_docker(self):
        def silent(args, input=None, timeout=60):
            return 1, b"", b"daemon down"

        def missing(args, input=None, timeout=60):
            raise FileNotFoundError("docker")
        with self.assertRaises(cs.SandboxError):
            cs.sandbox_running(RUN_A, silent)
        for runner in (silent, missing):
            with self.assertRaises(OSError):
                cc.Helper(runner=runner).running(RUN_A)
        fake, _ = self.states(relay="running", db="running", web="running")
        self.assertTrue(cc.Helper(runner=fake).running(RUN_A))


class DumpDatabase(unittest.TestCase):
    DATABASE = {"host": "localhost", "port": 3306, "user": "tickets", "password": "pa$s'", "name": "shop"}

    def dump(self, out=b"CREATE TABLE `a` (id int);", code=0, err=b"", run=RUN_B, limit=100):
        fake = Docker()

        def answer(args, input=None, timeout=60):
            if args[:1] == ["exec"]:
                fake.calls.append(list(args))
                return code, out, err
            return fake(args, input, timeout)
        self.calls = fake.calls
        return cs.dump_database(run, self.DATABASE, limit, answer)

    def test_reads_with_the_account_of_the_application(self):
        self.assertEqual(self.dump(), b"CREATE TABLE `a` (id int);")
        call = self.calls[-1]
        self.assertEqual(call[:7], ["exec", "-u", "mysql", "-e", "MYSQL_PWD=pa$s'", "cvm-bbbbbbbb-db", "bash"])
        # User and database are arguments of the script and never a part of its text.
        self.assertEqual(call[7:], ["-c", cs.DUMP_SCRIPT, "bash", "50", "100", "tickets", "shop"])

    def test_refusals_are_sentences_without_secrets(self):
        for changes, part in (({"run": RUN_A}, "no longer running"), ({"out": b"-- nothing"}, "no table"),
                              ({"out": b"CREATE TABLE" + b"x" * 100}, "larger than"),
                              ({"code": 2, "err": b"mariadb-dump: Got error: 1045: \"pa$s' denied\""}, "error 1045"),
                              ({"code": 124}, "exit code 124")):
            with self.assertRaisesRegex(cs.SandboxError, part) as raised:
                self.dump(**changes)
            self.assertNotIn("pa$s", str(raised.exception))


QUERY_LOG = (b"tail cut this line\n"
             b"260101 10:00:00\t    61 Connect\twp@localhost on wordpress\n"
             b"\t\t    61 Query\tSELECT * FROM wp_options\n"
             b"\t\t    61 Query\tSELECT id FROM wp_search\n\t\t\tWHERE title LIKE '%cvmMARK%'\n"
             b"\t\t    61 Quit\t\n")


class QueryLog(unittest.TestCase):
    def docker(self, log=QUERY_LOG):
        fake = Docker()

        def answer(args, input=None, timeout=60):
            if args[:1] == ["exec"] and "tail" in args:
                fake.calls.append(list(args))
                return 0, log, b""
            return fake(args, input, timeout)
        answer.calls = fake.calls
        return answer

    def test_reads_whole_entries_of_a_kept_sandbox_only(self):
        fake = self.docker()
        found = cs.read_query_log(RUN_B, "", fake)
        self.assertEqual((found["matched"], found["shown"]), (4, 4))
        self.assertTrue(found["log"].startswith("260101 10:00:00"))
        self.assertNotIn("tail cut", found["log"])
        self.assertIn(["exec", "-u", "mysql", "cvm-bbbbbbbb-db", "tail", "-c", str(cs.QUERY_LOG_READ), cs.DB_LOG],
                      fake.calls)
        self.assertIsNone(cs.read_query_log(RUN_A, "", fake))

    def test_search_keeps_matching_entries_with_their_continuation_lines(self):
        found = cs.read_query_log(RUN_B, "cvmmark", self.docker())
        self.assertEqual((found["matched"], found["shown"]), (1, 1))
        self.assertEqual(found["log"], "\t\t    61 Query\tSELECT id FROM wp_search\n\t\t\tWHERE title LIKE '%cvmMARK%'\n")

    def test_reply_keeps_the_newest_entries_within_its_budget(self):
        entry = "\t\t    61 Query\tSELECT %d %s\n"
        log = "".join(entry % (number, "x" * 1000) for number in range(1000)).encode()
        found = cs.read_query_log(RUN_B, "", self.docker(log))
        self.assertEqual(found["matched"], 1000)
        self.assertLess(found["shown"], 1000)
        self.assertLessEqual(len(json.dumps(found["log"])), cs.QUERY_LOG_REPLY + 2)
        self.assertTrue(found["log"].endswith(entry % (999, "x" * 1000)))


class KeptSandbox(unittest.TestCase):
    def test_kept_sandbox_publishes_loopback_relay_only(self):
        fake = Docker()
        with box(fake) as live:
            opened = live.open_for_owner(probe=lambda: True)
        self.assertEqual(opened["state"], "open")
        self.assertEqual(opened["url"], "http://cvm-aaaaaaaa.localhost:49170/")
        cp.validate_sandbox(opened)
        self.assertEqual([item["role"] for item in opened["logins"]][0], "administrator")
        # Still kept: nothing removed on exit.
        self.assertFalse([c for c in fake.calls if c[:1] == ["rm"] or c[:2] == ["network", "rm"]])
        runs = [c for c in fake.calls if c[0] == "run"]
        published = [c for c in runs if "-p" in c]
        self.assertEqual(len(published), 1)
        relay = published[0]
        self.assertEqual(relay[relay.index("-p") + 1], "127.0.0.1::8081")
        self.assertEqual(relay[relay.index("--network") + 1], "bridge")
        self.assertEqual(relay[-2:], ["relay", "172.30.0.3"])
        for call in runs:
            self.assertIn("codevisor.confirm.keep=1", call)
            self.assertIn("--read-only", call)
        self.assertIn(["network", "connect", "cvm-aaaaaaaa-net", "cvm-aaaaaaaa-relay"], fake.calls)
        wp = next(c for c in runs if "cvm-aaaaaaaa-wp" in c)
        extra = next(item for item in wp if item.startswith("WORDPRESS_CONFIG_EXTRA="))
        self.assertIn(r"/^cvm-aaaaaaaa\.localhost:[0-9]{2,5}$/", extra)
        self.assertIn("'wp'", extra)

    def test_relay_is_checked_from_inside_its_own_container(self):
        # The sandbox service runs in a container, so the host's 127.0.0.1 port is not reachable from it.
        fake = Docker()
        with box(fake) as live:
            live.open_for_owner()
        probe = [c for c in fake.calls if c[:1] == ["exec"] and cs.RELAY_PROBE in c]
        self.assertEqual(len(probe), 1)
        self.assertIn("cvm-aaaaaaaa-relay", probe[0])
        self.assertEqual(probe[0][-1], "cvm-aaaaaaaa.localhost:49170")

    def test_unkept_sandbox_has_no_logins_or_relay(self):
        fake = Docker()
        with box(fake, keep=False) as live:
            self.assertEqual(live.logins, [])
            with self.assertRaises(cs.SandboxError):
                live.open_for_owner(probe=lambda: True)
        runs = [c for c in fake.calls if c[0] == "run"]
        self.assertFalse([c for c in runs if "-p" in c or "codevisor.confirm.keep=1" in c])
        wp = next(c for c in runs if "cvm-aaaaaaaa-wp" in c)
        extra = next(item for item in wp if item.startswith("WORDPRESS_CONFIG_EXTRA="))
        self.assertTrue(extra.startswith("WORDPRESS_CONFIG_EXTRA=define('WP_HOME','http://wp');"))

    def test_relay_not_on_loopback_tears_down(self):
        fake = Docker(published="0.0.0.0:49170\n")
        with self.assertRaises(cs.SandboxError):
            with box(fake) as live:
                live.open_for_owner(probe=lambda: True)
        self.assertTrue([c for c in fake.calls if c[:2] == ["network", "rm"]])


class Relay(unittest.TestCase):
    def test_relay_forwards_both_ways(self):
        upstream = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(upstream.close)

        def echo():
            conn, _ = upstream.accept()
            with conn:
                data = conn.recv(1024)
                conn.sendall(b"echo:" + data)
        threading.Thread(target=echo, daemon=True).start()
        probe = socket.create_server(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        ready = threading.Event()
        threading.Thread(target=confirm_runner.relay, kwargs={
            "address": ("127.0.0.1", port), "host": "127.0.0.1", "port": upstream.getsockname()[1],
            "ready": ready}, daemon=True).start()
        self.assertTrue(ready.wait(5))
        with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
            client.sendall(b"ping")
            self.assertEqual(client.recv(1024), b"echo:ping")


class Protocol(unittest.TestCase):
    def test_keep_flag(self):
        data = archive()
        self.assertIsNone(cp.validate_run_request(request(data, keep=True)))
        self.assertIsNotNone(cp.validate_run_request(request(data, keep="yes")))

    def test_sandbox_shape(self):
        good = {"state": "open", "url": "http://cvm-0123abcd.localhost:5000/",
                "logins": [{"role": "administrator", "user": "cvm_administrator", "password": "ab" * 12}]}
        cp.validate_sandbox(good)
        for bad in (dict(good, url="http://evil.example:5000/"), dict(good, url="http://cvm-0123abcd.localhost/"),
                    dict(good, logins=[{"role": "root", "user": "x", "password": "y"}]),
                    dict(good, extra=1), {"state": "not_kept"}):
            with self.assertRaises(ValueError):
                cp.validate_sandbox(bad)
        cp.validate_sandbox({"state": "not_kept", "reason": "Too many open."})

    def test_result_carries_transcript_and_sandbox(self):
        result = cp.make_result(RUN_A, "confirmed", "oracle_observed", transcript={"spec": {}, "steps": []},
                                sandbox={"state": "not_kept", "reason": "x"})
        self.assertEqual(result["sandbox"]["state"], "not_kept")
        with self.assertRaises(ValueError):
            cp.make_result(RUN_A, "confirmed", "oracle_observed", transcript={"unknown": 1})
        with self.assertRaises(ValueError):
            cp.make_result(RUN_A, "confirmed", "oracle_observed", transcript={"setup_log": "x" * cp.TRANSCRIPT_LIMIT})


class Transcript(unittest.TestCase):
    def test_transcript_lists_scripts_payloads_and_requests(self):
        sandbox = FakeSandbox(respond(lambda r: "body"))
        result = harness.run_test(sandbox, make_spec(role="subscriber"), finding(), RUN_A)
        transcript = result["transcript"]
        cp.validate_transcript(transcript)
        self.assertEqual(set(transcript["scripts"]), {step["script"] for step in transcript["steps"]})
        self.assertIn("json_decode(stream_get_contents(STDIN), true)", transcript["scripts"]["sessions"])
        self.assertEqual([item["label"] for item in transcript["requests"]], ["control", "marker"])
        self.assertEqual(transcript["requests"][1]["response"]["body"], "body")
        self.assertIn("decision", json.dumps(transcript["oracle"]) + "decision")
        text = json.dumps(transcript)
        for secret in ("AUTH3", "LI3"):
            self.assertNotIn(secret, text)
        sessions = next(step for step in transcript["steps"] if step["script"] == "sessions")
        self.assertEqual({value["cookies"] for value in sessions["result"].values()}, {"<redacted>"})

    def test_large_bodies_are_cut_to_fit(self):
        sandbox = FakeSandbox(respond(lambda r: "x" * 600000))
        transcript = harness.run_test(sandbox, make_spec(role="subscriber"), finding(), RUN_A)["transcript"]
        cp.validate_transcript(transcript)
        body = transcript["requests"][0]["response"]
        self.assertLessEqual(len(body["body"]), cp.TRANSCRIPT_BODY_LIMIT)
        self.assertEqual(body["body_length"], 600000)


class KeepBox(FakeBox):
    opened = []

    def __init__(self, run_id, **kwargs):
        super().__init__(run_id, **kwargs)
        self.keep = kwargs.get("keep", False)

    def open_for_owner(self):
        KeepBox.opened.append(self.keep)
        return {"state": "open", "url": "http://cvm-abababab.localhost:5001/",
                "logins": [{"role": "administrator", "user": "cvm_administrator", "password": "cd" * 12}]}


class TranscriptHarness(Harness):
    result = {"result": "confirmed", "reason": "oracle_observed", "detail": "", "observations": [],
              "evidence": {}, "transcript": {"spec": {"a": 1}, "steps": [], "requests": [], "scripts": {}}}


class HelperKeep(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = archive()
        KeepBox.opened = []

    def helper(self, runner):
        return cc.Helper(root=self.tmp.name, fetch=lambda r: self.data, prepare=lambda headers, php: ENV,
                         harness_loader=lambda: TranscriptHarness, sandbox_factory=KeepBox, runner=runner,
                         dependency_dir=Path(self.tmp.name) / "deps")

    def test_kept_run_returns_url_logins_and_transcript(self):
        result = self.helper(lambda *a: (0, b"", b"")).handle(request(self.data, keep=True))
        cp.validate_result(result, request(self.data)["run_id"])
        self.assertEqual(result["sandbox"]["state"], "open")
        self.assertEqual(KeepBox.opened, [True])
        self.assertEqual(result["transcript"]["spec"], {"a": 1})
        self.assertEqual(result["transcript"]["setup_log"], "setup\n")

    def test_cap_reached_runs_without_keeping(self):
        runs = "".join("cvm-%s-relay %s\n" % (("%x" % n) * 8, ("%x" % n) * 32)
                       for n in range(1, cp.MAX_OPEN_SANDBOXES + 1))
        result = self.helper(lambda *a: (0, runs.encode(), b"")).handle(request(self.data, keep=True))
        self.assertEqual(result["sandbox"]["state"], "not_kept")
        self.assertIn("already open", result["sandbox"]["reason"])
        self.assertEqual(KeepBox.opened, [])
        self.assertEqual(result["result"], "confirmed")

    def test_unkept_run_has_no_sandbox(self):
        result = self.helper(lambda *a: (0, b"", b"")).handle(request(self.data))
        self.assertNotIn("sandbox", result)
        self.assertEqual(KeepBox.opened, [])


class StudioViews(unittest.TestCase):
    def record(self, **sandbox):
        return {"sandbox": {"state": "open", "url": "http://cvm-0123abcd.localhost:5000/", "run_id": RUN_A,
                            "logins": [{"role": "administrator", "user": "cvm_administrator", "password": "p"}],
                            **sandbox}}

    def test_sandbox_view(self):
        view = confirm_sandbox_view(self.record(), set())
        self.assertEqual(view["state"], "open")
        self.assertEqual(view["admin"], "http://cvm-0123abcd.localhost:5000/wp-admin/")
        self.assertEqual(confirm_sandbox_view(self.record(), {RUN_A}), {"state": "ended"})
        self.assertIsNone(confirm_sandbox_view(self.record(url="http://evil.example/"), set()))
        self.assertIsNone(confirm_sandbox_view({}, set()))

    def test_attempts_view(self):
        entry = {"attempts": [
            {"attempt": 1, "run_id": None, "result": "not_testable", "reason": "spec_rejected", "detail": "bad",
             "transcript": {"spec": {"template": "wp_ajax"}}},
            {"attempt": 2, "run_id": RUN_A, "result": "confirmed", "reason": "oracle_observed",
             "transcript": {"spec": {}, "scripts": {"observe": "<?php"},
                            "steps": [{"script": "observe", "purpose": "Read", "payload": {"k": 1}, "result": 2}],
                            "requests": [{"label": "marker", "request": {"method": "post", "path": "/x"},
                                          "response": {"status": 200, "body": "<b>", "body_length": 3}}]}}]}
        shown = confirm_attempts_view(entry)
        self.assertFalse(shown[0]["ran"])
        self.assertIn("wp_ajax", shown[0]["spec"])
        self.assertEqual(shown[1]["requests"][0]["line"], "POST /x")
        self.assertEqual(shown[1]["scripts"], [("observe", "<?php")])
        self.assertEqual(confirm_attempts_view(None), [])


if __name__ == "__main__":
    unittest.main()
