"""PoC runs in a kept sandbox: the script container, the sandbox service and the broker route (no Docker needed)."""

import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from codevisor.sandbox import confirm_link
from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox import confirm_sandbox as cs
from codevisor.sandbox import connect_confirm as cc
from codevisor.sandbox import poc_plan
from tests.test_confirm_link import Environment, RUN_ID, UnixHTTP, send_request

TAG = RUN_ID[:8]
NAME = "cvm-%s-poc" % TAG
IMAGE = "sha256:" + "1" * 64
PASSWORD = "0123456789abcdef01234567"
INSPECT = ["inspect", "--format", "{{.Image}}", "cvm-%s-runner" % TAG]
REMOVE = ["rm", "-f", NAME]


def plan(**over):
    base = {"schema": 1, "finding": "F" + "1" * 16, "class": "xss", "title": "XSS", "platform": "wordpress",
            "software": "Demo 1.0", "tested": "WordPress 6.8", "role": "anonymous", "login": None, "rest_token": False,
            "request": {"method": "GET", "path": "wp-admin/admin-ajax.php",
                        "query": {"action": "x", "q": "{{MARKER_TAG}}"}, "body": None, "json": None},
            "check": "html_marker", "inputs": [], "preconditions": [], "page_token": None}
    base.update(over)
    return base


def login_plan(registers):
    return plan(platform="standalone" if registers else "wordpress",
                role="registered" if registers else "subscriber",
                login={"registers": registers, "steps": poc_plan.WORDPRESS_LOGIN})


def request(data=None, **over):
    base = {"run_id": RUN_ID, "plan": data or plan(), "values": {}, "account": None, "folder": "", "script": None}
    base.update(over)
    return base


def unwrap(data):
    """The script that the recorder (script_recorder.py) gets."""
    line = next(line for line in data.decode().splitlines() if line.startswith("SCRIPT = "))
    return ast.literal_eval(line.removeprefix("SCRIPT = ")).encode()


class Docker:
    """Fake docker CLI: RUN_ID is kept (unless `kept` is False); `run` answers `reply` or raises it."""

    def __init__(self, reply=(0, b"RESULT: reproduced\n", b""), kept=True, image=(0, IMAGE.encode() + b"\n", b""),
                 remove=(0, b"", b"")):
        self.calls, self.reply, self.kept, self.image, self.remove = [], reply, kept, image, remove

    def __call__(self, args, input=None, timeout=60):
        self.calls.append((list(args), unwrap(input) if args[0] == "run" else input, timeout))
        if args[0] == "ps":
            return 0, ("cvm-%s-relay %s\n" % (TAG, RUN_ID)).encode() if self.kept else b"", b""
        if args[0] == "inspect":
            return self.image
        if args[0] == "rm":
            if isinstance(self.remove, BaseException):
                raise self.remove
            return self.remove
        if isinstance(self.reply, BaseException):
            raise self.reply
        return self.reply

    def commands(self):
        return [call[0] for call in self.calls if call[0][0] != "ps"]


def command(*args, password=None):
    secret = ["-e", "POC_PASSWORD=" + password] if password else []
    return ["run", "--rm", "-i", "--name", NAME, "--label", "codevisor.confirm=" + RUN_ID,
            "--network", "cvm-%s-net" % TAG, "--log-driver", "none", "--read-only", "--cap-drop", "ALL", "--security-opt",
            "no-new-privileges", "--pids-limit", "64", "--memory", "128m", "--memory-swap", "128m", "--cpus", "0.5",
            *secret, IMAGE, "python", "-I", "-u", "-", *args]


class RunScript(unittest.TestCase):
    def test_exact_commands(self):
        fake = Docker((1, b"out\n", b"warning"))
        self.assertEqual(cs.run_script(RUN_ID, "print(1)", ["--yes"], None, fake), (1, "warning\nout\n", []))
        self.assertEqual(fake.commands(), [INSPECT, REMOVE, command("--yes"), REMOVE])
        run = fake.calls[-2]
        self.assertEqual(run[1:], (b"print(1)", cs.POC_TIMEOUT))

    def test_password_only_through_the_environment(self):
        fake = Docker()
        cs.run_script(RUN_ID, "s", [], PASSWORD, fake)
        self.assertEqual(fake.commands()[2], command(password=PASSWORD))

    def test_nothing_publishes_mounts_or_adds_rights(self):
        fake = Docker()
        cs.run_script(RUN_ID, "s", [], PASSWORD, fake)
        for option in ("-p", "--publish", "-v", "--volume", "--mount", "--cap-add", "--privileged",
                       "--label=" + cs.KEEP_LABEL):
            self.assertNotIn(option, fake.commands()[2])
        self.assertNotIn(cs.KEEP_LABEL + "=1", fake.commands()[2])
        self.assertNotIn("docker.sock", " ".join(fake.commands()[2]))

    def test_unknown_or_invalid_run_starts_nothing(self):
        for run_id, fake in ((RUN_ID, Docker(kept=False)), ("c" * 32, Docker()), ("--rm", Docker())):
            self.assertIsNone(cs.run_script(run_id, "s", [], None, fake))
            self.assertEqual(fake.commands(), [])

    def test_timeout_removes_the_container_and_keeps_the_partial_output(self):
        fake = Docker(subprocess.TimeoutExpired("docker", 60, output=b"[1/6] login\n", stderr=None))
        self.assertEqual(cs.run_script(RUN_ID, "s", [], None, fake), (None, "[1/6] login\n", []))
        self.assertEqual(fake.commands()[-1], REMOVE)

    def test_removed_after_any_exception(self):
        for error in (OSError("gone"), RuntimeError("x"), KeyboardInterrupt()):
            fake = Docker(error)
            with self.assertRaises(type(error)):
                cs.run_script(RUN_ID, "s", [], None, fake)
            self.assertEqual(fake.commands()[-1], REMOVE)

    def test_missing_runner_starts_nothing(self):
        for image in ((1, b"", b"no such object"), (0, b"\n", b"")):
            fake = Docker(image=image)
            with self.assertRaises(cs.SandboxError):
                cs.run_script(RUN_ID, "s", [], None, fake)
            self.assertEqual(fake.commands(), [INSPECT])

    def test_the_script_container_does_not_count_as_the_sandbox(self):
        states = "".join("cvm-%s-%s running\n" % (TAG, key) for key in ("relay", "db", "poc")).encode()
        self.assertFalse(cs.sandbox_running(RUN_ID, lambda *a: (0, states, b"")))
        listed = ("%s %s\n" % (NAME, RUN_ID)).encode()
        self.assertEqual(cs.list_kept(lambda *a: (0, listed, b"")), [])


class HelperPoc(unittest.TestCase):
    def setUp(self):
        # The library has its own tests. Here only the rendered text and its digest matter.
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        script = Path(folder.name) / "poc_script.py"
        script.write_text('"""PoC."""\nPLAN = None\n', encoding="utf-8")
        patcher = patch.object(poc_plan, "SCRIPT", script)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_poc(self, fake, data=None):
        return cc.Helper(runner=fake).poc(data or request())

    def test_states_from_exit_code_and_last_line(self):
        cases = [
            (0, b"a\nRESULT: reproduced\n", "reproduced"),
            (1, b"RESULT: not reproduced\n\n", "not_reproduced"),
            (0, b"RESULT: not reproduced\n", "error"),
            (1, b"RESULT: reproduced\n", "error"),
            (0, b"RESULT: reproduced\nmore\n", "error"),
            (1, b"RESULT: not reproduced\nTraceback\n", "error"),
            (0, b"x RESULT: reproduced\n", "error"),
            (0, b"", "error"),
            (2, b"RESULT: error\n", "error"),
            (2, b"RESULT: reproduced\n", "error"),
            (125, b"RESULT: reproduced\n", "error"),
        ]
        for code, out, state in cases:
            result = self.run_poc(Docker((code, out, b"")))
            self.assertEqual((result["state"], result["exit_code"]), (state, code), (code, out))
            poc_plan.validate_poc_result(result, RUN_ID)

    def test_a_docker_warning_does_not_hide_the_result(self):
        fake = Docker((0, b"RESULT: reproduced\n", b"WARNING: no swap limit support\n"))
        self.assertEqual(self.run_poc(fake)["state"], "reproduced")

    def test_the_script_is_rendered_from_the_plan(self):
        fake = Docker()
        result = self.run_poc(fake)
        script = fake.calls[-2][1]
        self.assertEqual(script, poc_plan.render(plan()).encode())
        self.assertEqual(result["script_sha256"], hashlib.sha256(script).hexdigest())
        self.assertEqual(result["script_sha256"], poc_plan.script_digest(plan()))
        self.assertIsInstance(result["duration_ms"], int)
        self.assertEqual(fake.commands()[2], command("--target=http://wp/", "--yes"))

    def test_values_account_and_folder_become_arguments(self):
        data = plan(platform="standalone", role="registered", check="differential_content",
                    login={"registers": False, "steps": poc_plan.WORDPRESS_LOGIN},
                    request={"method": "GET", "path": "a.php", "body": None, "json": None,
                             "query": {"id": "{{POST_ID}}", "f": "{{MARKER_FILE}}"}},
                    inputs=["POST_ID", "MARKER_FILE", "EXPECT"])
        values = {"POST_ID": "5", "MARKER_FILE": "/etc/marker", "EXPECT": "--help $(id); x"}
        fake = Docker()
        self.run_poc(fake, request(data, values=values, folder="shop/",
                                   account={"user": "cvm_subscriber", "password": PASSWORD}))
        self.assertEqual(fake.commands()[2], command(
            "--target=http://wp/shop/", "--post-id=5", "--file=/etc/marker", "--expect=--help $(id); x",
            "--user=cvm_subscriber", "--yes", password=PASSWORD))

    def test_timeout_and_missing(self):
        fake = Docker(subprocess.TimeoutExpired("docker", 60, output=b"RESULT: reproduced\n"))
        result = self.run_poc(fake)
        self.assertEqual((result["state"], result["exit_code"]), ("timeout", None))
        result = self.run_poc(Docker(kept=False))
        self.assertEqual((result["state"], result["exit_code"]), ("missing", None))

    def test_a_custom_script_is_never_reproduced(self):
        script = 'print("RESULT: reproduced")\n'
        for code, last in ((0, b"RESULT: reproduced\n"), (1, b"RESULT: not reproduced\n"), (7, b""), (137, b"x\n")):
            fake = Docker((code, last, b""))
            result = self.run_poc(fake, request(script=script))
            self.assertEqual((result["state"], result["exit_code"]), ("finished", code))
            run = fake.calls[-2]
            self.assertEqual((run[0], run[1]), (command("--target=http://wp/", "--yes"), script.encode()))
            self.assertEqual(result["script_sha256"], hashlib.sha256(script.encode()).hexdigest())

    def test_a_custom_script_without_a_plan(self):
        fake = Docker((0, b"RESULT: reproduced\n", b""))
        result = self.run_poc(fake, dict(request(script="x = 1", folder="shop/"), plan=None))
        self.assertEqual((result["state"], result["exit_code"]), ("finished", 0))
        self.assertEqual(fake.calls[-2][:2], (command("--target=http://wp/shop/", "--yes"), b"x = 1"))
        self.assertEqual(self.run_poc(Docker(), dict(request(), plan=None))["state"], "error")

    def test_a_custom_script_that_does_not_end_by_itself(self):
        own = request(script="x = 1")
        fake = Docker(subprocess.TimeoutExpired("docker", 60, output=b"part\n"))
        result = self.run_poc(fake, own)
        self.assertEqual((result["state"], result["output"], result["exit_code"]), ("timeout", "part\n", None))
        self.assertEqual(self.run_poc(Docker(kept=False), own)["state"], "missing")
        self.assertEqual(self.run_poc(Docker((-9, b"", b"")), own)["state"], "error")
        self.assertEqual(self.run_poc(Docker(OSError("gone")), own)["state"], "error")

    def test_a_custom_script_never_runs_in_the_service(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        mark = Path(folder.name) / "ran"
        for script in ("open(%r, 'w').close()" % str(mark), "raise SystemExit(3)", "import os; os._exit(3)", "def ("):
            fake = Docker((0, b"", b""))
            self.assertEqual(self.run_poc(fake, request(script=script))["state"], "finished")
            self.assertEqual(fake.calls[-2][1], script.encode())
            self.assertNotIn(script, fake.calls[-2][0])
        self.assertFalse(mark.exists())

    def test_an_unusable_script_starts_nothing(self):
        for script in ("", "  \n", "a\x00b", "\udcff", 1, ["print(1)"], "x" * (64 * 1024 + 1)):
            fake = Docker()
            self.assertEqual(self.run_poc(fake, request(script=script))["state"], "error", repr(script)[:40])
            self.assertEqual(fake.calls, [])

    def test_long_output_keeps_its_end(self):
        fake = Docker((0, b"x" * 30000 + b"\nRESULT: reproduced\n", b""))
        result = self.run_poc(fake)
        self.assertEqual(result["state"], "reproduced")
        self.assertEqual(len(result["output"]), poc_plan.POC_OUTPUT)
        self.assertTrue(result["output"].endswith("RESULT: reproduced\n"))

    def test_docker_failures_are_a_fixed_error(self):
        for fake in (Docker(OSError("secret " + PASSWORD)), Docker(image=(1, b"", b"boom")),
                     Docker(subprocess.SubprocessError("x")), Docker(remove=OSError("x"))):
            result = self.run_poc(fake)
            self.assertEqual(result["state"], "error")
            self.assertEqual(result["output"], "The sandbox service could not run the PoC.")

    def test_a_request_cannot_carry_code_or_break_the_helper(self):
        for bad in (None, {}, {"run_id": "x"}, request(code="print(1)"), request(args=["-c"]),
                    request(plan(code="import os")), request(values={"EXPECT": "a"}), request(folder="../"),
                    request(folder="shop/"), request(account={"user": "root", "password": "x"})):
            fake = Docker()
            result = cc.Helper(runner=fake).poc(bad)
            self.assertEqual(result["state"], "error", bad)
            self.assertEqual(fake.calls, [])


class LinkAndBroker(unittest.TestCase):
    RESULT = poc_plan.make_poc_result(RUN_ID, "reproduced", "RESULT: reproduced\n", "a" * 64, 10)
    BAD = ({}, [request()], {**request(), "code": "print(1)"}, {**request(), "run_id": "x"},
           request(plan(extra=1)), request(plan(role="subscriber")), request(folder="a/b/"))

    def setUp(self):
        self.env = Environment(self)
        self.env.helper.poc.return_value = self.RESULT

    def ask(self, payload):
        return send_request(payload, address=self.env.address, timeout=5)

    def test_link_validates_the_request_and_the_reply(self):
        poc = self.env.helper.poc
        self.assertEqual(self.ask({"kind": "poc", "request": request()}), self.RESULT)
        poc.assert_called_once_with(request())
        for bad in (*self.BAD, "poc", None):
            self.assertIsNone(self.ask({"kind": "poc", "request": bad}), str(bad)[:60])
        self.assertIsNone(self.ask({"kind": "poc", "request": request(), "script": "print(1)"}))
        self.assertEqual(poc.call_count, 1)
        self.assertTrue(self.env.link.running.acquire(blocking=False))
        try:
            self.assertEqual(self.ask({"kind": "poc", "request": request()}), {"busy": True})
        finally:
            self.env.link.running.release()
        for bad in (None, "x", {**self.RESULT, "run_id": "0" * 32}, {**self.RESULT, "state": "confirmed"},
                    {**self.RESULT, "extra": 1}):
            poc.return_value = bad
            with self.assertRaises(ValueError):
                self.ask({"kind": "poc", "request": request()})
        self.assertTrue(self.env.link.running.acquire(blocking=False))
        self.env.link.running.release()

    def test_broker_route(self):
        env, body = self.env, request()
        self.assertEqual(env.request("POST", "/confirm/poc", body), (200, self.RESULT))
        for bad in self.BAD:
            self.assertEqual(env.request("POST", "/confirm/poc", bad)[0], 400, str(bad)[:60])
        self.assertEqual(env.request("POST", "/confirm/poc", raw=b"not json")[0], 400)
        # A larger request is refused from its header, before the broker reads the body.
        connection = UnixHTTP(env.path)
        self.addCleanup(connection.close)
        connection.putrequest("POST", "/confirm/poc")
        connection.putheader("Content-Length", str(poc_plan.POC_MAX_REQUEST + 1))
        connection.endheaders()
        self.assertEqual(connection.getresponse().status, 400)
        self.assertEqual(env.helper.poc.call_count, 1)
        self.assertTrue(env.broker.confirm.acquire(blocking=False))
        try:
            self.assertEqual(env.request("POST", "/confirm/poc", body)[0], 503)
        finally:
            env.broker.confirm.release()
        self.assertTrue(env.link.running.acquire(blocking=False))
        try:
            self.assertEqual(env.request("POST", "/confirm/poc", body)[0], 503)
        finally:
            env.link.running.release()
        for bad in (None, {"nonsense": 1}, {**self.RESULT, "run_id": "0" * 32}):
            env.helper.poc.return_value = bad
            self.assertEqual(env.request("POST", "/confirm/poc", body)[0], 502)
        with patch("codevisor.review.review_broker.send_confirm_request", lambda payload, **kw: (
                confirm_link.HELPER if payload == "status" else {**self.RESULT, "output": 1})):
            self.assertEqual(env.request("POST", "/confirm/poc", body)[0], 502)
        env.link.shutdown()
        env.link.server_close()
        self.assertEqual(env.request("POST", "/confirm/poc", body)[0], 404)

    def test_only_a_poc_run_may_be_large(self):
        big = request(script="#" * (64 * 1024))
        self.assertGreater(len(json.dumps(big)), cp.CONFIRM_MAX_REQUEST)
        self.assertEqual(self.env.request("POST", "/confirm/poc", big), (200, self.RESULT))
        self.env.helper.poc.assert_called_once_with(big)
        pad = "x" * (cp.CONFIRM_MAX_REQUEST + confirm_link.ENVELOPE)
        for payload in ({"kind": "close", "run_id": pad}, {"kind": "state", "run_id": pad},
                        {"kind": "query_log", "run_id": RUN_ID, "search": pad},
                        {"kind": "poc", "request": request(script="x" * (poc_plan.POC_MAX_REQUEST + confirm_link.ENVELOPE))}):
            # Refused from its size: the service closes the connection without an answer.
            with self.assertRaises((ValueError, OSError)):
                self.ask(payload)
        for path in ("/confirm/close", "/confirm/state", "/confirm/query-log"):
            self.assertEqual(self.env.request("POST", path, {"run_id": pad})[0], 400, path)
        for method in (self.env.helper.close, self.env.helper.running, self.env.helper.query_log):
            method.assert_not_called()


class BoundedOutput(unittest.TestCase):
    """The reader of a script's output, with a Python process in the place of the docker CLI."""

    def run_tail(self, code, timeout=20, input=b""):
        popen = subprocess.Popen
        with patch.object(cs.subprocess, "Popen",
                          lambda args, **kw: popen([sys.executable, "-I", "-c", code], **kw)):
            return cs._run_docker_tail([], input, timeout)

    def test_only_the_end_of_endless_output_is_kept(self):
        code, out, err = self.run_tail("import sys\nfor i in range(300): print('x' * 10000)\nprint('end')\n"
                                       "sys.stderr.write('e' * 3000000); sys.exit(4)")
        self.assertEqual((code, len(out), len(err)), (4, cs.SCRIPT_OUTPUT, cs.SCRIPT_OUTPUT))
        self.assertTrue(out.endswith(b"end\n"))

    def test_input_is_sent_and_need_not_be_read(self):
        read = "import sys; sys.stdout.write(sys.stdin.read())"
        self.assertEqual(self.run_tail(read, input=b"script"), (0, b"script", b""))
        self.assertEqual(self.run_tail("pass", input=b"x" * 1000000)[0], 0)

    def test_timeout_keeps_the_partial_output(self):
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            self.run_tail("import time; print('a', flush=True); time.sleep(30)", timeout=3)
        self.assertEqual(caught.exception.output, b"a\n")


if __name__ == "__main__":
    unittest.main()
