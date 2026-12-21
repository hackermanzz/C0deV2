import json
import unittest

from codevisor.sandbox import confirm_sandbox as cs


class FakeDocker:
    def __init__(self, fail_on=None, egress_open=False):
        self.calls, self.fail_on, self.egress_open = [], fail_on, egress_open
        self.created = []

    def __call__(self, args, input=None, timeout=60):
        self.calls.append(list(args))
        if self.fail_on and self.fail_on(args):
            return 1, b"", b"boom"
        if args[0] == "ps":
            return 0, b"c1\nc2\n", b""
        if args[:2] == ["network", "ls"]:
            return 0, b"n1\n", b""
        if args[:2] == ["volume", "ls"]:
            return 0, b"v1\n", b""
        if args[0] == "exec":
            rest = " ".join(args)
            if "egress" in args or "fsockopen" in rest:
                state = "open" if self.egress_open else "blocked"
                return 0, json.dumps({"1.1.1.1:443": state}).encode(), b""
            if "user" in args and "create" in args:
                return 0, b"7\n", b""
            if "--field=ID" in args:
                return 0, b"1\n", b""
            if "request" in args:
                return 0, b'[{"status": 200}]', b""
        return 0, b"", b""


def make(fake, **extra):
    return cs.Sandbox("a" * 32, wp_image="wp", db_image="db", runner_image="rn", plugin_zip=b"zip",
                      plugin_slug="demo", runner=fake, sleep=lambda s: None, **extra)


class SandboxTests(unittest.TestCase):
    def runs(self, fake):
        return [c for c in fake.calls if c[0] == "run"]

    def test_flags(self):
        fake = FakeDocker()
        with make(fake) as box:
            self.assertEqual(box.base_url, "http://wp")
            self.assertEqual(box.users["subscriber"], 7)
        network = next(c for c in fake.calls if c[:2] == ["network", "create"])
        self.assertIn("--internal", network)
        self.assertIn("codevisor.confirm=" + "a" * 32, network)
        runs = self.runs(fake)
        self.assertEqual(len(runs), 3)
        for call in runs:
            joined = " ".join(call)
            for flag in ("-p ", "-P", "--publish", "-v ", "--volume", "--mount", "--privileged", "--network host"):
                self.assertNotIn(flag, joined + " ")
            self.assertIn("--read-only", call)
            self.assertEqual(call[call.index("--cap-drop") + 1], "ALL")
            self.assertIn("no-new-privileges", call)
            for flag in ("--pids-limit", "--memory", "--cpus"):
                self.assertIn(flag, call)
            self.assertIn("codevisor.confirm=" + "a" * 32, call)
        aliases = {c[c.index("--network-alias") + 1] for c in runs}
        self.assertEqual(aliases, {"db", "wp", "cvm-listener"})
        self.assertIn("rm", [c[0] for c in fake.calls])

    def test_teardown_on_setup_failure(self):
        fake = FakeDocker(fail_on=lambda a: a[0] == "run" and "wp" in a[a.index("--name") + 1])
        with self.assertRaises(cs.SandboxError):
            with make(fake):
                pass
        self.assertTrue([c for c in fake.calls if c[:3] == ["rm", "-f", "-v"]])
        self.assertTrue([c for c in fake.calls if c[:2] == ["network", "rm"]])

    def test_teardown_on_body_exception(self):
        fake = FakeDocker()
        with self.assertRaises(RuntimeError):
            with make(fake):
                raise RuntimeError
        self.assertTrue([c for c in fake.calls if c[:3] == ["rm", "-f", "-v"]])

    def test_open_egress_aborts(self):
        fake = FakeDocker(egress_open=True)
        with self.assertRaises(cs.SandboxError) as caught:
            with make(fake):
                pass
        self.assertIn("not isolated", str(caught.exception))
        self.assertEqual((caught.exception.result, caught.exception.reason), ("harness_error", "sandbox_failed"))
        self.assertTrue([c for c in fake.calls if c[0] == "network" and c[1] == "rm"])

    def test_activation_failure_classification(self):
        def fail(args):
            return args[0] == "exec" and "activate" in args
        with self.assertRaises(cs.SandboxError) as caught:
            with make(FakeDocker(fail_on=fail), php_only=True):
                pass
        self.assertEqual((caught.exception.result, caught.exception.reason), ("not_testable", "incomplete_plugin"))
        with self.assertRaises(cs.SandboxError) as caught:
            with make(FakeDocker(fail_on=fail)):
                pass
        self.assertEqual(caught.exception.reason, "sandbox_failed")

    def test_dependency_failure_names_reason(self):
        fake = FakeDocker(fail_on=lambda a: a[0] == "exec" and "install" in a and "plugin" in a)
        with self.assertRaises(cs.SandboxError) as caught:
            with make(fake, dependencies=[{"slug": "woo", "zip": b"z"}]):
                pass
        self.assertEqual(caught.exception.reason, "missing_dependency")

    def test_wp_nonzero_raises(self):
        fake = FakeDocker()
        with make(fake) as box:
            fake.fail_on = lambda a: a[0] == "exec"
            with self.assertRaises(cs.SandboxError):
                box.wp("option", "get", "x")

    def test_sweep_removes_labelled_resources(self):
        fake = FakeDocker()
        removed = cs.sweep(fake)
        self.assertEqual(removed, 4)
        self.assertIn(["ps", "-a", "--filter", "label=codevisor.confirm", "--format",
                       '{{.ID}} {{.Label "codevisor.confirm"}}'], fake.calls)
        self.assertIn(["network", "rm", "n1"], fake.calls)


if __name__ == "__main__":
    unittest.main()

    def test_screenshot_runs_in_the_runner_with_room_for_chromium(self):
        fake = FakeDocker()
        with make(fake) as box:
            fake.calls.clear()
            original = box._docker
            box._docker = lambda args, input=None, timeout=60: (
                fake.calls.append([*args, input]) or (0, b'{"label": "x", "png": null}', b""))
            self.assertEqual(box.screenshot({"label": "x", "html": "<p>"}), {"label": "x", "png": None})
            box._docker = original
        call = fake.calls[0]
        self.assertEqual(call[:4], ["exec", "-i", "cvm-aaaaaaaa-runner", "python"])
        self.assertIn("screenshot", call)
        self.assertEqual(json.loads(call[-1]), {"label": "x", "html": "<p>"})
        runner = next(c for c in self.runs(make_and_run()) if "cvm-aaaaaaaa-runner" in c)
        self.assertEqual(runner[runner.index("--memory") + 1], "768m")
        self.assertIn("/tmp:rw,nosuid,size=256m", runner)
        self.assertEqual(runner[runner.index("--cap-drop") + 1], "ALL")


def make_and_run():
    fake = FakeDocker()
    with make(fake):
        pass
    return fake

