import unittest

import confirm_environment as ce


class Fake:
    def __init__(self, missing=(), cached=()):
        self.calls, self.missing, self.cached = [], set(missing), set(cached)

    def __call__(self, args, timeout=0, data=None):
        self.calls.append(args)
        if args[0] == "image":
            tag = args[-1]
            if "RepoDigests" in args[3]:
                return 0, '["mariadb@sha256:abc"]', ""
            if "Config.Env" in args[3]:
                return 0, '["PHP_VERSION=8.3.1","MARIADB_VERSION=11.4.1"]', ""
            return (0, "sha256:" + tag, "") if tag in self.cached else (1, "", "none")
        if args[0] == "build":
            tag = args[args.index("-t") + 1]
            line = tag.split(":")[1]
            if line in self.missing:
                return 1, "", "manifest unknown: not found"
            return 0, "", ""
        if args[0] == "run":
            return 0, "6.8.3\n", ""
        return 0, "", ""


class EnvironmentTests(unittest.TestCase):
    def test_rule_tested_line_and_php(self):
        self.assertEqual(ce.candidates({"tested_up_to": "6.8.2", "requires_php": "7.4"})[0], ("6.8", "8.3"))
        self.assertEqual(ce.candidates({})[0], ("7.2", "8.3"))
        self.assertEqual(ce.candidates({"tested_up_to": "9.0"})[0][0], "7.2")

    def test_clamps_to_requires_at_least(self):
        self.assertEqual(ce.candidates({"tested_up_to": "5.0", "requires_wp": "6.2"})[0][0], "6.2")
        self.assertEqual(ce.candidates({"requires_wp": "7.3"}), [])
        self.assertTrue(all(ce._key(line) >= (6, 5) for line, _ in ce.candidates({"requires_wp": "6.5"})))

    def test_php_follows_core(self):
        self.assertEqual(ce.php_for("6.2"), "8.2")  # no 8.3 support: highest
        self.assertEqual(ce.php_for("6.8", "8.4"), "8.4")  # requirement above 8.3
        self.assertEqual(ce.php_for("5.8"), "8.0")
        self.assertIsNone(ce.php_for("6.2", "8.4"))
        self.assertEqual(ce.php_for("6.8", "7.4"), "8.3")

    def test_prepare_falls_back_when_tag_missing(self):
        fake = Fake(missing={"7.2-php8.3", "7.2-php8.4", "7.2-php8.2"})
        env = ce.prepare({"tested_up_to": "7.2"}, runner=fake)
        self.assertNotEqual(env["wp_line"], "7.2")
        self.assertEqual(env["wordpress"], "6.8.3")
        self.assertEqual(env["php"], "8.3.1")

    def test_cache_skips_build_unless_rebuild(self):
        tags = {"codevisor-confirm-wp:6.8-php8.3", ce.RUNNER_TAG, ce.MARIADB_IMAGE}
        fake = Fake(cached=tags)
        ce.prepare({"tested_up_to": "6.8"}, runner=fake)
        self.assertFalse([c for c in fake.calls if c[0] in ("build", "pull")])
        fake = Fake(cached=tags)
        ce.prepare({"tested_up_to": "6.8"}, runner=fake, rebuild=True)
        self.assertEqual(len([c for c in fake.calls if c[0] in ("build", "pull")]), 3)

    def test_non_missing_failure_raises(self):
        def broken(args, timeout=0, data=None):
            return (1, "", "network unreachable") if args[0] in ("build", "image") else (0, "", "")
        with self.assertRaises(ce.BuildError) as caught:
            ce.prepare({"tested_up_to": "6.8"}, runner=broken)
        self.assertFalse(caught.exception.missing)

    def test_unsupported(self):
        with self.assertRaises(ce.BuildError) as caught:
            ce.prepare({"requires_wp": "8.0"}, runner=Fake())
        self.assertTrue(caught.exception.missing)


if __name__ == "__main__":
    unittest.main()
