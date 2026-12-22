import os
import unittest
from unittest.mock import patch

from codevisor.sandbox import confirm_environment as ce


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
        # Two WordPress bases, the WordPress build, the runner build and MariaDB.
        self.assertEqual(len([c for c in fake.calls if c[0] in ("build", "pull")]), 5)

    def test_wordpress_bases_are_pulled_by_the_daemon_not_the_build(self):
        fake = Fake()
        ce.build_wp_image("6.5", "8.3", runner=fake)
        steps = [c for c in fake.calls if c[0] in ("build", "pull")]
        self.assertEqual([c[0] for c in steps], ["pull", "pull", "build"])
        self.assertEqual({steps[0][-1], steps[1][-1]}, {"wordpress:cli-php8.3", "wordpress:6.5-php8.3-apache"})
        self.assertNotIn("--pull", steps[2])

    def test_missing_base_tag_falls_back(self):
        def runner(args, timeout=0, data=None):
            if args[0] == "pull" and args[-1] == "wordpress:7.2-php8.3-apache":
                return 1, "", "Error response from daemon: manifest unknown"
            return Fake()(args, timeout, data)
        env = ce.prepare({"tested_up_to": "7.2"}, runner=runner)
        self.assertNotEqual((env["wp_line"], env["php_line"]), ("7.2", "8.3"))

    def test_runner_script_is_readable_whatever_the_umask(self):
        modes = []

        def build(args, timeout=0, data=None):
            if args[0] == "build":
                modes.append(os.stat(os.path.join(args[-1], "confirm_runner.py")).st_mode & 0o777)
                return 0, "", ""
            return 1, "", "none"
        previous = os.umask(0o077)
        try:
            ce.build_runner_image(runner=build)
        finally:
            os.umask(previous)
        self.assertEqual(modes, [0o644])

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

    def test_pinned_php_walks_down_from_the_plugin_target_then_up(self):
        pairs = ce.candidates({"tested_up_to": "6.8.2", "requires_wp": "6.0"}, "7.4")
        self.assertTrue(all(php == "7.4" for _, php in pairs))
        lines = [line for line, _ in pairs]
        self.assertEqual(lines[:3], ["6.8", "6.7", "6.6"])
        self.assertEqual(lines[lines.index("6.0") + 1:], ["6.9", "7.0", "7.1", "7.2"])
        self.assertNotIn("5.9", lines)  # below the plugin's Requires at least
        # 8.4 runs on no line up to 6.6, so the newer lines that support it come first.
        self.assertEqual(ce.candidates({"tested_up_to": "6.6"}, "8.4")[0], ("6.7", "8.4"))

    def test_pinned_php_ignores_requires_php_but_not_unknown_versions(self):
        self.assertEqual(ce.candidates({"tested_up_to": "6.1", "requires_php": "8.0"}, "7.4")[0], ("6.1", "7.4"))
        self.assertEqual(ce.candidates({"tested_up_to": "6.8"}, "5.6"), [])
        self.assertEqual(ce.candidates({"tested_up_to": "6.8"}, "9.9"), [])

    def test_pinned_php_skips_missing_official_images(self):
        missing = {"%s-php7.4" % line for line in ("6.8", "6.7", "6.6", "6.5", "6.4", "6.3", "6.2")}
        env = ce.prepare({"tested_up_to": "6.8.2"}, "7.4", runner=Fake(missing=missing))
        self.assertEqual((env["wp_line"], env["php_line"]), ("6.1", "7.4"))

    def test_pinned_php_reuses_a_cached_image_without_failed_pulls(self):
        fake = Fake(cached={"codevisor-confirm-wp:6.1-php7.4", ce.RUNNER_TAG, ce.MARIADB_IMAGE})
        env = ce.prepare({"tested_up_to": "6.8.2"}, "7.4", runner=fake)
        self.assertEqual(env["wp_line"], "6.1")
        self.assertFalse([c for c in fake.calls if c[0] in ("build", "pull")])

    def test_pinned_php_without_a_fitting_line_is_unsupported(self):
        with self.assertRaises(ce.BuildError) as caught:
            ce.prepare({"requires_wp": "7.3"}, "7.4", runner=Fake())
        self.assertTrue(caught.exception.missing)
        with self.assertRaises(ce.BuildError) as caught:
            ce.prepare({"requires_wp": "6.5"}, "7.4", runner=Fake(missing={
                "%s-php7.4" % line for line in ce.LINES}))
        self.assertTrue(caught.exception.missing)


    def test_application_image_is_tagged_by_its_dockerfile_and_cached(self):
        tag = ce.app_tag("8.2")
        self.assertRegex(tag, r"^codevisor-confirm-app:php8\.2-[0-9a-f]{12}$")
        with patch.object(ce, "APP_DOCKERFILE", ce.RUNNER_DOCKERFILE):
            self.assertNotEqual(ce.app_tag("8.2"), tag)
        fake = Fake()
        env = ce.prepare_app("8.2", runner=fake)
        self.assertEqual((env["php"], env["mariadb"], env["php_line"]), ("8.3.1", "11.4.1", "8.2"))
        self.assertEqual(env["images"]["app"]["tag"], tag)
        self.assertEqual(sorted(env["images"]), ["app", "mariadb", "runner"])
        steps = [c for c in fake.calls if c[0] in ("build", "pull") and tag in c or c[-1] == "php:8.2-apache"]
        self.assertEqual([c[0] for c in steps], ["pull", "build"])
        self.assertIn("PHP=8.2", steps[1])
        fake = Fake(cached={tag, ce.RUNNER_TAG, ce.MARIADB_IMAGE})
        ce.prepare_app("8.2", runner=fake)
        self.assertFalse([c for c in fake.calls if c[0] in ("build", "pull")])

    def test_missing_application_base_image(self):
        def runner(args, timeout=0, data=None):
            return (1, "", "manifest unknown") if args[0] == "pull" else (1, "", "none")
        with self.assertRaises(ce.BuildError) as caught:
            ce.prepare_app("8.2", runner=runner)
        self.assertTrue(caught.exception.missing)

if __name__ == "__main__":
    unittest.main()
