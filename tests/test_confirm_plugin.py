import io
import os
import tempfile
import unittest
import zipfile

from codevisor.sandbox import confirm_plugin as cp

HEADER = "<?php\n/**\n * Plugin Name: Demo\n * Version: 1.2\n * Requires PHP: 7.4\n * Tested up to: 6.8.1\n" \
         " * Requires Plugins: woocommerce, other\n */\n"


def make_zip(files, symlink=None):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = 0o120777 << 16
            archive.writestr(info, "target")
    return out.getvalue()


class PluginTests(unittest.TestCase):
    def test_headers_like_get_file_data(self):
        headers = cp.parse_headers(HEADER.replace("\n", "\r\n"))
        self.assertEqual(headers["name"], "Demo")
        self.assertEqual(headers["tested_up_to"], "6.8.1")
        self.assertEqual(headers["requires_plugins"], "woocommerce, other")

    def test_single_php_file(self):
        info = cp.inspect_upload(HEADER.encode(), "demo.php")
        self.assertEqual(info["outcome"], "ok")
        self.assertEqual(info["root"]["slug"], "demo")

    def test_one_directory_down_and_repackage(self):
        data = make_zip({"demo-dir/main.php": HEADER, "demo-dir/inc/a.php": "<?php", "demo-dir/readme.txt": "x"})
        info = cp.inspect_upload(data, "demo.zip")
        self.assertEqual((info["outcome"], info["root"]["slug"]), ("ok", "demo-dir"))
        names = zipfile.ZipFile(io.BytesIO(cp.build_package(data, "demo.zip", info["root"]))).namelist()
        self.assertTrue(all(name.startswith("demo-dir/") for name in names))
        renamed = cp.build_package(data, "demo.zip", info["root"], slug="other")
        self.assertIn("other/main.php", zipfile.ZipFile(io.BytesIO(renamed)).namelist())

    def test_no_header_and_multiple(self):
        self.assertEqual(cp.inspect_upload(make_zip({"a.php": "<?php"}), "a.zip")["outcome"], "no_plugin_header")
        two = make_zip({"a/a.php": HEADER, "b/b.php": HEADER})
        self.assertEqual(cp.inspect_upload(two, "t.zip")["outcome"], "multiple_plugins")
        deep = make_zip({"a/b/c.php": HEADER})
        self.assertEqual(cp.inspect_upload(deep, "t.zip")["outcome"], "no_plugin_header")

    def test_php_only(self):
        self.assertTrue(cp.inspect_upload(make_zip({"a/a.php": HEADER}), "t.zip")["php_only"])
        self.assertFalse(cp.inspect_upload(make_zip({"a/a.php": HEADER, "a/x.js": "1"}), "t.zip")["php_only"])

    def test_readme_fallback_records_source(self):
        main = "<?php\n/* Plugin Name: Demo\nVersion: 2 */"
        readme = "=== Demo ===\r\nRequires at least: 3.5\r\nRequires PHP: 7.4\r\nTested up to: 6.8\r\n"
        info = cp.inspect_upload(make_zip({"demo/demo.php": main, "demo/readme.txt": readme}), "d.zip")
        root = info["root"]
        self.assertEqual(root["headers"]["tested_up_to"], "6.8")
        self.assertEqual(root["sources"]["tested_up_to"], "readme.txt")
        self.assertEqual(root["sources"]["version"], "main")

    def test_main_header_wins_over_readme(self):
        readme = "Tested up to: 5.0\n"
        info = cp.inspect_upload(make_zip({"d/d.php": HEADER, "d/readme.txt": readme}), "d.zip")
        self.assertEqual(info["root"]["headers"]["tested_up_to"], "6.8.1")

    def test_unsafe_members_rejected(self):
        for name in ("../evil.php", "/abs.php", "a/../../b.php", "C:/x.php"):
            with self.assertRaises(cp.PluginError, msg=name):
                cp.inspect_upload(make_zip({name: "x"}), "t.zip")
        with self.assertRaises(cp.PluginError):
            cp.inspect_upload(make_zip({"a/a.php": HEADER}, symlink="a/link"), "t.zip")
        with self.assertRaises(cp.PluginError):
            cp.inspect_upload(b"not a zip", "t.zip")

    def test_limits(self):
        old = cp.MAX_MEMBERS
        cp.MAX_MEMBERS = 2
        try:
            with self.assertRaises(cp.PluginError):
                cp.read_members(make_zip({"a": "1", "b": "2", "c": "3"}))
        finally:
            cp.MAX_MEMBERS = old

    def test_dependency_selection(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("woo.zip", "woo.9.2.1.zip", "woo.10.0.zip", "woocommerce.1.zip", "notes.txt"):
                open(os.path.join(folder, name), "wb").close()
            self.assertEqual(cp.find_dependency(folder, "woo")["file"], "woo.10.0.zip")
            self.assertIsNone(cp.find_dependency(folder, "missing"))
            self.assertIsNone(cp.find_dependency(folder, "../woo"))


    def test_unwanted_members_are_checked_but_not_read(self):
        data = make_zip({"a/index.php": "x", "a/big.bin": "yy"})
        self.assertEqual(cp.read_members(data, lambda name: name.endswith(".php")),
                         {"a/index.php": b"x", "a/big.bin": None})
        self.assertEqual(cp.read_members(data), {"a/index.php": b"x", "a/big.bin": b"yy"})
        for bad in (make_zip({"../x": "1"}), make_zip({"a/b": "1"}, symlink="a/link")):
            with self.assertRaises(cp.PluginError):
                cp.read_members(bad, lambda name: False)
        old = cp.MAX_TOTAL
        cp.MAX_TOTAL = 2
        try:
            with self.assertRaises(cp.PluginError):
                cp.read_members(data, lambda name: False)
        finally:
            cp.MAX_TOTAL = old

if __name__ == "__main__":
    unittest.main()
