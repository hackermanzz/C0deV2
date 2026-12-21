"""Compile-only evidence for instruction rows, symbols, and calls."""

from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import quote_plus

from codevisor.analysis.instruction_model import InstructionModelError, build_model
from codevisor.analysis.vld import generate_vld


CORPUS = Path(__file__).parent / "fixtures" / "parser_corpus"


def byte_slice(data, span):
    return data[span["start_byte"]:span["end_byte"]]


class InstructionModelTests(unittest.TestCase):
    def compile(self, sources):
        with TemporaryDirectory() as work:
            for path, content in sources.items():
                source = Path(work) / path
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(content)
                yield path, content, Path(generate_vld(source)).read_text(encoding="utf-8")

    def test_annotated_corpus_matches_original_source_and_vld_bytes(self):
        manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
        cases = [case for case in manifest["cases"] if case["kind"] == "valid"]
        sources = {case["source"]: (CORPUS / case["source"]).read_bytes() for case in cases}
        model = build_model(self.compile(sources))
        self.assertEqual(model["schema"], 1)
        self.assertEqual(model["diagnostics"], [])
        self.assertEqual(model["sources"], [
            {"path": path, "sha256": sha256(source).hexdigest()} for path, source in sorted(sources.items())
        ])
        self.assertEqual([scope["id"] for scope in model["scopes"]], list(range(1, len(model["scopes"]) + 1)))
        self.assertEqual(len({scope["key"] for scope in model["scopes"]}), len(model["scopes"]))

        locations_without_vld_anchor = []
        for case in cases:
            path = case["source"]
            data = sources[path]
            scopes = {scope["name"]: scope for scope in model["scopes"] if scope["path"] == path}
            with self.subTest(path=path):
                self.assertEqual(set(scopes), {scope["name"] for scope in case["scopes"]})
                for expected in case["scopes"]:
                    scope = scopes[expected["name"]]
                    self.assertIsNotNone(scope["span"])
                    self.assertTrue(scope["instructions"])
                    if scope["kind"] in {"function", "method"}:
                        spelled = scope["name"].split("::")[-1].split("\\")[-1]
                        self.assertEqual(byte_slice(data, scope["name_span"]).decode(), spelled)
                    observed_lines = {
                        row["line"]: byte_slice(data, row["span"]).decode()
                        for row in scope["instructions"] if row["span"] is not None
                    }
                    for expected_line in expected["lines"]:
                        line = expected_line["line"]
                        self.assertLessEqual(scope["span"]["start_line"], line)
                        self.assertGreaterEqual(scope["span"]["end_line"], line)
                        self.assertEqual(data.splitlines()[line - 1].decode(), expected_line["text"])
                        if line in observed_lines:
                            self.assertEqual(observed_lines[line], expected_line["text"])
                        else:
                            locations_without_vld_anchor.append((path, expected["name"], line))
                    observed_calls = [
                        (call["span"]["start_line"], call["spelling"])
                        for call in model["calls"] if call["caller_key"] == scope["key"]
                    ]
                    self.assertEqual(observed_calls, [
                        (call["line"], call["target"]) for call in expected["calls"]
                    ])
        # VLD groups the last HTML line into an ECHO anchored to line 7.
        self.assertEqual(locations_without_vld_anchor, [("mixed.php", "<file>", 8)])
        scopes_by_key = {scope["key"]: scope for scope in model["scopes"]}
        for call in model["calls"]:
            caller = scopes_by_key[call["caller_key"]]
            self.assertEqual(byte_slice(sources[caller["path"]], call["span"]).decode(), call["spelling"])
            if call["spelling"] == "$draw":
                self.assertEqual((call["status"], call["targets"]), ("unresolved", []))
                self.assertIn("Dynamic", call["reason"])
            else:
                self.assertEqual(call["status"], "resolved", call)
                self.assertEqual(len(call["targets"]), 1)

    def test_pinned_bad_header_and_partial_rows_are_rejected(self):
        source = (CORPUS / "direct.php").read_bytes()
        for name, diagnostic in (("malformed-header.vld", "table header"), ("truncated-rows.vld", "opcode count")):
            with self.subTest(listing=name), self.assertRaisesRegex(InstructionModelError, diagnostic):
                build_model([("direct.php", source, (CORPUS / name).read_text(encoding="utf-8"))])

    def test_instruction_fields_preserve_opcode_operands_and_mark_synthetic_lines(self):
        data = (CORPUS / "branch.php").read_bytes()
        model = build_model(self.compile({"branch.php": data}))
        file_scope, function = model["scopes"]
        jump = function["instructions"][1]
        self.assertEqual((jump["index"], jump["opcode"], jump["operands"]), (1, "JMPZ", "!0, ->4"))
        self.assertEqual(byte_slice(data, jump["span"]), b"    if ($dark) {")
        self.assertEqual(jump["span_origin"], "vld-line")
        self.assertTrue(function["instructions"][3]["flags"]["unreachable"])
        self.assertEqual(file_scope["instructions"][2]["result"], "$0")
        self.assertIsNone(file_scope["instructions"][-1]["span"])
        self.assertIsNone(file_scope["instructions"][-1]["span_origin"])

    def test_duplicate_names_and_missing_calls_have_distinct_results(self):
        sources = {
            "src/A.php": b"<?php namespace Paint; function Mix() { return 1; }\n",
            "src/B.php": b"<?php namespace Paint; function mix() { return 2; }\n",
            "src/Caller.php": b"<?php namespace Paint; echo MiX(); echo Missing();\n",
            "src/Other.php": b"<?php namespace Other; function Mix() { return 3; }\n",
        }
        model = build_model(self.compile(sources))
        scope_by_key = {scope["key"]: scope for scope in model["scopes"]}
        ambiguous, unresolved = model["calls"]
        self.assertEqual((ambiguous["spelling"], ambiguous["status"]), ("MiX", "ambiguous"))
        self.assertEqual([scope_by_key[key]["path"] for key in ambiguous["targets"]], ["src/A.php", "src/B.php"])
        self.assertEqual((unresolved["spelling"], unresolved["status"], unresolved["targets"]), (
            "Missing", "unresolved", [],
        ))

    def test_imports_and_conditional_declarations_are_conservative(self):
        sources = {
            "Definitions.php": b"<?php namespace Studio; function Pigment() { return 1; }\n",
            "Use.php": (
                b"<?php\nnamespace Consumer;\nuse function Studio\\Pigment as Color;\n"
                b"echo Color();\necho \\Studio\\Pigment();\n"
                b"if (true) { function Local() { return 1; } }\necho namespace\\Local();\n"
            ),
        }
        by_spelling = {call["spelling"]: call for call in build_model(self.compile(sources))["calls"]}
        self.assertEqual(by_spelling["Color"]["status"], "unresolved")
        self.assertIn("imports", by_spelling["Color"]["reason"])
        self.assertEqual(by_spelling["\\Studio\\Pigment"]["status"], "resolved")
        self.assertEqual(by_spelling["namespace\\Local"]["status"], "unresolved")
        self.assertIn("condition", by_spelling["namespace\\Local"]["reason"])

    def test_utf8_and_crlf_offsets_are_for_original_unmodified_bytes(self):
        data = "<?php\r\n$color = 'café'; function MiXeD() { return 1; }\r\necho mixed();\r\n".encode()
        path = "surfaces/Utf8.php"
        model = build_model(self.compile({path: data}))
        function = model["scopes"][1]
        call = model["calls"][0]
        self.assertEqual(function["name_span"]["start_byte"], data.index(b"MiXeD"))
        self.assertEqual(byte_slice(data, function["name_span"]), b"MiXeD")
        self.assertEqual(call["span"]["start_byte"], data.index(b"mixed"))
        self.assertEqual(call["span"]["start_line"], 3)
        self.assertEqual(call["targets"], [function["key"]])
        self.assertEqual(model["sources"][0]["sha256"], sha256(data).hexdigest())
        self.assertNotIn("/tmp/", json.dumps(model))

    def test_non_public_static_calls_remain_unresolved(self):
        data = (
            b"<?php\nclass Cabinet {\n"
            b"private static function PrivatePaint() { return 1; }\n"
            b"protected static function ProtectedPaint() { return 2; }\n"
            b"static function DefaultPublic() { return 3; }\n}\n"
            b"echo Cabinet::PrivatePaint(); echo Cabinet::ProtectedPaint(); echo Cabinet::DefaultPublic();\n"
        )
        calls = build_model(self.compile({"Cabinet.php": data}))["calls"]
        self.assertEqual([call["status"] for call in calls], ["unresolved", "unresolved", "resolved"])
        self.assertTrue(all("visibility" in call["reason"] for call in calls[:2]))

    def test_vld_magic_paths_are_project_relative(self):
        source = b'<?php echo __DIR__; echo __FILE__; echo "/unrelated/example";' + b"\n"
        path = "src/Paths.php"
        with TemporaryDirectory(prefix="instruction space-") as work:
            file = Path(work) / path
            file.parent.mkdir()
            file.write_bytes(source)
            listing = Path(generate_vld(file)).read_text(encoding="utf-8")
            self.assertIn(quote_plus(work), listing)
            model = build_model([(path, source, listing)])
        self.assertNotIn(quote_plus(work), json.dumps(model))
        self.assertEqual(
            [row["operands"] for row in model["scopes"][0]["instructions"] if row["opcode"] == "ECHO"],
            ["'src'", "'src%2FPaths.php'", "'%2Funrelated%2Fexample'"],
        )

    def test_invalid_relative_path_is_rejected_without_replaying_input(self):
        with self.assertRaisesRegex(InstructionModelError, "project-relative"):
            build_model([("src/../../escape.php", b"", "")])


if __name__ == "__main__":
    unittest.main()
