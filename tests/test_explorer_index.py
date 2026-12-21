"""Read-only revision explorer index projections."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from codevisor.analysis.explorer_index import PAGE_SIZE, build_explorer_index, open_explorer_index


def fixture_model(count=2):
    scopes = []
    for i in range(1, count + 1):
        scopes.append({"id": i, "key": f"src/{i}.php#s", "name": f"Scope{i}", "path": f"src/{i}.php",
                       "kind": "function", "span": {"start_byte": 0, "end_byte": 20, "start_line": i, "end_line": i + 1},
                       "name_span": {"start_byte": 9, "end_byte": 15, "start_line": i, "end_line": i},
                       "instructions": [{"index": 0, "opcode": "RETURN", "span": {"start_byte": 18, "end_byte": 20, "start_line": i + 1, "end_line": i + 1}}]})
    scopes[0]["name"] = "Scope_%Ä"
    return {"schema": 1, "sources": [{"path": s["path"], "sha256": sha256(s["path"].encode()).hexdigest()} for s in scopes],
            "scopes": scopes, "calls": [
                {"caller_key": scopes[0]["key"], "spelling": "Scope2", "span": {"start_byte": 3, "end_byte": 9, "start_line": 1, "end_line": 1}, "status": "resolved", "targets": [scopes[1]["key"]], "reason": "unique"},
                {"caller_key": scopes[0]["key"], "spelling": "missing", "span": {"start_byte": 11, "end_byte": 18, "start_line": 1, "end_line": 1}, "status": "unresolved", "targets": [], "reason": "no match"},
                {"caller_key": scopes[0]["key"], "spelling": "Scope2", "span": {"start_byte": 20, "end_byte": 26, "start_line": 1, "end_line": 1}, "status": "ambiguous", "targets": [scopes[1]["key"]], "reason": "duplicate"},
            ], "diagnostics": []}


class ExplorerIndexTests(unittest.TestCase):
    def test_navigation_call_links_search_and_source_anchors(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            build_explorer_index(folder, fixture_model(), packets=[(1, {"events": [1, 2]})])
            with open_explorer_index(folder) as index:
                self.assertEqual(index.counts(), {"files": 2, "scopes": 2})
                self.assertEqual(index.scope(1)["path"], "src/1.php")
                result = index.search("SCOPE_%")
                self.assertEqual([x["id"] for x in result["items"]], [1])
                self.assertEqual(index.search("Ä")["items"][0]["id"], 1)
                outgoing = index.calls(1, "outgoing")["items"]
                self.assertEqual([x["ordinal"] for x in outgoing], [0, 1, 2])
                self.assertEqual(outgoing[0]["target"]["id"], 2)
                self.assertIsNone(outgoing[1]["target"])
                self.assertIsNone(outgoing[2]["target"])
                self.assertEqual(outgoing[2]["candidates"][0]["path"], "src/2.php")
                self.assertEqual(index.calls(2, "incoming")["items"][0]["caller"]["id"], 1)
                missing = index.source(1, "call", 1)
                self.assertEqual(missing["label"], "missing")
                self.assertEqual(missing["evidence"]["status"], "unresolved")
                ambiguous = index.source(1, "call", 2)
                self.assertEqual(ambiguous["evidence"]["candidate_count"], 1)
                self.assertEqual(ambiguous["evidence"]["candidates"][0]["path"], "src/2.php")
                self.assertEqual(index.source(1, "instruction", 0)["label"], "RETURN")
                self.assertEqual(index.source(1, "instruction", 0)["evidence"]["classification"], "vld-physical-line")
                self.assertEqual(index.packet(1), {"events": [1, 2]})
                self.assertIsNone(index.packet(2))

    def test_paging_and_missing_or_invalid_index(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            with open_explorer_index(folder) as missing:
                self.assertIsNone(missing)
            build_explorer_index(folder, fixture_model(PAGE_SIZE + 2))
            with open_explorer_index(folder) as index:
                first = index.search("")
                second = index.search("", page=2)
                self.assertEqual(len(first["items"]), PAGE_SIZE)
                self.assertTrue(first["has_next"])
                self.assertEqual(len(second["items"]), 2)
                self.assertFalse(second["has_next"])
            (folder / ".explorer.sqlite").write_bytes(b"older or invalid")
            with open_explorer_index(folder) as invalid:
                self.assertIsNone(invalid)

    def test_packet_is_compactly_stored_and_decoded(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            payload = {"text": "x" * 65536}
            build_explorer_index(folder, fixture_model(), packets=[(1, payload)])
            self.assertLess((folder / ".explorer.sqlite").stat().st_size, 140_000)
            with open_explorer_index(folder) as index:
                self.assertEqual(index.packet(1), payload)


if __name__ == "__main__":
    unittest.main()
