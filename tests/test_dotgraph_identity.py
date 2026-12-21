import tempfile
import unittest
from xml.etree import ElementTree

from codevisor.pipeline.dotgraph import generate_graphviz_dot


SVG = {"svg": "http://www.w3.org/2000/svg"}
LINK = "{http://www.w3.org/1999/xlink}href"


class DotgraphIdentityTests(unittest.TestCase):
    def test_same_named_scopes_keep_distinct_nodes_and_navigate_by_ordinal(self):
        functions = [
            {"ID": 1, "Name": r"Garden\Shade", "Lines": {"4": ["single();", 2]}},
            {"ID": 2, "Name": r"Garden\Shade", "Lines": {"4": ["one(); two();", 1, 2]}},
        ]
        with tempfile.TemporaryDirectory() as directory:
            graph = generate_graphviz_dot(functions, directory)
            root = ElementTree.fromstring(graph.pipe())

        nodes = {
            node.findtext("svg:title", namespaces=SVG): node
            for node in root.findall(".//svg:g[@class='node']", SVG)
        }
        for ordinal in (1, 2):
            self.assertEqual(
                nodes[f"function-{ordinal}"].findtext(".//svg:text", namespaces=SVG),
                r"Garden\Shade",
            )
        target = nodes["function-1-4"].find(".//svg:a", SVG)
        self.assertTrue(target.get(LINK).endswith("/2"))
        self.assertIsNone(nodes["function-2-4"].find(".//svg:a", SVG))

    def test_manual_overlay_keeps_its_existing_line_node_identity(self):
        functions = [{"ID": 1, "Name": "sample", "Lines": {"4": ["return 7;"]}}]
        with tempfile.TemporaryDirectory() as directory:
            graph = generate_graphviz_dot(functions, directory, legacy_node_ids=True)

        self.assertIn("sample-4", graph.source)
        self.assertNotIn("function-1-4", graph.source)
