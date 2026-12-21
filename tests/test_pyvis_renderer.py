import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lxml import html

from codevisor.pipeline.python_viz import pyvis_document, render_graph


class PyvisArtifactTests(unittest.TestCase):
    def test_aggregate_limit_can_keep_only_the_scope_graphs(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / "graphs" / "All.html"
            functions = [{"ID": 1, "Name": "green", "Lines": {"4": ["return 'green';"]}}]
            render_graph(output, functions=functions, include_aggregate=False)
            self.assertFalse(output.exists())
            document = html.fromstring(pyvis_document(output.with_name("1.html")))
            data = json.loads(document.xpath("string(//script[@id='graph-data'])"))
            self.assertEqual([node["label"] for node in data["nodes"]], ["green", "4: return 'green';"])

    def test_graph_labels_stay_plain_and_assets_are_supplied_once(self):
        label = r"Garden\Willow </script> <b>leaf</b>"
        functions = [{"ID": 1, "Name": label, "Lines": {"4": ["return 'green';"]}},
                     {"ID": 2, "Name": label, "Lines": {}}]
        with TemporaryDirectory() as directory:
            output = Path(directory) / "graphs" / "All.html"
            render_graph(output, functions=functions)
            self.assertTrue(output.with_name("1.html").is_file())
            self.assertTrue(output.with_name("2.html").is_file())
            self.assertLess(output.stat().st_size, 4096)
            document = html.fromstring(pyvis_document(output))
        self.assertEqual(document.xpath("//script/@src"), [])
        self.assertEqual(document.xpath("//b"), [])
        data = json.loads(document.xpath("string(//script[@id='graph-data'])"))
        scope_nodes = [(node["id"], node["label"]) for node in data["nodes"] if node["label"] == label]
        self.assertEqual(scope_nodes, [("scope-1", label), ("scope-2", label)])
