"""Select the graph renderer used by both HTTP requests and background jobs."""

import os
from pathlib import Path

from codevisor.pipeline import python_viz
from codevisor.pipeline import dotgraph


VISUALIZATIONS_LIBRARY = {
    "python_viz": (python_viz, "html"),
    "dotgraph": (dotgraph, "svg"),
}
GRAPH_LIBRARY = os.environ.get("CODEVISOR_GRAPH_RENDERER", "dotgraph")
if GRAPH_LIBRARY not in VISUALIZATIONS_LIBRARY:
    raise ValueError("CODEVISOR_GRAPH_RENDERER must be dotgraph or python_viz.")
V_LIBRARY = VISUALIZATIONS_LIBRARY[GRAPH_LIBRARY][0]
graph_ext = VISUALIZATIONS_LIBRARY[GRAPH_LIBRARY][1]
pyvis_document = python_viz.pyvis_document

# Count the nodes of the larger projection (Graphviz) for both renderers.
AGGREGATE_NODE_LIMIT = 10_000


def aggregate_fits(functions):
    def source_rows(lines):
        for row in lines.values():
            if isinstance(row, dict):
                yield from source_rows(row)
            else:
                yield row

    remaining = AGGREGATE_NODE_LIMIT
    for function in functions:
        remaining -= 2 + len(function.get("Depends", ())) + len(function.get("Exports", ()))
        if remaining < 0:
            return False
        for _ in source_rows(function.get("Lines", {})):
            remaining -= 1
            if remaining < 0:
                return False
    return True


def aggregate_limit_marker(folder):
    return Path(folder) / "graphs" / f".All.{graph_ext}.limited"
