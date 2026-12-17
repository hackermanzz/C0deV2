"""Prepare PyVis graphs for the isolated, offline graph viewer."""

from functools import lru_cache
from importlib.resources import files
import json
from pathlib import Path

from pyvis.network import Network


LIBRARY_MARKER = "<!-- codevisor-vis-library -->"
COLORS = {"scope": "#9fe6be", "line": "#b9dcf7", "reference": "#f5d4a2"}


def _network():
    return Network(directed=True)


def _node(graph, identity, label, kind):
    if len(label) > 512:
        label = label[:509] + "..."
    graph.add_node(identity, label=label, shape="box", color=COLORS[kind])


def _source_rows(graph, scope_id, parent, rows):
    for line, content in rows.items():
        if isinstance(content, dict):
            _source_rows(graph, scope_id, parent, content)
            continue
        if not content:
            continue
        identity = f"scope-{scope_id}-line-{line}"
        _node(graph, identity, f"{line}: {content[0]}", "line")
        graph.add_edge(parent, identity)
        parent = identity


def _scope(graph, function):
    scope_id = function["ID"]
    identity = f"scope-{scope_id}"
    _node(graph, identity, function["Name"], "scope")
    _source_rows(graph, scope_id, identity, function.get("Lines", {}))
    for index, dependency in enumerate(function.get("Depends", [])):
        reference = f"scope-{scope_id}-reference-{index}"
        _node(graph, reference, str(dependency[0]), "reference")
        graph.add_edge(identity, reference)


def _routes(graph, routes):
    for index, route in enumerate(routes):
        identity = f"route-{index}"
        if isinstance(route, str):
            _node(graph, identity, route, "scope")
            continue
        if "Route" in route:
            _node(graph, identity, f"{route['Method']} {route['Route']}", "scope")
            continue
        if "url" not in route:
            continue
        url, _ = route["url"]
        _node(graph, identity, str(url), "scope")
        for direction in ("source", "destination"):
            for ordinal, link in enumerate(route[direction]):
                node_id = f"{identity}-{direction}-{ordinal}"
                _node(graph, node_id, f"{link['Method']} {link['Url']}", "reference")
                graph.add_edge(identity, node_id)


def _write(graph, output):
    # Script data stays inert. Escaping '<' also prevents a source label from
    # ending the data element, including a label copied from mixed HTML.
    data = json.dumps({"nodes": graph.nodes, "edges": graph.edges}, ensure_ascii=True).replace("<", r"\u003c")
    output.write_text(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>Interactive source-line graph</title>"
        "<style>html,body,#network{width:100%;height:100%;margin:0;background:#fff}</style>"
        "<body><div id=\"network\" aria-label=\"Interactive source-line graph\"></div>"
        f'<script id="graph-data" type="application/json">{data}</script>'
        f"{LIBRARY_MARKER}<script>"
        'const data=JSON.parse(document.getElementById("graph-data").textContent);'
        'new vis.Network(document.getElementById("network"),data,{'
        'layout:{hierarchical:{enabled:true,direction:"UD",sortMethod:"directed"}},'
        'physics:false,edges:{arrows:{to:{enabled:true,scaleFactor:.65}}}});'
        "</script></body></html>",
        encoding="utf-8",
    )


def render_graph(output, *, functions=(), routes=None, include_aggregate=True):
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    graph = _network()
    if routes is not None:
        _routes(graph, routes)
    else:
        for function in functions:
            if include_aggregate:
                _scope(graph, function)
            if output.stem == "All":
                individual = _network()
                _scope(individual, function)
                _write(individual, output.with_name(f"{function['ID']}.html"))
    if include_aggregate:
        _write(graph, output)


@lru_cache(maxsize=1)
def _viewer_script():
    resource = files("pyvis").joinpath("templates", "lib", "vis-9.1.2", "vis-network.min.js")
    return resource.read_text(encoding="utf-8").replace("</script", r"<\/script")


def pyvis_document(path):
    document = Path(path).read_text(encoding="utf-8")
    if document.count(LIBRARY_MARKER) != 1:
        raise ValueError("The saved graph does not use the offline PyVis format.")
    return document.replace(LIBRARY_MARKER, f"<script>{_viewer_script()}</script>", 1)


def get_data(file_path, func_name="function"):
    with open(file_path, "r", encoding="utf-8") as stream:
        return json.load(stream)[func_name]
