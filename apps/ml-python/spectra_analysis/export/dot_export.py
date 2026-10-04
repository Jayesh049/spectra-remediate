"""Graphviz DOT for one function's CFG, for visual review."""

from __future__ import annotations

_SHAPES = {
    "ENTRY": "oval",
    "EXIT": "oval",
    "CONDITION": "diamond",
    "CASE": "hexagon",
    "HANDLER": "box3d",
    "FINALLY": "box3d",
    "LABEL": "cds",
    "STATEMENT": "box",
}


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def function_to_dot(fa, function_id: str, source: bytes | None = None) -> str:
    fn = next(f for f in fa.functions if f["function_id"] == function_id)
    lines = source.decode("utf-8", "replace").splitlines() if source else []
    types = fa.ast["type"]
    out = [f'digraph "{_escape(fn["qualified_name"])}" {{', "  node [fontname=Consolas fontsize=10];"]

    nodes = fa.cfg_nodes
    for i, owner in enumerate(nodes["function_id"]):
        if owner != function_id:
            continue
        nid, kind, line = nodes["cfg_node_id"][i], nodes["kind"][i], nodes["start_line"][i]
        if kind in ("ENTRY", "EXIT"):
            label = kind
        else:
            ast_id = nodes["ast_node_id"][i]
            snippet = lines[line - 1].strip()[:60] if 0 < line <= len(lines) else ""
            label = f"L{line} {types[ast_id] if ast_id is not None else ''}\\n{_escape(snippet)}"
        style = "" if nodes["reachable"][i] else " style=dashed color=gray"
        out.append(f'  n{nid} [label="{label}" shape={_SHAPES.get(kind, "box")}{style}];')

    edges = fa.cfg_edges
    for i, owner in enumerate(edges["function_id"]):
        if owner != function_id:
            continue
        kind = edges["kind"][i]
        label = "" if kind == "FALLTHROUGH" else f' [label="{kind}"]'
        out.append(f"  n{edges['src'][i]} -> n{edges['dst'][i]}{label};")
    out.append("}")
    return "\n".join(out)
