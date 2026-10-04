"""Reachability, cyclomatic complexity and the structural invariants every CFG must satisfy."""

from __future__ import annotations

from ..schema import ENTRY_ID, EXIT_ID, CfgNodeKind


def reachability(n_nodes: int, edges: list) -> list:
    adjacency: list = [[] for _ in range(n_nodes)]
    for src, dst, _ in edges:
        adjacency[src].append(dst)
    seen = [False] * n_nodes
    if n_nodes:
        seen[ENTRY_ID] = True
        stack = [ENTRY_ID]
        while stack:
            for dst in adjacency[stack.pop()]:
                if not seen[dst]:
                    seen[dst] = True
                    stack.append(dst)
    return seen


def cyclomatic(reachable: list, edges: list) -> int:
    nodes = sum(reachable)
    count = sum(1 for src, dst, _ in edges if reachable[src] and reachable[dst])
    return max(1, count - nodes + 2)


def _has_reachable_cycle(n_nodes: int, edges: list, reachable: list) -> bool:
    adjacency: list = [[] for _ in range(n_nodes)]
    for src, dst, _ in edges:
        if reachable[src] and reachable[dst]:
            adjacency[src].append(dst)
    white, grey, black = 0, 1, 2
    color = [white] * n_nodes
    for root in range(n_nodes):
        if color[root] != white or not reachable[root]:
            continue
        stack = [(root, iter(adjacency[root]))]
        color[root] = grey
        while stack:
            node, successors = stack[-1]
            advanced = False
            for nxt in successors:
                if color[nxt] == grey:
                    return True
                if color[nxt] == white:
                    color[nxt] = grey
                    stack.append((nxt, iter(adjacency[nxt])))
                    advanced = True
                    break
            if not advanced:
                color[node] = black
                stack.pop()
    return False


def validate(kinds: list, edges: list, reachable: list) -> list:
    """Invariant violations as (code, detail). An empty list means the CFG is well formed."""
    out = []
    n = len(kinds)
    if n < 2 or kinds[ENTRY_ID] is not CfgNodeKind.ENTRY or kinds[EXIT_ID] is not CfgNodeKind.EXIT:
        return [("entry_exit", "node 0 must be ENTRY and node 1 must be EXIT")]
    if kinds.count(CfgNodeKind.ENTRY) != 1 or kinds.count(CfgNodeKind.EXIT) != 1:
        out.append(("entry_exit", "exactly one ENTRY and one EXIT are required"))

    indegree = [0] * n
    outdegree = [0] * n
    seen = set()
    for src, dst, kind in edges:
        if not (0 <= src < n and 0 <= dst < n):
            out.append(("dangling_edge", f"{src}->{dst}"))
            continue
        key = (src, dst, kind)
        if key in seen:
            out.append(("duplicate_edge", f"{src}->{dst} {kind}"))
        seen.add(key)
        if dst == ENTRY_ID:
            out.append(("edge_into_entry", f"{src}->{dst}"))
        if src == EXIT_ID:
            out.append(("edge_out_of_exit", f"{src}->{dst}"))
        indegree[dst] += 1
        outdegree[src] += 1

    for i in range(n):
        if i == ENTRY_ID:
            continue
        if reachable[i] and indegree[i] == 0:
            out.append(("reachable_without_predecessor", str(i)))
        if i != EXIT_ID and reachable[i] and outdegree[i] == 0:
            out.append(("dead_end", str(i)))
    if not reachable[EXIT_ID] and not _has_reachable_cycle(n, edges, reachable):
        out.append(("exit_unreachable", "EXIT is unreachable and no loop explains it"))
    return out
