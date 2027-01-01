"""Read the output of `terraform graph`, which follows what the JSON plan leaves out.

Terraform 1.7 and later write only resources. OpenTofu and older versions write every step between
them, such as locals and variables, which are followed here to get the same answer.
"""

import codecs
import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

MAX_GRAPH_BYTES = 32 * 1024 * 1024
MAX_GRAPH_NODES = 50_000

_TEXT = r'"((?:[^"\\]|\\.)*)"'
_NODE = re.compile(rf"\s*{_TEXT}\s*\[.*\];?\s*")
_EDGE = re.compile(rf"\s*{_TEXT}\s*->\s*{_TEXT}\s*(?:\[.*\])?;?\s*")
_NAME = r"[^\W\d][\w-]*"
_RESOURCE = re.compile(
    rf"(?:module\.{_NAME}\.)*"
    rf"(?!(?:module|local|var|output|provider)\.)(?:(?:data|ephemeral)\.)?{_NAME}\.{_NAME}")


class GraphError(Exception):
    """An invalid graph; messages must not contain input values."""


@dataclass(frozen=True, slots=True)
class TerraformGraph:
    """What each resource needs directly, by their addresses without instance keys."""

    needs: dict[str, tuple[str, ...]]


def _clean(name: str) -> str:
    return name.removeprefix("[root] ").removesuffix(" (expand)")


def _ordered(links: dict[str, set[str]]) -> list[str]:
    """Every node after the ones that it needs."""
    order: list[str] = []
    done: set[str] = set()
    open_nodes: set[str] = set()
    for start in sorted(links):
        stack: list[tuple[str, Iterator[str]]] = []
        if start not in done:
            stack.append((start, iter(sorted(links[start]))))
            open_nodes.add(start)
        while stack:
            name, rest = stack[-1]
            following = next((item for item in rest if item not in done), None)
            if following is None:
                stack.pop()
                open_nodes.discard(name)
                done.add(name)
                order.append(name)
            elif following in open_nodes:
                raise GraphError("The graph has a cycle, so Terraform did not make it.")
            else:
                open_nodes.add(following)
                stack.append((following, iter(sorted(links[following]))))
    return order


def _members(bits: int, names: list[str]) -> Iterator[str]:
    while bits:
        lowest = bits & -bits
        yield names[lowest.bit_length() - 1]
        bits ^= lowest


def parse_graph(text: str) -> TerraformGraph:
    links: dict[str, set[str]] = defaultdict(set)
    if not re.match(r"\s*digraph\b", text):
        raise GraphError("The file is not an output of terraform graph.")
    for line in text.splitlines():
        if edge := _EDGE.fullmatch(line):
            source, target = _clean(edge[1]), _clean(edge[2])
            # Terraform deletes in the opposite order, which says nothing about who needs whom.
            if source != target and "(destroy" not in f"{source}{target}":
                links[source].add(target)
                links[target].update()
        elif node := _NODE.fullmatch(line):
            if "(destroy" not in node[1]:
                links[_clean(node[1])].update()
        elif "->" in line:
            # A lost line would hide a dependency.
            raise GraphError("The graph has a connection that cannot be read.")
    if len(links) > MAX_GRAPH_NODES:
        raise GraphError("The graph has too many resources.")

    # Sets of resources as the bits of a number, which makes large graphs fast.
    resources = [name for name in sorted(links) if _RESOURCE.fullmatch(name)]
    bit = {name: 1 << position for position, name in enumerate(resources)}
    direct: dict[str, int] = {}
    reached: dict[str, int] = {}
    needs: dict[str, tuple[str, ...]] = {}
    for name in _ordered(links):
        direct[name] = reached[name] = 0
        for target in links[name]:
            direct[name] |= bit.get(target) or direct[target]
            reached[name] |= bit.get(target, 0) | reached[target]
        if name in bit:
            # Like Terraform, leave out what is already reached through another resource.
            indirect = 0
            for target in _members(direct[name], resources):
                indirect |= reached[target]
            needs[name] = tuple(_members(direct[name] & ~indirect, resources))
    return TerraformGraph(needs)


def load_graph(path: Path) -> TerraformGraph:
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_GRAPH_BYTES + 1)
        if len(raw) > MAX_GRAPH_BYTES:
            raise GraphError("The graph exceeds the supported file size.")
        # The PowerShell of Windows saves the output of a program as UTF-16.
        wide = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
        return parse_graph(raw.decode("utf-16" if wide else "utf-8-sig"))
    except (OSError, UnicodeError):
        # Never print original exceptions: they can expose paths or content.
        raise GraphError("Unable to read the graph.") from None
