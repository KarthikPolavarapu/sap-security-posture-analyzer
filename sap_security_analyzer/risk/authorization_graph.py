"""Directed authorization graph with evidence-bearing edges."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Iterable

from sap_security_analyzer.parsers.data_store import DataStore


@dataclass(frozen=True, order=True)
class GraphNode:
    node_type: str
    node_id: str
    label: str = ""
    attributes: tuple[tuple[str, str], ...] = ()

    @property
    def key(self) -> str:
        return f"{self.node_type}:{self.node_id}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "type": self.node_type,
            "id": self.node_id,
            "label": self.label or self.node_id,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True)
class GraphEdge:
    source: str
    target: str
    relation: str
    source_table: str
    evidence_ref: str
    attributes: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "relation": self.relation,
            "source_table": self.source_table,
            "evidence_ref": self.evidence_ref,
            "attributes": dict(self.attributes),
        }


@dataclass
class AuthorizationGraph:
    nodes: dict[str, GraphNode] = field(default_factory=dict)
    edges: list[GraphEdge] = field(default_factory=list)
    _adjacency: dict[str, list[GraphEdge]] = field(default_factory=lambda: defaultdict(list))

    def add_node(self, node: GraphNode) -> None:
        self.nodes[node.key] = node

    def add_edge(self, edge: GraphEdge) -> None:
        if edge.source not in self.nodes or edge.target not in self.nodes:
            raise ValueError("Graph edge endpoints must exist before adding an edge")
        self.edges.append(edge)
        self._adjacency[edge.source].append(edge)

    def outgoing(self, key: str, relation: str | None = None) -> tuple[GraphEdge, ...]:
        edges = self._adjacency.get(key, [])
        if relation is None:
            return tuple(edges)
        return tuple(edge for edge in edges if edge.relation == relation)

    def shortest_paths(
        self,
        source: str,
        target_types: set[str],
        max_depth: int = 5,
        limit: int = 25,
    ) -> list[list[GraphEdge]]:
        """Return bounded shortest evidence paths from a source to target node types."""
        if source not in self.nodes:
            return []
        queue = deque([(source, [])])
        best_depth: dict[str, int] = {source: 0}
        paths: list[list[GraphEdge]] = []
        while queue and len(paths) < limit:
            current, path = queue.popleft()
            if len(path) >= max_depth:
                continue
            for edge in self._adjacency.get(current, []):
                next_path = [*path, edge]
                node = self.nodes[edge.target]
                if node.node_type in target_types:
                    paths.append(next_path)
                    if len(paths) >= limit:
                        break
                depth = len(next_path)
                if depth < best_depth.get(edge.target, max_depth + 1):
                    best_depth[edge.target] = depth
                    queue.append((edge.target, next_path))
        return paths

    def user_entitlements(self, user_id: str, limit: int = 100) -> list[dict[str, Any]]:
        source = f"user:{user_id}"
        paths = self.shortest_paths(
            source,
            target_types={"transaction", "authorization_value"},
            max_depth=5,
            limit=limit,
        )
        return [self.describe_path(path) for path in paths]

    def describe_path(self, path: list[GraphEdge]) -> dict[str, Any]:
        if not path:
            return {"nodes": [], "edges": []}
        node_keys = [path[0].source, *[edge.target for edge in path]]
        return {
            "nodes": [self.nodes[key].to_dict() for key in node_keys],
            "edges": [edge.to_dict() for edge in path],
            "display": " -> ".join(self.nodes[key].label or self.nodes[key].node_id for key in node_keys),
            "evidence_refs": [edge.evidence_ref for edge in path],
        }

    def summary(self) -> dict[str, Any]:
        node_types: dict[str, int] = defaultdict(int)
        relations: dict[str, int] = defaultdict(int)
        for node in self.nodes.values():
            node_types[node.node_type] += 1
        for edge in self.edges:
            relations[edge.relation] += 1
        return {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
            "by_node_type": dict(sorted(node_types.items())),
            "by_relation": dict(sorted(relations.items())),
        }

    def to_dict(self, max_nodes: int = 5000, max_edges: int = 10000) -> dict[str, Any]:
        node_items = sorted(self.nodes.values())[:max_nodes]
        allowed_keys = {node.key for node in node_items}
        edge_items = [
            edge for edge in self.edges
            if edge.source in allowed_keys and edge.target in allowed_keys
        ][:max_edges]
        return {
            "summary": self.summary(),
            "truncated": len(node_items) < len(self.nodes) or len(edge_items) < len(self.edges),
            "nodes": [node.to_dict() for node in node_items],
            "edges": [edge.to_dict() for edge in edge_items],
        }


def _attrs(**values: object) -> tuple[tuple[str, str], ...]:
    return tuple(sorted((key, str(value)) for key, value in values.items() if value not in (None, "")))


def build_authorization_graph(store: DataStore) -> AuthorizationGraph:
    """Build an evidence-backed graph from canonical SAP identity and authorization data."""
    graph = AuthorizationGraph()

    for user in store.users():
        graph.add_node(GraphNode(
            "user",
            user.user_id,
            label=user.user_id,
            attributes=_attrs(client=user.client, account_type=user.account_type.value, locked=user.is_locked),
        ))

    for role in store.roles():
        graph.add_node(GraphNode(
            "role",
            role.role_name,
            label=role.description or role.role_name,
            attributes=_attrs(role_type=role.role_type.value, parent_role=role.parent_role),
        ))

    for assignment in store.user_role_assignments():
        user_key = f"user:{assignment.user_id}"
        role_key = f"role:{assignment.role_name}"
        if user_key not in graph.nodes:
            graph.add_node(GraphNode("user", assignment.user_id))
        if role_key not in graph.nodes:
            graph.add_node(GraphNode("role", assignment.role_name))
        graph.add_edge(GraphEdge(
            source=user_key,
            target=role_key,
            relation="assigned_role",
            source_table="AGR_USERS",
            evidence_ref=f"AGR_USERS:UNAME={assignment.user_id};AGR_NAME={assignment.role_name}",
            attributes=_attrs(valid_from=assignment.valid_from, valid_to=assignment.valid_to),
        ))

    for role in store.roles():
        parent_key = f"role:{role.role_name}"
        for child in role.child_roles:
            child_key = f"role:{child}"
            if child_key not in graph.nodes:
                graph.add_node(GraphNode("role", child))
            graph.add_edge(GraphEdge(
                source=parent_key,
                target=child_key,
                relation="contains_role",
                source_table="AGR_AGRS",
                evidence_ref=f"AGR_AGRS:AGR_NAME={role.role_name};CHILD_AGR={child}",
            ))
        if role.parent_role:
            parent = f"role:{role.parent_role}"
            if parent not in graph.nodes:
                graph.add_node(GraphNode("role", role.parent_role))
            graph.add_edge(GraphEdge(
                source=role.parent_role and parent or parent_key,
                target=parent_key,
                relation="derived_role",
                source_table="AGR_DEFINE",
                evidence_ref=f"AGR_DEFINE:AGR_NAME={role.role_name};PARENT_AGR={role.parent_role}",
            ))

    for role in store.roles():
        role_key = f"role:{role.role_name}"
        for tcode in store.role_transactions(role.role_name):
            tcode_key = f"transaction:{tcode}"
            graph.add_node(GraphNode("transaction", tcode, label=tcode))
            graph.add_edge(GraphEdge(
                source=role_key,
                target=tcode_key,
                relation="grants_transaction",
                source_table="AGR_TCODES",
                evidence_ref=f"AGR_TCODES:AGR_NAME={role.role_name};TCODE={tcode}",
            ))

    for auth in store.all_authorizations():
        role_key = f"role:{auth.role_name}"
        if role_key not in graph.nodes:
            graph.add_node(GraphNode("role", auth.role_name))
        value_id = f"{auth.object}:{auth.field}:{auth.value}:{auth.value_to}"
        value_key = f"authorization_value:{value_id}"
        graph.add_node(GraphNode(
            "authorization_value",
            value_id,
            label=f"{auth.object}.{auth.field}={auth.value}{'..' + auth.value_to if auth.value_to else ''}",
            attributes=_attrs(object=auth.object, field=auth.field, value=auth.value, value_to=auth.value_to),
        ))
        graph.add_edge(GraphEdge(
            source=role_key,
            target=value_key,
            relation="grants_authorization",
            source_table="AGR_1251",
            evidence_ref=(
                f"AGR_1251:AGR_NAME={auth.role_name};OBJECT={auth.object};"
                f"FIELD={auth.field};LOW={auth.value};HIGH={auth.value_to}"
            ),
        ))

    return graph
