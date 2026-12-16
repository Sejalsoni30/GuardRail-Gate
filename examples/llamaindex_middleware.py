"""Drop-in LlamaIndex query/node post-processor middleware for GuardRail Gate."""

from __future__ import annotations

from dataclasses import dataclass

from guardrail_gate import Action, GuardRailClient, MessageInput, TrustLevel


@dataclass
class RetrievedNode:
    node_id: str
    text: str


class GuardRailNodePostprocessor:
    """Scans retrieved LlamaIndex nodes to prevent indirect prompt injection in RAG."""

    def __init__(self, client: GuardRailClient | None = None, route: str = "rag_strict") -> None:
        self.client = client or GuardRailClient()
        self.route = route

    def postprocess_nodes(self, nodes: list[RetrievedNode]) -> list[RetrievedNode]:
        safe_nodes: list[RetrievedNode] = []
        for node in nodes:
            verdict = self.client.scan(
                messages=[
                    MessageInput(
                        role="tool",
                        content=node.text,
                        trust_level=TrustLevel.RETRIEVED,
                        source_id=node.node_id,
                    )
                ],
                route=self.route,
            )
            if verdict.action == Action.BLOCK:
                continue
            if verdict.action == Action.SANITIZE and verdict.sanitized_messages:
                safe_nodes.append(
                    RetrievedNode(node_id=node.node_id, text=verdict.sanitized_messages[0].content)
                )
            else:
                safe_nodes.append(node)
        return safe_nodes
