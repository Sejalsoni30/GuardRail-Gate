"""Drop-in LangChain callback/middleware pattern for GuardRail Gate."""

from __future__ import annotations

from typing import Any

from guardrail_gate import Action, GuardRailClient, MessageInput, TrustLevel


class GuardRailLangChainMiddleware:
    """Inspects prompt strings or chat messages prior to LangChain LLM invocation."""

    def __init__(self, client: GuardRailClient | None = None, route: str = "default") -> None:
        self.client = client or GuardRailClient()
        self.route = route

    def before_model_call(self, messages: list[dict[str, str]]) -> list[dict[str, str]]:
        """Validate/sanitize messages; raises PermissionError when blocked."""
        parsed = [
            MessageInput(
                role=m.get("role", "user"),
                content=m.get("content", ""),
                trust_level=TrustLevel(m["trust_level"]) if "trust_level" in m else None,
            )
            for m in messages
        ]
        verdict = self.client.scan(messages=parsed, route=self.route)
        if verdict.action == Action.BLOCK:
            raise PermissionError(
                f"Blocked by GuardRail Gate ({verdict.request_id}): {verdict.reason_codes}"
            )
        if verdict.action == Action.SANITIZE and verdict.sanitized_messages:
            return [{"role": m.role, "content": m.content} for m in verdict.sanitized_messages]
        return messages

    def wrap_chain(self, runnable: Any, messages: list[dict[str, str]]) -> Any:
        safe_msgs = self.before_model_call(messages)
        return runnable(safe_msgs)
