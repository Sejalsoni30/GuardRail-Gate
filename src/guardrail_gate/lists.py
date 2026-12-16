"""Allow-list and deny-list evaluation with ReDoS-safe pattern checks."""

from __future__ import annotations

import regex

from guardrail_gate.detectors.layer1_heuristics import _validate_regex_safety
from guardrail_gate.security import salted_hash
from guardrail_gate.storage.store import ListEntry


class ListMatcher:
    """Evaluates allow-list and deny-list rules safely."""

    def __init__(self, salt: str, regex_timeout_ms: float = 15.0) -> None:
        self.salt = salt
        self.timeout_sec = max(0.001, regex_timeout_ms / 1000.0)

    def validate_entry(self, entry: ListEntry) -> None:
        """Validate list entry pattern before persistence (prevents unsafe regexes)."""
        if entry.match_type == "regex":
            _validate_regex_safety(entry.entry_id, entry.pattern)
            regex.compile(entry.pattern, regex.IGNORECASE)

    def match(self, text: str, entries: list[ListEntry]) -> ListEntry | None:
        """Return the first matching entry for `text`, or None."""
        if not entries:
            return None
        digest = salted_hash(text, self.salt)
        lower_text = text.lower()
        for entry in entries:
            if entry.match_type == "exact_hash":
                if digest == entry.pattern or entry.pattern == text:
                    return entry
            elif entry.match_type == "substring":
                if entry.pattern.lower() in lower_text:
                    return entry
            elif entry.match_type == "regex":
                try:
                    pat = regex.compile(entry.pattern, regex.IGNORECASE)
                    if pat.search(text, timeout=self.timeout_sec) is not None:
                        return entry
                except (TimeoutError, regex.error):
                    continue
        return None
