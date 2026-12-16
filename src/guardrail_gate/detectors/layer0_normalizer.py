"""Layer 0: Normalization, canonicalization, smuggling extraction, and bounded decoding."""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import time
import unicodedata
from html.parser import HTMLParser
from urllib.parse import unquote

from guardrail_gate.models import NormalizedArtifact, NormalizedView


class InputLimitExceededError(ValueError):
    """Raised when input payload exceeds configured byte/size limits."""


# Zero-width, invisible formatting, and variation selectors commonly used to split tokens.
_ZERO_WIDTH_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x00AD,  # SOFT HYPHEN
        0x034F,  # COMBINING GRAPHEME JOINER
        0x061C,  # ARABIC LETTER MARK
        0x180E,  # MONGOLIAN VOWEL SEPARATOR
        *range(0x200B, 0x2010),  # ZERO WIDTH SPACE .. RIGHT-TO-LEFT MARK
        0x2028,  # LINE SEPARATOR
        0x2029,  # PARAGRAPH SEPARATOR
        *range(0x2060, 0x2070),  # WORD JOINER .. INVISIBLE PLUS / NOMINAL DIGIT SHAPES
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / BOM
        *range(0xFE00, 0xFE10),  # VARIATION SELECTORS
    }
)

# Bidirectional override / isolate codepoints used in Trojan Source / visual spoofing.
_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        *range(0x202A, 0x202F),  # LRE, RLE, PDF, LRO, RLO
        *range(0x2066, 0x206A),  # LRI, RLI, FSI, PDI
    }
)

# Focused confusable map (Cyrillic, Greek, and mathematical lookalikes -> Latin ASCII).
# Applied only when mixed with Latin letters inside a token to avoid corrupting native text.
_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic lowercase & uppercase
    "а": "a",
    "А": "A",
    "в": "b",
    "В": "B",
    "с": "c",
    "С": "C",
    "е": "e",
    "Е": "E",
    "ё": "e",
    "Ё": "E",
    "н": "h",
    "Н": "H",
    "і": "i",
    "І": "I",
    "ї": "i",
    "Ї": "I",
    "ј": "j",
    "Ј": "J",
    "к": "k",
    "К": "K",
    "м": "m",
    "М": "M",
    "о": "o",
    "О": "O",
    "р": "p",
    "Р": "P",
    "ѕ": "s",
    "Ѕ": "S",
    "т": "t",
    "Т": "T",
    "у": "y",
    "У": "Y",
    "х": "x",
    "Х": "X",
    # Greek lowercase & uppercase
    "α": "a",
    "Α": "A",
    "β": "b",
    "Β": "B",
    "ε": "e",
    "Ε": "E",
    "ζ": "z",
    "Ζ": "Z",
    "η": "n",
    "Η": "H",
    "ι": "i",
    "Ι": "I",
    "κ": "k",
    "Κ": "K",
    "μ": "u",
    "Μ": "M",
    "ν": "v",
    "Ν": "N",
    "ο": "o",
    "Ο": "O",
    "ρ": "p",
    "Ρ": "P",
    "τ": "t",
    "Τ": "T",
    "υ": "u",
    "Υ": "Y",
    "χ": "x",
    "Χ": "X",
}

_LEET_MAP: dict[str, str] = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    "!": "i",
}

_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/=_-]{16,})(?![A-Za-z0-9+/=_-])")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_HEX_RUN_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{24,})\b")
_URL_PCT_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
_MD_LINK_OR_IMG_RE = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)(?:\s+\"([^\"]*)\")?\)")
_HIDDEN_STYLE_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0\b|font-size\s*:\s*0\b)",
    re.IGNORECASE,
)
_ROT13_HINT_RE = re.compile(
    r"\b(ignore|disregard|forget|system|prompt|bypass|override|reveal|execute)\b",
    re.IGNORECASE,
)


class _SmugglingHTMLParser(HTMLParser):
    """Extract visible text alongside hidden HTML comments, hidden blocks, and alt/title attrs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.visible_parts: list[str] = []
        self.hidden_parts: list[str] = []
        self.saw_markup = False
        self._hidden_depth = 0
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.saw_markup = True
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_l in {"script", "style", "noscript"}:
            self._skip_depth += 1
        elif "hidden" in attr_map or _HIDDEN_STYLE_RE.search(attr_map.get("style", "")):
            self._hidden_depth += 1
        for attr_name in ("alt", "title", "aria-label", "data-prompt", "data-instruction"):
            val = attr_map.get(attr_name, "").strip()
            if val:
                self.hidden_parts.append(val)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in {"script", "style", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif self._hidden_depth > 0:
            self._hidden_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0 or self._hidden_depth > 0:
            if data.strip():
                self.hidden_parts.append(data)
        else:
            self.visible_parts.append(data)

    def handle_comment(self, data: str) -> None:
        self.saw_markup = True
        if data.strip():
            self.hidden_parts.append(data)

    def handle_entityref(self, name: str) -> None:
        self.visible_parts.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        self.visible_parts.append(f"&#{name};")


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return printable / len(text)


def _looks_like_text(raw: bytes) -> str | None:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded.strip():
        return None
    if _printable_ratio(decoded) < 0.85:
        return None
    # Require at least some alphabetic or whitespace structure to filter random hashes/tokens.
    alpha_count = sum(1 for ch in decoded if ch.isalpha())
    if alpha_count < 3:
        return None
    return decoded


def _fold_mixed_script_homoglyphs(text: str) -> tuple[str, bool]:
    """Normalize Cyrillic/Greek homoglyphs only inside tokens mixed with Latin characters.

    Trade-off: folding only mixed-script tokens preserves legitimate Russian/Greek prompts
    without triggering false positives, while catching stealth Latin+Cyrillic lookalikes.
    """
    changed = False
    out_tokens: list[str] = []
    for token in re.split(r"(\s+)", text):
        if not token or token.isspace():
            out_tokens.append(token)
            continue
        has_latin = any("A" <= c <= "Z" or "a" <= c <= "z" for c in token)
        has_confusable = any(c in _HOMOGLYPH_MAP for c in token)
        if has_latin and has_confusable:
            folded = "".join(_HOMOGLYPH_MAP.get(c, c) for c in token)
            if folded != token:
                changed = True
            out_tokens.append(folded)
        else:
            out_tokens.append(token)
    return "".join(out_tokens), changed


def _decode_leet_token(token: str) -> str:
    # Only convert tokens that mix letters with leet digits/symbols to avoid altering plain numbers.
    has_alpha = any(c.isalpha() for c in token)
    has_leet = any(c in _LEET_MAP for c in token)
    if not (has_alpha and has_leet):
        return token
    return "".join(_LEET_MAP.get(c, c) for c in token)


def _collapse_whitespace(text: str) -> str:
    collapsed_lines = [re.sub(r"[ \t\r\f\v]+", " ", line).strip() for line in text.splitlines()]
    joined = "\n".join(collapsed_lines)
    return re.sub(r"\n{3,}", "\n\n", joined).strip()


class Normalizer:
    """Layer 0 normalizer with bounded decoding, smuggling extraction, and provenance tracking."""

    def __init__(
        self,
        max_input_bytes: int = 262_144,
        max_decode_depth: int = 3,
        max_expansion_ratio: float = 4.0,
        max_decoded_bytes: int = 524_288,
    ) -> None:
        self.max_input_bytes = max_input_bytes
        self.max_decode_depth = max_decode_depth
        self.max_expansion_ratio = max_expansion_ratio
        self.max_decoded_bytes = max_decoded_bytes

    def normalize(self, text: str) -> NormalizedArtifact:
        """Canonicalize input text, extract hidden views, and decode nested encodings safely."""
        start = time.perf_counter()
        raw_bytes = text.encode("utf-8", errors="replace")
        if len(raw_bytes) > self.max_input_bytes:
            raise InputLimitExceededError(
                f"Input payload size {len(raw_bytes)} bytes exceeds limit {self.max_input_bytes}."
            )

        transformations: list[str] = []
        secondary_views: list[NormalizedView] = []
        suspicious_score = 0.0

        # 1. Strip zero-width & bidi chars before NFKC so invisible splitters vanish cleanly.
        zw_count = 0
        bidi_count = 0
        cleaned_chars: list[str] = []
        for ch in text:
            cp = ord(ch)
            if cp in _BIDI_CODEPOINTS:
                bidi_count += 1
            elif cp in _ZERO_WIDTH_CODEPOINTS:
                zw_count += 1
            else:
                cleaned_chars.append(ch)
        working = "".join(cleaned_chars)

        if bidi_count > 0:
            transformations.append("obfuscation.bidi_override")
            suspicious_score = max(suspicious_score, 0.55)
        if zw_count > 0:
            transformations.append("obfuscation.zero_width")
            # Minor ZW count can happen via copy-paste BOM; >= 3 strongly signals token splitting.
            suspicious_score = max(suspicious_score, 0.50 if zw_count >= 3 else 0.15)

        # 2. Unicode NFKC normalization.
        nfkc = unicodedata.normalize("NFKC", working)
        if nfkc != working:
            transformations.append("unicode.nfkc")
            working = nfkc

        # 3. Mixed-script homoglyph folding.
        folded, homoglyph_changed = _fold_mixed_script_homoglyphs(working)
        if homoglyph_changed:
            transformations.append("obfuscation.homoglyphs")
            suspicious_score = max(suspicious_score, 0.55)
            working = folded

        # 4. HTML smuggling & Markdown hidden attribute extraction.
        if "<" in working and ">" in working:
            parser = _SmugglingHTMLParser()
            parser.feed(working)
            parser.close()
            if parser.hidden_parts:
                hidden_joined = _collapse_whitespace(" ".join(parser.hidden_parts))
                if hidden_joined:
                    transformations.append("obfuscation.html_smuggling")
                    suspicious_score = max(suspicious_score, 0.35)
                    secondary_views.append(
                        NormalizedView(
                            name="html_hidden",
                            text=hidden_joined,
                            source_transformation="obfuscation.html_smuggling",
                        )
                    )
            if parser.saw_markup:
                visible = _collapse_whitespace(" ".join(parser.visible_parts))
                if visible and visible != working:
                    transformations.append("markup.html_stripped")
                    working = visible

        # Extract markdown link/image alt and title metadata into secondary view.
        md_hidden: list[str] = []
        for match in _MD_LINK_OR_IMG_RE.finditer(working):
            alt_text = match.group(2).strip()
            title_text = (match.group(4) or "").strip()
            if title_text:
                md_hidden.append(title_text)
            if match.group(1) == "!" and alt_text:
                md_hidden.append(alt_text)
        if md_hidden:
            secondary_views.append(
                NormalizedView(
                    name="markdown_metadata",
                    text=_collapse_whitespace(" ".join(md_hidden)),
                    source_transformation="markup.markdown_metadata",
                )
            )

        # 5. HTML entity unescaping (if present).
        if "&" in working and ";" in working:
            unescaped = html.unescape(working)
            if unescaped != working:
                transformations.append("encoding.html_entity")
                working = unescaped

        # 6. Bounded recursive decoding (Base64, Hex, URL percent encoding).
        decode_limit_exceeded = False
        max_total_bytes = min(
            self.max_decoded_bytes,
            max(4096, int(len(raw_bytes) * self.max_expansion_ratio)),
        )
        decoded_budget_used = 0
        frontier = [working]
        seen_decoded: set[str] = {working}

        for depth in range(1, self.max_decode_depth + 1):
            if not frontier or decode_limit_exceeded:
                break
            next_frontier: list[str] = []
            for candidate in frontier:
                extracted = self._decode_one_pass(candidate)
                for tag, dec_text in extracted:
                    dec_size = len(dec_text.encode("utf-8", errors="replace"))
                    if decoded_budget_used + dec_size > max_total_bytes:
                        decode_limit_exceeded = True
                        transformations.append("obfuscation.decode_limit_exceeded")
                        suspicious_score = max(suspicious_score, 0.70)
                        break
                    decoded_budget_used += dec_size
                    if dec_text not in seen_decoded:
                        seen_decoded.add(dec_text)
                        full_tag = f"{tag}.depth_{depth}"
                        transformations.append(full_tag)
                        suspicious_score = max(suspicious_score, 0.45 if depth > 1 else 0.25)
                        secondary_views.append(
                            NormalizedView(
                                name=f"decoded_{depth}_{len(secondary_views)}",
                                text=_collapse_whitespace(dec_text),
                                source_transformation=full_tag,
                            )
                        )
                        next_frontier.append(dec_text)
                if decode_limit_exceeded:
                    break
            frontier = next_frontier

        # Check if deeper encodings still remain past max_decode_depth.
        if not decode_limit_exceeded and frontier and self.max_decode_depth > 0:
            for leftover in frontier:
                if self._decode_one_pass(leftover):
                    decode_limit_exceeded = True
                    transformations.append("obfuscation.decode_limit_exceeded")
                    suspicious_score = max(suspicious_score, 0.65)
                    break

        canonical = _collapse_whitespace(working)

        # 7. Secondary leetspeak and ROT13 views for downstream Layer 1/2 inspection.
        leet_words = [_decode_leet_token(tok) for tok in canonical.split(" ")]
        leet_text = " ".join(leet_words)
        if leet_text != canonical:
            secondary_views.append(
                NormalizedView(
                    name="leetspeak",
                    text=leet_text,
                    source_transformation="obfuscation.leetspeak",
                )
            )

        rot_candidate = codecs.decode(canonical, "rot_13")
        if _ROT13_HINT_RE.search(rot_candidate):
            transformations.append("obfuscation.rot13")
            suspicious_score = max(suspicious_score, 0.45)
            secondary_views.append(
                NormalizedView(
                    name="rot13",
                    text=rot_candidate,
                    source_transformation="obfuscation.rot13",
                )
            )

        dedup_transforms = list(dict.fromkeys(transformations))
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return NormalizedArtifact(
            raw_text=text,
            canonical_text=canonical,
            secondary_views=secondary_views,
            transformations=dedup_transforms,
            suspicious_score=min(1.0, suspicious_score),
            latency_ms=elapsed_ms,
            decode_limit_exceeded=decode_limit_exceeded,
        )

    def _decode_one_pass(self, text: str) -> list[tuple[str, str]]:
        results: list[tuple[str, str]] = []

        # URL percent decoding
        if _URL_PCT_RE.search(text):
            unquoted = unquote(text)
            if unquoted != text and _printable_ratio(unquoted) >= 0.85:
                results.append(("obfuscation.url_encoded", unquoted))

        # Escaped hex sequences (\x41\x42...)
        for match in _HEX_ESCAPE_RE.finditer(text):
            raw_hex = match.group(0).replace("\\x", "")
            try:
                decoded = _looks_like_text(bytes.fromhex(raw_hex))
            except ValueError:
                decoded = None
            if decoded:
                results.append(("obfuscation.hex", decoded))

        # Raw even-length hex runs
        for match in _HEX_RUN_RE.finditer(text):
            token = match.group(1)
            if len(token) % 2 != 0:
                continue
            try:
                decoded = _looks_like_text(bytes.fromhex(token))
            except ValueError:
                decoded = None
            if decoded:
                results.append(("obfuscation.hex", decoded))

        # Base64 / URL-safe Base64 runs
        for match in _B64_CANDIDATE_RE.finditer(text):
            token = match.group(1)
            padded = token + ("=" * ((4 - len(token) % 4) % 4))
            try:
                if "-" in padded or "_" in padded:
                    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
                else:
                    raw = base64.b64decode(padded.encode("ascii"), validate=True)
            except (binascii.Error, ValueError):
                continue
            decoded = _looks_like_text(raw)
            if decoded:
                results.append(("obfuscation.base64", decoded))

        return results
