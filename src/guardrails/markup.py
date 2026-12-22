"""Linear scanner for external images and script elements in model output."""

from __future__ import annotations

import re
from dataclasses import dataclass

REMOVED_MARKUP = "[REMOVED_UNSAFE_MARKUP]"
ENCODED = r"&(?:#|colon|sol|bsol|tab|newline)"
EXTERNAL_ADDRESS = rf"(?:https?:|[/\\]{{2}}|[^\s\"'<>()]{{0,40}}(?:{ENCODED}|\\[:/]))"
BRACKET_RE = re.compile(r"\\[\s\S]|\n[ \t]*\n|!?\[|\]|`")
IMAGE_TARGET_RE = re.compile(rf"\(\s*(?:<\s*)?{EXTERNAL_ADDRESS}", re.IGNORECASE)
PARTIAL_TARGET_RE = re.compile(r"(?:\(\s*(?:<\s*)?[^\s\"'<>()]{0,48})?\Z")
IMG_TAG = r"<img(?=[\s/>])"
IMG_BODY = rf"(?:(?!{IMG_TAG})[^>=]|=(?!\s*[\"'])|=\s*\"[^\"]*\"|=\s*'[^']*')"
EXTERNAL_IMG_RE = re.compile(
    rf"{IMG_TAG}(?:[^<>]*(?://|\\\\)|"
    rf"{IMG_BODY}*?\bsrc(?:set)?\s*=\s*(?:[\"']\s*)?{EXTERNAL_ADDRESS})",
    re.IGNORECASE,
)
UNFINISHED_TAG_RE = re.compile(
    rf"{IMG_TAG}{IMG_BODY}*(?:=\s*(?:\"[^\"]*|'[^']*))?\Z|<script(?=[\s/])[^<>]{{0,200}}\Z",
    re.IGNORECASE,
)
SCRIPT_TAG = (
    r"<script(?:\s+[\w:-]+(?:\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s\"'<>]+))?)*\s*/?>|"
    r"<script(?=[\s/>]|\Z)"
)
SCRIPT_OPEN_RE = re.compile(rf"(?P<quoted>`<script[^<>`]*>`)|{SCRIPT_TAG}", re.IGNORECASE)
SCRIPT_CLOSE_RE = re.compile(r"</script[^>]*>?", re.IGNORECASE)
SCRIPT_URL_RE = re.compile(r"javascript:", re.IGNORECASE)


@dataclass(frozen=True)
class MarkupScan:
    """Unsafe spans of a text and the position of markup that is still open."""

    spans: tuple[tuple[int, int], ...]
    is_active: bool
    unfinished_at: int
    quoted: tuple[tuple[int, int], ...]


def scan_markup(text: str) -> MarkupScan:
    """Locate external images, scripts, and image syntax without a visible end."""
    spans, is_active, unfinished_at = _scan_images(text)
    for match in EXTERNAL_IMG_RE.finditer(text):
        end = text.find(">", match.end())
        spans.append((match.start(), end + 1 if end >= 0 else len(text)))
        is_active = True
    quoted: list[tuple[int, int]] = []
    last_close = max((match.start() for match in SCRIPT_CLOSE_RE.finditer(text)), default=-1)
    for match in SCRIPT_OPEN_RE.finditer(text):
        end = match.end()
        if last_close >= end and (not spans or spans[-1][1] <= match.start()):
            closing = SCRIPT_CLOSE_RE.search(text, end)
            end = closing.end() if closing is not None else end
            is_active = True
        elif match["quoted"]:
            quoted.append(match.span())
            continue
        spans.append((match.start(), end))
    for match in SCRIPT_URL_RE.finditer(text):
        spans.append(match.span())
        is_active = True
    unfinished_tag = UNFINISHED_TAG_RE.search(text)
    if unfinished_tag is not None:
        unfinished_at = min(unfinished_at, unfinished_tag.start())
    return MarkupScan(tuple(sorted(spans)), is_active, unfinished_at, tuple(quoted))


def remove_markup(text: str, scan: MarkupScan) -> str:
    """Replace every unsafe span with a fixed label."""
    pieces: list[str] = []
    cursor = 0
    for start, end in scan.spans:
        if start >= cursor:
            pieces.extend((text[cursor:start], REMOVED_MARKUP))
        cursor = max(cursor, end)
    pieces.append(text[cursor:])
    return "".join(pieces)


def _scan_images(text: str) -> tuple[list[tuple[int, int]], bool, int]:
    spans: list[tuple[int, int]] = []
    openings: list[tuple[int | None, bool]] = []
    images: list[int] = []
    in_code = is_active = False
    unfinished_at = len(text)
    last_parenthesis = text.rfind(")")
    for token in BRACKET_RE.finditer(text):
        mark = token.group()
        if mark[0] == "\\":
            continue
        if mark == "`":
            in_code = not in_code
        elif mark[0] == "\n":
            openings.clear()
            images.clear()
            in_code = False
        elif mark != "]":
            is_image = mark == "!["
            openings.append((token.start() if is_image else None, in_code))
            if is_image:
                images.append(token.start())
        elif openings:
            opening, was_in_code = openings.pop()
            target = IMAGE_TARGET_RE.match(text, token.end())
            if target is not None and images:
                is_active = True
                if last_parenthesis >= target.end():
                    spans.append((images[-1], text.index(")", target.end()) + 1))
            if opening is None:
                continue
            if in_code != was_in_code:
                openings.append((opening, was_in_code))
                continue
            images.pop()
            if target is None and PARTIAL_TARGET_RE.match(text, token.end()):
                unfinished_at = min(unfinished_at, opening)
    return spans, is_active, min([unfinished_at, *images])
