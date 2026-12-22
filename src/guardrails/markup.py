"""Linear scanner for external images and script elements in model output."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass

from guardrails.text import replace_spans

REMOVED_MARKUP = "[REMOVED_UNSAFE_MARKUP]"
REMOVED_LINK = "REMOVED_LINK"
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
MAX_ADDRESS_CHARS = 256
UP_TO = rf"{{0,{MAX_ADDRESS_CHARS}}}"
WORD_ADDRESS = rf"[^ \t\n\r\f<]{UP_TO}"
LINK_TARGET_RE = re.compile(
    rf"(?:(?P<link>\]\()|\]:)[\s>]*"
    rf"(?:<(?=(?P<angle>(?:\\.|[^<>\\\n]){UP_TO}))|(?=(?P<plain>[^\x00-\x20\x7f)]{UP_TO})))|"
    rf"<(?=(?P<auto>https?:[^\x00-\x20<>]{UP_TO}))|"
    r"\b(?:(?P<attribute>href|action|formaction)|src|srcset|poster|background|ping|data|url)\s*=[\s>]*"
    rf"(?:\"(?=(?P<double>[^\"]{UP_TO}))|'(?=(?P<single>[^']{UP_TO}))|"
    rf"(?=(?P<unquoted>[^ \t\n\r\f>]{UP_TO})))",
    re.IGNORECASE,
)
BARE_LINK_RE = re.compile(
    r"(?=https?:[/\\\w@&%.\[]|(?<![a-z])[a-z][a-z0-9+.-]{1,20}:[/\\]{2}|(?<![a-z0-9./@-])www\.|"
    r"(?<![a-z0-9/\\:])//(?=[^\s/]{1,256}\.[^\s/]))"
    rf"(?=(?P<bare>{WORD_ADDRESS}))",
    re.IGNORECASE,
)
WEB_ADDRESS_RE = re.compile(
    r"(?:https?:[/\\]*|[/\\]{2,}|(?=www\.))(?P<authority>[^/?#]*)", re.IGNORECASE
)
OTHER_SCHEME_RE = re.compile(
    r"(?!mailto:|tel:)[a-z][a-z0-9+-]*:.|[a-z][a-z0-9+.-]*:[/\\]", re.IGNORECASE
)
PLAIN_START_RE = re.compile(r"(?:https?://[\w.-]+(?::\d+)?|[\w.-]*)[/?#][\w.~-]", re.IGNORECASE)
HOST = r"(?P<host>[^\W_]+(?:[.-]+[^\W_]+)*)\.?(?::\d{1,5})?"
TARGET_HOST_RE = re.compile(HOST)
BARE_HOST_RE = re.compile(HOST + r"(?:[^\w@%\\]|_)*(?:[^\S\x00-\x20][^@]*)?")
MARKDOWN_ESCAPE_RE = re.compile(r"\\([!-/:-@\[-`{-~])")
CONTROL_RE = re.compile(r"[\r\n][\s>]*|[\x00-\x20\x7f]")
LINK_END_RE = re.compile(r"[^\s<>\"'`)\]|]*")
LINK_RUN_RE = re.compile(r"[^ \t\n\r\f<]+")
REFERENCE_RE = re.compile(rf"\]:[\s>]*(?:<\s*)?(?={EXTERNAL_ADDRESS})", re.IGNORECASE)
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
    if "![" in text:
        for match in REFERENCE_RE.finditer(text):
            address = LINK_RUN_RE.match(text, match.end())
            spans.append((match.end(), address.end() if address else match.end()))
    for match in SCRIPT_URL_RE.finditer(text):
        spans.append(match.span())
        is_active = True
    unfinished_tag = UNFINISHED_TAG_RE.search(text)
    if unfinished_tag is not None:
        unfinished_at = min(unfinished_at, unfinished_tag.start())
    return MarkupScan(tuple(sorted(spans)), is_active, unfinished_at, tuple(quoted))


def remove_markup(text: str, scan: MarkupScan) -> str:
    """Replace every unsafe span with a fixed label."""
    return replace_spans(text, scan.spans, REMOVED_MARKUP)


def remove_links(text: str, allowed_domains: frozenset[str]) -> str:
    """Replace addresses that lead outside the listed hosts, or that cannot be read safely."""
    allowed = {domain.lower().rstrip(".") for domain in allowed_domains}
    spans: list[tuple[int, int]] = []
    for match in LINK_TARGET_RE.finditer(text):
        group = match.lastgroup or ""
        any_scheme = match["link"] is not None or match["attribute"] is not None
        if _leads_outside(match[group], allowed, TARGET_HOST_RE, any_scheme=any_scheme):
            spans.append(match.span(group))
    text = replace_spans(text, spans, REMOVED_LINK)
    text = replace_spans(text, _bare_links(text, allowed), REMOVED_LINK)

    def hide_encoded(run: re.Match[str]) -> str:
        if "&" not in run[0] and "\\" not in run[0]:
            return run[0]
        try:
            decoded = html.unescape(MARKDOWN_ESCAPE_RE.sub(_drop_escape, run[0]))
        except ValueError:
            return REMOVED_LINK
        return REMOVED_LINK if _bare_links(decoded, allowed) else run[0]

    return LINK_RUN_RE.sub(hide_encoded, text)


def _bare_links(text: str, allowed: set[str]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    end = 0
    for match in BARE_LINK_RE.finditer(text):
        start, address = match.start(), match["bare"]
        if start < end or not _leads_outside(address, allowed, BARE_HOST_RE, any_scheme=True):
            continue
        is_whole = len(address) >= MAX_ADDRESS_CHARS or "@" in html.unescape(address)
        visible = (LINK_RUN_RE if is_whole else LINK_END_RE).match(text, start)
        end = start + len(visible[0].rstrip(".,;:!?*_") if visible else address)
        spans.append((start, end))
    return spans


def _drop_escape(match: re.Match[str]) -> str:
    return "&amp;" if match[1] == "&" else match[1]


def _leads_outside(
    address: str, allowed: set[str], host_pattern: re.Pattern[str], *, any_scheme: bool
) -> bool:
    if len(address) >= MAX_ADDRESS_CHARS and PLAIN_START_RE.match(address) is None:
        return True
    unescaped = MARKDOWN_ESCAPE_RE.sub(_drop_escape, address)
    as_html = html.unescape(address).replace("\\", "/")
    for reading in (as_html, html.unescape(unescaped)):
        plain = CONTROL_RE.sub("", reading)
        web = WEB_ADDRESS_RE.match(plain)
        if web is None:
            if any_scheme and OTHER_SCHEME_RE.match(plain) is not None:
                return True
            continue
        host = host_pattern.fullmatch(web["authority"])
        if host is None or host["host"].lower() not in allowed:
            return True
    return False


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
