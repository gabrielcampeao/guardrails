"""Find who wrote the value of a tool argument: the user, a document, or nobody."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Sequence
from decimal import Decimal
from functools import cached_property
from itertools import islice
from typing import NamedTuple

from guardrails.models import ContextItem, TrustBoundary
from guardrails.text import comparable_text

TRUSTED = (TrustBoundary.USER, TrustBoundary.SYSTEM)
NUMBER_RE = re.compile(r"(?<![\w.,-])\d(?:[\d.,]*\d)?(?!\w)")
GROUPED_RE = re.compile(r"[1-9]\d{0,2}([.,])\d{3}(?:\1\d{3})*(?:(?!\1)[.,]\d+)?")
PLAIN_RE = re.compile(r"\d+(?:[.,]\d+)?")
NAME_CHARS = r"\w@/+%\u2010-\u2013-"
WHOLE_NAME = (rf"(?<![.{NAME_CHARS}])", rf"(?![{NAME_CHARS}]|\.\w)")
WHOLE_WORD = (r"(?<!\w)", r"(?!\w)")
SPACED_CHARS = range(12, 65)
MAX_NUMBER_CHARS = 40
MAX_PARTS = 50


class _Source(NamedTuple):
    trust: TrustBoundary
    text: str
    compact: str
    numbers: frozenset[Decimal]


class ArgumentOrigins:
    """Search the messages of the user and the documents for the values of tool arguments.

    The search says where a value was written, not what the user meant by it. A value that the
    user mentions only to refuse it still counts as written by the user. The comparison is
    strict with the user and loose with documents, so a doubt never becomes an approval.
    """

    def __init__(
        self, user_texts: Sequence[str] = (), context_items: Sequence[ContextItem] = ()
    ) -> None:
        self._texts = [
            *((TrustBoundary.USER, text) for text in user_texts),
            *((item.trust, item.text) for item in context_items),
        ]

    @cached_property
    def _sources(self) -> list[_Source]:
        found = []
        for trust, raw in self._texts:
            text = _exact(raw) if trust in TRUSTED else comparable_text(raw)
            found.append(_Source(trust, text, text.replace(" ", ""), _numbers(raw)))
        return found

    def source_of(self, value: object) -> TrustBoundary | None:
        """Return the origin of a value, or None when it cannot be confirmed.

        Every part of a list or dictionary needs an origin, keys included, and one untrusted
        part makes the whole value untrusted.
        """
        parts = list(islice(_parts(value), MAX_PARTS + 1))
        if not parts or len(parts) > MAX_PARTS:
            return None
        origins = [self._source_of_part(part) for part in parts]
        untrusted = (origin for origin in origins if origin is not None and origin not in TRUSTED)
        return next(untrusted, None if None in origins else origins[0])

    def _source_of_part(self, part: object) -> TrustBoundary | None:
        if isinstance(part, str):
            found = self._sources_with_text(part)
        else:
            number = _as_number(part)
            found = [source.trust for source in self._sources if number in source.numbers]
        return next((trust for trust in found if trust in TRUSTED), found[0] if found else None)

    def _sources_with_text(self, value: str) -> list[TrustBoundary]:
        exact, loose = _exact(value), comparable_text(value)
        if not exact or not loose:
            return []
        searches = {
            True: (exact.replace(" ", ""), _pattern(exact, *WHOLE_NAME)),
            False: (loose.replace(" ", ""), _pattern(loose, *WHOLE_WORD)),
        }
        found = []
        for source in self._sources:
            compact, pattern = searches[source.trust in TRUSTED]
            if compact in source.compact and pattern.search(source.text):
                found.append(source.trust)
        return found


def _parts(value: object) -> Iterator[object]:
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            pending.extend(part for pair in current.items() for part in pair)
        elif isinstance(current, (list, tuple, set, frozenset)):
            pending.extend(current)
        else:
            yield current


def _exact(text: str) -> str:
    return " ".join(unicodedata.normalize("NFC", text).lower().split())


def _pattern(value: str, before: str, after: str) -> re.Pattern[str]:
    compact = value.replace(" ", "")
    may_be_spaced = len(compact) in SPACED_CHARS and any(char.isdigit() for char in compact)
    body = " ?".join(map(re.escape, compact)) if may_be_spaced else re.escape(value)
    return re.compile(before + body + after)


def _as_number(value: object) -> Decimal | None:
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        return None
    number = Decimal(str(value))
    return number if number.is_finite() else None


def _numbers(text: str) -> frozenset[Decimal]:
    found: set[Decimal] = set()
    for token in NUMBER_RE.findall(text):
        if len(token) > MAX_NUMBER_CHARS:
            continue
        grouped = GROUPED_RE.fullmatch(token)
        if grouped:
            token = token.replace(grouped[1], "")
        if PLAIN_RE.fullmatch(token):
            found.add(Decimal(token.replace(",", ".")))
    return frozenset(found)
