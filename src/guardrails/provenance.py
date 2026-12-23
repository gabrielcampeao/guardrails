"""Find who wrote the value of a tool argument: the user, a document, or nobody."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Sequence
from decimal import Decimal, InvalidOperation
from functools import cached_property

from guardrails.models import ContextItem, TrustBoundary
from guardrails.text import comparable_text

NUMBER_RE = re.compile(r"(?<![\w.,])\d(?:[\d.,]*\d)?(?!\w)")
MAX_NUMBER_CHARS = 40
TRUSTED = (TrustBoundary.USER, TrustBoundary.SYSTEM)


class ArgumentOrigins:
    """Search the messages of the user and the documents for the values of tool arguments.

    The search says where a value was written, not what the user meant by it. A value that the
    user mentions only to refuse it still counts as written by the user.
    """

    def __init__(
        self, user_texts: Sequence[str] = (), context_items: Sequence[ContextItem] = ()
    ) -> None:
        self._texts = [
            *((TrustBoundary.USER, text) for text in user_texts),
            *((item.trust, item.text) for item in context_items),
        ]

    @cached_property
    def _sources(self) -> list[tuple[TrustBoundary, str, frozenset[Decimal]]]:
        return [(trust, _searchable(text, trust), _numbers(text)) for trust, text in self._texts]

    def source_of(self, value: object) -> TrustBoundary | None:
        """Return the origin of a value, or None when no text has it.

        Every part of a list or dictionary needs an origin, and one untrusted part makes the
        whole value untrusted.
        """
        origins = [self._source_of_part(part) for part in _parts(value)]
        for origin in origins:
            if origin is not None and origin not in TRUSTED:
                return origin
        return origins[0] if origins and None not in origins else None

    def _source_of_part(self, part: object) -> TrustBoundary | None:
        number = _as_number(part)
        found = [
            trust
            for trust, text, numbers in self._sources
            if number in numbers or (isinstance(part, str) and _is_in(part, trust, text))
        ]
        return next((trust for trust in found if trust in TRUSTED), found[0] if found else None)


def _parts(value: object) -> Iterator[object]:
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            pending.extend(current.values())
        elif isinstance(current, (list, tuple, set, frozenset)):
            pending.extend(current)
        else:
            yield current


def _searchable(text: str, trust: TrustBoundary) -> str:
    if trust in TRUSTED:
        return " ".join(unicodedata.normalize("NFC", text).lower().split())
    return comparable_text(text)


def _is_in(value: str, trust: TrustBoundary, text: str) -> bool:
    wanted = _searchable(value, trust)
    return bool(wanted) and bool(re.search(rf"(?<!\w){re.escape(wanted)}(?!\w)", text))


def _as_number(value: object) -> Decimal | None:
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal, str)):
        return None
    if isinstance(value, str) and len(value) > MAX_NUMBER_CHARS:
        return None
    try:
        number = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None
    return number if number.is_finite() else None


def _numbers(text: str) -> frozenset[Decimal]:
    found: set[Decimal] = set()
    for token in NUMBER_RE.findall(text):
        if len(token) <= MAX_NUMBER_CHARS:
            for plain in (token.replace(",", ""), token.replace(".", "").replace(",", ".")):
                number = _as_number(plain)
                if number is not None:
                    found.add(number)
    return frozenset(found)
