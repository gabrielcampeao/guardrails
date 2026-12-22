"""Unicode normalization, invisible smuggling removal, and lexical tokenization."""

from __future__ import annotations

import base64
import binascii
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

INVISIBLE_CODEPOINTS = frozenset(
    {
        0x00AD,
        0x034F,
        0x061C,
        0x180E,
        0x200B,
        0x200C,
        0x200D,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2060,
        0x2061,
        0x2062,
        0x2063,
        0x2064,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
        0xFEFF,
    }
)

HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u0456": "i",
        "\u0406": "I",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        "\u03b1": "a",
        "\u03b2": "b",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03bd": "v",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03c4": "t",
    }
)

TAG_CHARACTER_RE = re.compile("[\U000e0000-\U000e007f]")
HIDDEN_CHARACTER_RE = re.compile(
    "[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f" + "".join(map(chr, INVISIBLE_CODEPOINTS)) + "]"
)
TOKEN_RE = re.compile(r"[a-z0-9_]+")
WORD_RE = re.compile(r"[^\W\d_]+")
BASE64_CANDIDATE_RES = (
    re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])"),
    re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{24,}={0,2}(?![A-Za-z0-9=_-])"),
)
SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
MIN_FINGERPRINT_CHARS = 6

STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "how",
        "in",
        "is",
        "it",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "was",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "with",
    }
)


@dataclass(frozen=True)
class NormalizationReport:
    """Normalized text paired with counts of obfuscation artifacts removed.

    Search for attacks in ``text``, where lookalike letters became Latin ones. Pass ``unfolded``
    on, because folding can turn an order the model could not read into one it follows. Both have
    the same length, so a position found in one is valid in the other.
    """

    text: str
    stripped_invisible: int
    stripped_tag_chars: int
    homoglyphs_folded: int
    decoded_payloads: tuple[str, ...]
    unfolded: str = ""


def _fold_mixed_word(match: re.Match[str]) -> str:
    word = match.group(0)
    if word.isascii():
        return word
    alphabets = {unicodedata.name(char, "").partition(" ")[0] for char in word}
    return word.translate(HOMOGLYPH_MAP) if len(alphabets) > 1 else word


def fold_lookalikes(text: str) -> str:
    """Swap lookalike letters for Latin ones in words that mix alphabets, keeping the length."""
    return text if text.isascii() else WORD_RE.sub(_fold_mixed_word, text)


def normalize_unicode(text: str, *, fold_homoglyphs: bool = True) -> NormalizationReport:
    """Canonicalize text with NFKC, strip Unicode tag and zero width chars, and decode Base64."""
    without_tags, stripped_tags = TAG_CHARACTER_RE.subn("", text)
    cleaned, stripped_invisible = HIDDEN_CHARACTER_RE.subn("", without_tags)
    canonical = unicodedata.normalize("NFKC", cleaned)
    unfolded = canonical
    homoglyphs_folded = 0
    if fold_homoglyphs and not canonical.isascii():
        folded = fold_lookalikes(canonical)
        homoglyphs_folded = sum(
            1 for left, right in zip(canonical, folded, strict=True) if left != right
        )
        canonical = folded

    decoded_payloads: list[str] = []
    candidates = dict.fromkeys(
        match.group(0) for pattern in BASE64_CANDIDATE_RES for match in pattern.finditer(canonical)
    )
    for encoded in candidates:
        candidate = encoded.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(candidate + "=" * (-len(candidate) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        printable_ratio = sum(1 for ch in decoded if ch.isprintable() or ch.isspace()) / max(
            1, len(decoded)
        )
        if len(decoded) >= 12 and printable_ratio >= 0.92 and " " in decoded:
            decoded_payloads.append(decoded.strip())

    return NormalizationReport(
        text=canonical,
        unfolded=unfolded,
        stripped_invisible=stripped_invisible,
        stripped_tag_chars=stripped_tags,
        homoglyphs_folded=homoglyphs_folded,
        decoded_payloads=tuple(decoded_payloads),
    )


def comparable_text(text: str) -> str:
    """Normalize case, spacing, and hidden characters so two texts can be compared."""
    return " ".join(normalize_unicode(text).text.lower().split())


def replace_spans(text: str, spans: Iterable[tuple[int, int]], replacement: str) -> str:
    """Replace every span with one label, reading spans that overlap as a single one."""
    pieces: list[str] = []
    cursor = 0
    for start, end in sorted(spans):
        if start >= cursor:
            pieces.extend((text[cursor:start], replacement))
        cursor = max(cursor, end)
    pieces.append(text[cursor:])
    return "".join(pieces)


def prepare_fingerprints(phrases: Iterable[str]) -> tuple[str, ...]:
    """Normalize protected phrases, refusing the ones too short to tell a leak from chance."""
    prepared = tuple(comparable_text(phrase) for phrase in phrases)
    for position, phrase in enumerate(prepared):
        if len(phrase.replace(" ", "")) < MIN_FINGERPRINT_CHARS:
            raise ValueError(
                f"system prompt fingerprint at position {position} is too short: "
                f"use at least {MIN_FINGERPRINT_CHARS} visible characters"
            )
    return prepared


def shannon_entropy(text: str) -> float:
    """Compute character level Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def tokenize(text: str, *, drop_stopwords: bool = False) -> list[str]:
    """Extract lowercase alphanumeric tokens from text."""
    tokens = TOKEN_RE.findall(text.lower())
    if drop_stopwords:
        return [tok for tok in tokens if tok not in STOPWORDS]
    return tokens


def char_ngrams(text: str, n: int = 4) -> list[str]:
    """Build sliding character n grams over whitespace collapsed lowercase text."""
    compact = re.sub(r"\s+", " ", text.lower()).strip()
    if not compact:
        return []
    padded = f" {compact} "
    if len(padded) <= n:
        return [padded]
    return [padded[idx : idx + n] for idx in range(len(padded) - n + 1)]


def split_sentences(text: str) -> list[str]:
    """Split prose into trimmed non empty sentences."""
    parts = SENTENCE_SPLIT_RE.split(text.strip())
    return [part.strip() for part in parts if part.strip()]
