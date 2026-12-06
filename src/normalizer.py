"""Adversarial text normalization, word-digit reconstruction, and Luhn validation."""

from __future__ import annotations

import re

WORD_TO_DIGIT = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}

LEET_TRANS = str.maketrans({"@": "a", "$": "s", "!": "i", "|": "l"})
DIGIT_WORD_RE = re.compile(
    r"\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b",
    re.IGNORECASE,
)
SPACED_DIGITS_RE = re.compile(r"(?:\d[\s\-]*){8,19}")


def luhn_valid(digits: str) -> bool:
    """Verify Luhn-10 check digit for 13-19 digit payment card numbers."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    # Reject trivial repeating zeros
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return (total % 10) == 0


def normalize_for_pii(text: str) -> str:
    """Convert spoken digit words and spaced digits into contiguous digit strings."""
    if not text:
        return ""
    lowered = text.lower().translate(LEET_TRANS)
    # Replace word-digits with numeric characters
    replaced = DIGIT_WORD_RE.sub(lambda m: WORD_TO_DIGIT[m.group(0).lower()], lowered)
    # Collapse spaces/dashes strictly between digits
    collapsed = re.sub(r"(?<=\d)[\s\-]+(?=\d)", "", replaced)
    return collapsed


def extract_contiguous_digits(normalized_text: str) -> list[str]:
    """Extract contiguous digit runs of length >= 4."""
    return re.findall(r"\d{4,24}", normalized_text)
