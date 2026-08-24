"""In-memory password strength analysis.

Pure functions only: no I/O, no logging, no network access. A password
handed to :func:`analyse` exists only for the duration of the call.

Classification rules
--------------------
* ``uppercase``  - characters where ``str.isupper()`` is true (Unicode aware)
* ``lowercase``  - characters where ``str.islower()`` is true (Unicode aware)
* ``digits``     - characters where ``str.isdigit()`` is true
* ``specials``   - everything else: ASCII punctuation, whitespace, emoji,
  and any other symbol

Entropy is an estimate: ``length * log2(pool)`` where ``pool`` is the size
of the character pool implied by the classes actually present in the
password. Non-ASCII "other" characters add a conservative heuristic pool.
"""

from __future__ import annotations

import math
import re
import string
from dataclasses import dataclass
from typing import List, Sequence, Set, Tuple

STRENGTH_VERY_WEAK = "very_weak"
STRENGTH_WEAK = "weak"
STRENGTH_MODERATE = "moderate"
STRENGTH_STRONG = "strong"
STRENGTH_VERY_STRONG = "very_strong"

STRENGTH_LEVELS: Tuple[str, ...] = (
    STRENGTH_VERY_WEAK,
    STRENGTH_WEAK,
    STRENGTH_MODERATE,
    STRENGTH_STRONG,
    STRENGTH_VERY_STRONG,
)

MIN_LENGTH = 8

_SEQUENCE_RUN_LENGTH = 4
_REPEAT_RUN_LENGTH = 3
_COMMON_SUBSTRING_MIN_LENGTH = 4

_ASCII_LOWER_POOL = 26
_ASCII_UPPER_POOL = 26
_ASCII_DIGIT_POOL = 10
ASCII_SPECIALS: Set[str] = set(string.punctuation)
_ASCII_SPECIAL_POOL = len(ASCII_SPECIALS)

# Heuristic contribution for non-ASCII characters (accented letters,
# CJK, emoji, ...). Exact Unicode pool sizes are unknowable, so we use a
# deliberately conservative floor plus a small per-unique-char bonus.
_OTHER_POOL_FLOOR = 32
_OTHER_POOL_PER_UNIQUE = 16

_ENTROPY_TIERS: Tuple[Tuple[float, str], ...] = (
    (80.0, STRENGTH_VERY_STRONG),
    (60.0, STRENGTH_STRONG),
    (40.0, STRENGTH_MODERATE),
    (25.0, STRENGTH_WEAK),
)

_COMMON_PASSWORDS = frozenset(
    {
        "password", "passw0rd", "p@ssw0rd", "123456", "1234567",
        "12345678", "123456789", "1234567890", "qwerty", "qwerty123",
        "azerty", "abc123", "abc123456", "111111", "000000", "121212",
        "123123", "123321", "654321", "admin", "administrator", "root",
        "letmein", "welcome", "login", "guest", "master", "monkey",
        "dragon", "football", "baseball", "iloveyou", "princess",
        "sunshine", "shadow", "superman", "batman", "trustno1",
        "freedom", "whatever", "starwars", "changeme", "secret",
        "hello", "1q2w3e4r", "zaq12wsx",
    }
)

_KEYBOARD_SEQUENCES: Tuple[str, ...] = (
    "`1234567890-=",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1qaz2wsx3edc",
)


@dataclass(frozen=True)
class Issue:
    code: str
    message: str


ISSUE_EMPTY = Issue("EMPTY", "Password is empty.")
ISSUE_TOO_SHORT = Issue(
    "TOO_SHORT", f"Password is shorter than {MIN_LENGTH} characters."
)
ISSUE_ONLY_LETTERS = Issue(
    "ONLY_LETTERS", "Contains letters only - add digits and symbols."
)
ISSUE_ONLY_DIGITS = Issue(
    "ONLY_DIGITS", "Contains numbers only - add letters and symbols."
)
ISSUE_REPEATED_CHARS = Issue(
    "REPEATED_CHARS",
    f"Contains {_REPEAT_RUN_LENGTH} or more identical characters in a row.",
)
ISSUE_OBVIOUS_SEQUENCE = Issue(
    "OBVIOUS_SEQUENCE",
    "Contains an obvious sequence (e.g. '1234', 'abcd') or keyboard pattern.",
)
ISSUE_COMMON_PASSWORD = Issue(
    "COMMON_PASSWORD",
    "Is, or contains, a well-known common password.",
)

_REPEAT_RE = re.compile(r"(.)\1{%d,}" % (_REPEAT_RUN_LENGTH - 1))

_CAP_TO_VERY_WEAK = frozenset({"COMMON_PASSWORD", "EMPTY"})
_CAP_TO_WEAK = frozenset(
    {
        "TOO_SHORT",
        "ONLY_LETTERS",
        "ONLY_DIGITS",
        "OBVIOUS_SEQUENCE",
        "REPEATED_CHARS",
    }
)


@dataclass(frozen=True)
class CharacterCounts:
    length: int
    uppercase: int
    lowercase: int
    digits: int
    specials: int


@dataclass(frozen=True)
class AnalysisResult:
    length: int
    uppercase_count: int
    lowercase_count: int
    digit_count: int
    special_count: int
    entropy_bits: float
    strength: str
    issues: List[Issue]

    def to_dict(self) -> dict:
        return {
            "length": self.length,
            "uppercase_count": self.uppercase_count,
            "lowercase_count": self.lowercase_count,
            "digit_count": self.digit_count,
            "special_count": self.special_count,
            "entropy_bits": self.entropy_bits,
            "strength": self.strength,
            "issues": [
                {"code": issue.code, "message": issue.message}
                for issue in self.issues
            ],
        }


def analyse(password: str) -> AnalysisResult:
    """Analyse *password* and return counts, entropy, strength and issues."""
    pw = password or ""
    counts = _count_classes(pw)
    entropy = _estimate_entropy(pw)
    issues = _collect_issues(pw)
    strength = _grade(entropy, issues)
    return AnalysisResult(
        length=counts.length,
        uppercase_count=counts.uppercase,
        lowercase_count=counts.lowercase,
        digit_count=counts.digits,
        special_count=counts.specials,
        entropy_bits=entropy,
        strength=strength,
        issues=issues,
    )


def _count_classes(pw: str) -> CharacterCounts:
    uppercase = lowercase = digits = specials = 0
    for char in pw:
        if char.isupper():
            uppercase += 1
        elif char.islower():
            lowercase += 1
        elif char.isdigit():
            digits += 1
        else:
            specials += 1
    return CharacterCounts(len(pw), uppercase, lowercase, digits, specials)


def _estimate_entropy(pw: str) -> float:
    if not pw:
        return 0.0

    has_lower = any(c.islower() for c in pw)
    has_upper = any(c.isupper() for c in pw)
    has_digit = any(c.isdigit() for c in pw)
    has_ascii_special = any(c in ASCII_SPECIALS for c in pw)

    others = [
        c
        for c in pw
        if not (
            c.isupper()
            or c.islower()
            or c.isdigit()
            or c in ASCII_SPECIALS
        )
    ]
    unique_others = set(others)

    pool = 0
    if has_lower:
        pool += _ASCII_LOWER_POOL
    if has_upper:
        pool += _ASCII_UPPER_POOL
    if has_digit:
        pool += _ASCII_DIGIT_POOL
    if has_ascii_special:
        pool += _ASCII_SPECIAL_POOL
    if unique_others:
        pool += max(_OTHER_POOL_FLOOR, _OTHER_POOL_PER_UNIQUE * len(unique_others))

    if pool < 2:
        return 0.0
    return round(len(pw) * math.log2(pool), 2)


def _collect_issues(pw: str) -> List[Issue]:
    issues: List[Issue] = []
    if not pw:
        issues.append(ISSUE_EMPTY)
        return issues
    if len(pw) < MIN_LENGTH:
        issues.append(ISSUE_TOO_SHORT)
    if pw.isalpha():
        issues.append(ISSUE_ONLY_LETTERS)
    elif all(c.isdigit() for c in pw):
        issues.append(ISSUE_ONLY_DIGITS)
    if _REPEAT_RE.search(pw):
        issues.append(ISSUE_REPEATED_CHARS)
    if _has_obvious_sequence(pw):
        issues.append(ISSUE_OBVIOUS_SEQUENCE)
    if _matches_common_password(pw):
        issues.append(ISSUE_COMMON_PASSWORD)
    return issues


def _has_obvious_sequence(pw: str) -> bool:
    lowered = pw.lower()
    if _contains_keyboard_sequence(lowered):
        return True
    if len(lowered) < _SEQUENCE_RUN_LENGTH:
        return False
    window = _SEQUENCE_RUN_LENGTH
    for start in range(len(lowered) - window + 1):
        chunk = lowered[start : start + window]
        codes = [ord(c) for c in chunk]
        if all(b - a == 1 for a, b in zip(codes, codes[1:])):
            return True
        if all(a - b == 1 for a, b in zip(codes, codes[1:])):
            return True
    return False


def _contains_keyboard_sequence(lowered: str) -> bool:
    for row in _KEYBOARD_SEQUENCES:
        candidates = (row, row[::-1])
        for candidate in candidates:
            if len(candidate) >= _SEQUENCE_RUN_LENGTH and candidate in lowered:
                return True
        # Also detect partial rows of at least _SEQUENCE_RUN_LENGTH chars.
        if len(row) > _SEQUENCE_RUN_LENGTH:
            for size in range(len(row), _SEQUENCE_RUN_LENGTH - 1, -1):
                for start in range(0, len(row) - size + 1):
                    fragment = row[start : start + size]
                    if fragment in lowered or fragment[::-1] in lowered:
                        return True
    return False


def _matches_common_password(pw: str) -> bool:
    normalized = pw.lower()
    if normalized in _COMMON_PASSWORDS:
        return True
    return any(
        len(common) >= _COMMON_SUBSTRING_MIN_LENGTH and common in normalized
        for common in _COMMON_PASSWORDS
    )


def _grade(entropy: float, issues: Sequence[Issue]) -> str:
    level = _entropy_level_index(entropy)
    codes = {issue.code for issue in issues}

    if codes & _CAP_TO_VERY_WEAK:
        level = min(level, STRENGTH_LEVELS.index(STRENGTH_VERY_WEAK))
    elif codes & _CAP_TO_WEAK:
        level = min(level, STRENGTH_LEVELS.index(STRENGTH_WEAK))
    return STRENGTH_LEVELS[level]


def _entropy_level_index(entropy: float) -> int:
    for threshold, label in _ENTROPY_TIERS:
        if entropy >= threshold:
            return STRENGTH_LEVELS.index(label)
    return STRENGTH_LEVELS.index(STRENGTH_VERY_WEAK)
