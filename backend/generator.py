"""Cryptographically secure password generation.

Uses :mod:`secrets` exclusively (CSPRNG). The stdlib :mod:`random` module is
never imported here - it is not suitable for security-sensitive values.
"""

from __future__ import annotations

import secrets
import string
from typing import Iterable, List, Sequence, Set

from .config import MAX_GENERATOR_LENGTH, MIN_GENERATOR_LENGTH


class GenerationError(ValueError):
    """Raised when the requested generator configuration is invalid."""


LOWERCASE: Set[str] = set(string.ascii_lowercase)
UPPERCASE: Set[str] = set(string.ascii_uppercase)
DIGITS: Set[str] = set(string.digits)
SPECIALS: Set[str] = set(string.punctuation)


def generate_password(
    *,
    length: int,
    use_lowercase: bool = True,
    use_uppercase: bool = True,
    use_numbers: bool = True,
    use_specials: bool = True,
) -> str:
    """Generate a random password containing at least one character from
    every enabled category.

    Raises:
        GenerationError: on an invalid length or when no category is enabled.
    """
    if not isinstance(length, int) or isinstance(length, bool):
        raise GenerationError("Length must be an integer.")
    if not MIN_GENERATOR_LENGTH <= length <= MAX_GENERATOR_LENGTH:
        raise GenerationError(
            f"Length must be between {MIN_GENERATOR_LENGTH} "
            f"and {MAX_GENERATOR_LENGTH}."
        )

    pools: List[Set[str]] = []
    if use_lowercase:
        pools.append(LOWERCASE)
    if use_uppercase:
        pools.append(UPPERCASE)
    if use_numbers:
        pools.append(DIGITS)
    if use_specials:
        pools.append(SPECIALS)

    if not pools:
        raise GenerationError("At least one character category must be enabled.")

    if length < len(pools):
        raise GenerationError(
            "Length is too short to include every selected category."
        )

    combined = sorted(set().union(*pools))  # sorted => deterministic order

    chars: List[str] = [secrets.choice(sorted(pool)) for pool in pools]
    chars.extend(secrets.choice(combined) for _ in range(length - len(chars)))
    _secure_shuffle(chars)
    return "".join(chars)


def _secure_shuffle(items: List[str]) -> None:
    """Fisher-Yates shuffle driven by :func:`secrets.randbelow`."""
    for index in reversed(range(1, len(items))):
        swap_index = secrets.randbelow(index + 1)
        items[index], items[swap_index] = items[swap_index], items[index]
