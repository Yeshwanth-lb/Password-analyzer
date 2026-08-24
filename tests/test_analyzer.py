"""Unit tests for the password analyzer."""

from __future__ import annotations

import pytest

from backend.analyzer import (
    ISSUE_COMMON_PASSWORD,
    ISSUE_EMPTY,
    ISSUE_OBVIOUS_SEQUENCE,
    ISSUE_ONLY_DIGITS,
    ISSUE_ONLY_LETTERS,
    ISSUE_REPEATED_CHARS,
    ISSUE_TOO_SHORT,
    STRENGTH_MODERATE,
    STRENGTH_STRONG,
    STRENGTH_VERY_STRONG,
    STRENGTH_VERY_WEAK,
    STRENGTH_WEAK,
    analyse,
)


def issue_codes(result):
    return {issue.code for issue in result.issues}


class TestCounts:
    def test_mixed_password_counts(self):
        result = analyse("Abc123!@")
        assert result.length == 8
        assert result.uppercase_count == 1
        assert result.lowercase_count == 2
        assert result.digit_count == 3
        assert result.special_count == 2

    def test_counts_sum_to_length(self):
        for sample in ("abc", "ABC123!!!", "P@ssw0rd-With.Stuff_99", "x"):
            result = analyse(sample)
            total = (
                result.uppercase_count
                + result.lowercase_count
                + result.digit_count
                + result.special_count
            )
            assert total == result.length


class TestStrength:
    @pytest.mark.parametrize(
        ("password", "expected"),
        [
            ("", STRENGTH_VERY_WEAK),
            ("123456", STRENGTH_VERY_WEAK),
            ("password", STRENGTH_VERY_WEAK),
            # High raw entropy but a well-known pattern: capped.
            ("Password123", STRENGTH_VERY_WEAK),
            ("admin1", STRENGTH_VERY_WEAK),
        ],
    )
    def test_weak_inputs(self, password, expected):
        assert analyse(password).strength == expected

    def test_sequence_capped_to_weak(self):
        result = analyse("abcdefgh")
        assert result.strength == STRENGTH_WEAK
        assert ISSUE_OBVIOUS_SEQUENCE.code in issue_codes(result)

    def test_repeats_capped_to_weak(self):
        result = analyse("aaaaaaaaaaaaaaaa")
        assert result.strength == STRENGTH_WEAK
        assert ISSUE_REPEATED_CHARS.code in issue_codes(result)

    def test_only_letters_capped_to_weak(self):
        result = analyse("JustSomeLongLettersHere")
        assert result.strength == STRENGTH_WEAK
        assert ISSUE_ONLY_LETTERS.code in issue_codes(result)

    def test_only_digits_capped_to_weak(self):
        result = analyse("9872345098712345")
        assert result.strength == STRENGTH_WEAK
        assert ISSUE_ONLY_DIGITS.code in issue_codes(result)

    def test_strong_random_password(self):
        result = analyse("Xk9$mQp2!Vt#")
        assert result.strength in (
            STRENGTH_MODERATE,
            STRENGTH_STRONG,
            STRENGTH_VERY_STRONG,
        )
        assert not issue_codes(result)

    def test_very_strong_passphrase_style(self):
        result = analyse("Tr0ub4dor&3-J0lt~Cobble#9")
        assert result.strength == STRENGTH_VERY_STRONG
        assert not issue_codes(result)

    def test_entropy_increases_with_pool_size(self):
        letters_only = analyse("abcdefghijklmno").entropy_bits
        mixed = analyse("AbC!23xYz@45dEf").entropy_bits
        assert mixed > letters_only


class TestIssues:
    def test_empty_password(self):
        result = analyse("")
        assert ISSUE_EMPTY.code in issue_codes(result)
        assert result.length == 0
        assert result.entropy_bits == 0.0
        assert result.strength == STRENGTH_VERY_WEAK

    def test_too_short(self):
        assert ISSUE_TOO_SHORT.code in issue_codes(analyse("aB3!"))

    def test_exactly_minimum_length_not_flagged_short(self):
        codes = issue_codes(analyse("aB3!xY7K"))
        assert ISSUE_TOO_SHORT.code not in codes

    def test_repeated_characters(self):
        assert ISSUE_REPEATED_CHARS.code in issue_codes(analyse("Zz9k@@@q1"))

    def test_two_repeats_not_flagged(self):
        assert ISSUE_REPEATED_CHARS.code not in issue_codes(analyse("Zz9k@@q1Ww"))

    def test_numeric_sequence(self):
        assert ISSUE_OBVIOUS_SEQUENCE.code in issue_codes(analyse("Pass1234word"))

    def test_alpha_sequence(self):
        assert ISSUE_OBVIOUS_SEQUENCE.code in issue_codes(analyse("XyabcdefZ9k"))

    def test_descending_sequence(self):
        assert ISSUE_OBVIOUS_SEQUENCE.code in issue_codes(analyse("X98765zQ!2"))

    def test_keyboard_pattern(self):
        assert ISSUE_OBVIOUS_SEQUENCE.code in issue_codes(analyse("MyqwertyPass9"))

    def test_common_password_exact(self):
        assert ISSUE_COMMON_PASSWORD.code in issue_codes(analyse("letmein"))

    def test_common_password_as_substring(self):
        assert ISSUE_COMMON_PASSWORD.code in issue_codes(analyse("Password123"))

    def test_case_insensitive_common_match(self):
        assert ISSUE_COMMON_PASSWORD.code in issue_codes(analyse("PASSWORD"))

    def test_clean_password_has_no_issues(self):
        assert not issue_codes(analyse("Vault!Gale#Mirth8Quilt"))


class TestUnicode:
    def test_unicode_letters_counted(self):
        result = analyse("Pässwörd")
        assert result.lowercase_count >= 6
        assert result.uppercase_count == 1

    def test_unicode_symbols_treated_as_special(self):
        result = analyse("Pass✨word")
        assert result.special_count == 1
        assert result.entropy_bits > 0

    def test_emoji_password_does_not_crash(self):
        result = analyse("😀😀😀😀")
        assert result.length == 4
        assert result.special_count == 4
        assert result.strength == STRENGTH_VERY_WEAK

    def test_cjk_characters_do_not_crash(self):
        result = analyse("密码测试Password123!")
        assert result.length == len("密码测试Password123!")


class TestLongInput:
    def test_long_input_handled(self):
        result = analyse("a" * 4096)
        assert result.length == 4096
        assert ISSUE_REPEATED_CHARS.code in issue_codes(result)
        assert ISSUE_ONLY_LETTERS.code in issue_codes(result)

    def test_long_high_quality_input(self):
        pw = "N7#vQz2$Lp9@Wk4!Rt6&Xb1%Md8*Jg3"
        result = analyse(pw * 20)
        assert result.strength == STRENGTH_VERY_STRONG


class TestNoLeakage:
    def test_result_never_contains_the_password(self):
        secret = "S3cr3t-Dont-Share-Me!"
        dumped = repr(analyse(secret))
        assert secret not in dumped
