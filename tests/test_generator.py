"""Tests for the cryptographically secure password generator."""

from __future__ import annotations

import random
import string

import pytest

from backend.config import MAX_GENERATOR_LENGTH, MIN_GENERATOR_LENGTH
from backend.generator import GenerationError, generate_password


class TestLength:
    @pytest.mark.parametrize("length", [MIN_GENERATOR_LENGTH, 9, 16, 33, 64, MAX_GENERATOR_LENGTH])
    def test_length_respected(self, length):
        password = generate_password(length=length)
        assert len(password) == length

    def test_below_minimum_rejected(self):
        with pytest.raises(GenerationError):
            generate_password(length=MIN_GENERATOR_LENGTH - 1)

    def test_above_maximum_rejected(self):
        with pytest.raises(GenerationError):
            generate_password(length=MAX_GENERATOR_LENGTH + 1)

    def test_zero_and_negative_rejected(self):
        for bad in (0, -1, -100):
            with pytest.raises(GenerationError):
                generate_password(length=bad)


class TestCategories:
    def test_no_categories_selected(self):
        with pytest.raises(GenerationError):
            generate_password(length=16, use_lowercase=False, use_uppercase=False,
                              use_numbers=False, use_specials=False)

    def test_all_selected_categories_present(self):
        for _ in range(25):
            password = generate_password(length=16)
            assert any(c.islower() for c in password)
            assert any(c.isupper() for c in password)
            assert any(c.isdigit() for c in password)
            assert any(c in string.punctuation for c in password)

    def test_only_lowercase(self):
        password = generate_password(length=32, use_uppercase=False,
                                     use_numbers=False, use_specials=False)
        assert password.isalpha() and password.islower()

    def test_only_digits(self):
        password = generate_password(length=32, use_lowercase=False,
                                     use_uppercase=False, use_specials=False)
        assert password.isdigit()

    def test_only_specials(self):
        password = generate_password(length=32, use_lowercase=False,
                                     use_uppercase=False, use_numbers=False)
        assert all(c in string.punctuation for c in password)

    def test_disabled_category_never_appears(self):
        for _ in range(10):
            password = generate_password(length=48, use_specials=False)
            assert not any(c in string.punctuation for c in password)

    def test_shorter_than_category_count(self):
        # 4 categories need at least 4 characters; minimum length already
        # covers this, but the guard must exist.
        with pytest.raises(GenerationError):
            generate_password(
                length=3,
                use_lowercase=True,
                use_uppercase=True,
                use_numbers=True,
                use_specials=True,
            )


class TestRandomness:
    def test_does_not_use_random_module(self, monkeypatch):
        def _boom(*args, **kwargs):  # pragma: no cover - must never run
            raise AssertionError("insecure random module was used")

        monkeypatch.setattr(random, "random", _boom)
        monkeypatch.setattr(random, "randint", _boom)
        monkeypatch.setattr(random, "choice", _boom)
        monkeypatch.setattr(random, "choices", _boom)
        monkeypatch.setattr(random, "shuffle", _boom)
        monkeypatch.setattr(random.Random, "shuffle", _boom)

        passwords = {generate_password(length=32) for _ in range(5)}
        assert len(passwords) == 5

    def test_output_varies_between_calls(self):
        samples = {generate_password(length=24) for _ in range(50)}
        assert len(samples) > 40

    def test_uses_secrets_module(self):
        import inspect

        from backend import generator

        source = inspect.getsource(generator)
        assert "import secrets" in source
        assert "import random" not in source
