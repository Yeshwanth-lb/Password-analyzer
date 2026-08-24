"""Pydantic request/response models for the API."""

from __future__ import annotations

from typing import List, Literal

from pydantic import BaseModel, Field, model_validator

from .analyzer import AnalysisResult
from .config import (
    DEFAULT_GENERATOR_LENGTH,
    MAX_GENERATOR_LENGTH,
    MAX_PASSWORD_LENGTH,
    MIN_GENERATOR_LENGTH,
)

Strength = Literal[
    "very_weak", "weak", "moderate", "strong", "very_strong"
]


class AnalyzeRequest(BaseModel):
    # Whitespace is significant inside passwords, so it is never stripped.
    password: str = Field(
        ...,
        max_length=MAX_PASSWORD_LENGTH,
        description="The password to analyse. Never logged or persisted.",
    )


class IssueOut(BaseModel):
    code: str
    message: str


class AnalysisResponse(BaseModel):
    length: int
    uppercase_count: int
    lowercase_count: int
    digit_count: int
    special_count: int
    entropy_bits: float
    strength: Strength
    issues: List[IssueOut]

    @classmethod
    def from_result(cls, result: AnalysisResult) -> "AnalysisResponse":
        return cls(**result.to_dict())


class GenerateRequest(BaseModel):
    length: int = Field(
        DEFAULT_GENERATOR_LENGTH,
        ge=MIN_GENERATOR_LENGTH,
        le=MAX_GENERATOR_LENGTH,
    )
    use_lowercase: bool = True
    use_uppercase: bool = True
    use_numbers: bool = True
    use_specials: bool = True

    @model_validator(mode="after")
    def _at_least_one_category(self) -> "GenerateRequest":
        if not any(
            (
                self.use_lowercase,
                self.use_uppercase,
                self.use_numbers,
                self.use_specials,
            )
        ):
            raise ValueError(
                "At least one character category must be enabled."
            )
        return self


class GenerateResponse(BaseModel):
    password: str
