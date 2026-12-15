"""Findings contract v1 (ADR-003). Secret values are never stored: location and type only."""
from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field, field_validator

SCHEMA_VERSION = "1"


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Confidence(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"


class Verification(str, Enum):
    unverified = "unverified"  # raw scanner claim, nothing checked
    potential = "potential"  # needs manual investigation
    confirmed = "confirmed"  # backed by independent evidence


class Evidence(BaseModel):
    source: str  # scanner name, e.g. "semgrep"
    rule_id: str
    severity: Severity
    confidence: Confidence
    message: str = ""


class Excerpt(BaseModel):
    start: int  # line number of lines[0]
    lines: list[str]
    focus_start: int
    focus_end: int


class Alternative(BaseModel):
    option: str
    tradeoff: str


class Finding(BaseModel):
    id: str
    severity: Severity
    confidence: Confidence
    file: str  # repo-relative, forward slashes
    line: int = Field(ge=1)
    end_line: int | None = None
    category: str = ""  # normalised kind, e.g. "shell-injection"
    cwe: list[str] = []
    cve: list[str] = []
    evidence: list[Evidence] = Field(min_length=1)
    impact: str = ""
    remediation: str = ""
    alternatives: list[Alternative] = []  # filled by advice.enrich from the advice table; empty when none recorded
    verification: Verification = Verification.unverified
    note: str = ""  # why normalise lowered the severity, when it did
    excerpt: Excerpt | None = None  # set at scan time, while the repo copy still exists
    schema_version: str = SCHEMA_VERSION

    @field_validator("file")
    @classmethod
    def _relative(cls, v: str) -> str:
        v = v.replace("\\", "/")
        if v.startswith("/") or (len(v) > 1 and v[1] == ":") or ".." in v.split("/"):
            raise ValueError("file must be repo-relative")
        return v

    @property
    def detection_sources(self) -> list[str]:
        return sorted({e.source for e in self.evidence})
