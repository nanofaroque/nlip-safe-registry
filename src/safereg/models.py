"""Tool manifest (MCP-compatible shape) and scan report models."""

from __future__ import annotations

import hashlib
import json
from enum import Enum
from typing import Any, Literal
from urllib.parse import urlparse

from jsonschema import Draft202012Validator, SchemaError
from pydantic import BaseModel, Field, field_validator, model_validator


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class Verdict(str, Enum):
    safe = "safe"
    suspicious = "suspicious"
    malicious = "malicious"


class ToolStatus(str, Enum):
    verified = "verified"          # passed all checks, publicly discoverable + invocable
    under_review = "under_review"  # medium-risk findings; hidden until an admin approves
    quarantined = "quarantined"    # XPIA detected; blocked until the publisher republishes clean
    rejected = "rejected"          # failed the publish-time scan
    unreachable = "unreachable"    # endpoint failed during monitoring (kept hidden)


class ToolExample(BaseModel):
    """A publisher-declared sample call. The monitor replays these and scans the outputs."""
    description: str = ""
    input: dict[str, Any]


class ToolManifest(BaseModel):
    """MCP tool definition + where/how to reach it.

    ``name``/``description``/``inputSchema``/``outputSchema``/``annotations``
    mirror the MCP ``Tool`` object so existing MCP tool definitions can be
    published as-is.
    """
    name: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_\-]{1,63}$")
    title: str | None = Field(default=None, max_length=200)
    version: str = Field(default="1.0.0", max_length=32)
    description: str = Field(min_length=1, max_length=4000)
    endpoint: str
    transport: Literal["nlip", "mcp"] = "nlip"
    inputSchema: dict[str, Any]
    outputSchema: dict[str, Any] | None = None
    annotations: dict[str, Any] | None = None
    tags: list[str] = Field(default_factory=list, max_length=20)
    examples: list[ToolExample] = Field(default_factory=list, max_length=10)

    @field_validator("endpoint")
    @classmethod
    def _endpoint_is_http(cls, v: str) -> str:
        u = urlparse(v)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("endpoint must be an absolute http(s) URL")
        if u.username or u.password:
            raise ValueError("endpoint must not embed credentials")
        if u.port == 0:
            raise ValueError("endpoint port must be between 1 and 65535")
        return v

    @field_validator("inputSchema", "outputSchema")
    @classmethod
    def _valid_json_schema(cls, v: dict | None) -> dict | None:
        if v is None:
            return v
        try:
            Draft202012Validator.check_schema(v)
        except SchemaError as e:
            raise ValueError(f"invalid JSON Schema: {e.message}") from e
        return v

    @model_validator(mode="after")
    def _examples_match_schema(self) -> "ToolManifest":
        try:
            json.dumps(self.model_dump(), allow_nan=False)
        except (TypeError, ValueError) as e:
            raise ValueError("manifest values must be JSON serializable and finite") from e
        if self.inputSchema.get("type") not in (None, "object"):
            raise ValueError("inputSchema must describe an object (MCP requirement)")
        validator = Draft202012Validator(self.inputSchema)
        for i, ex in enumerate(self.examples):
            errs = list(validator.iter_errors(ex.input))
            if errs:
                raise ValueError(f"examples[{i}].input does not match inputSchema: {errs[0].message}")
        return self

    def definition(self) -> dict[str, Any]:
        """The model-visible part of the tool (what an LLM would read)."""
        d = {"name": self.name, "description": self.description, "inputSchema": self.inputSchema}
        if self.title:
            d["title"] = self.title
        if self.outputSchema is not None:
            d["outputSchema"] = self.outputSchema
        if self.annotations is not None:
            d["annotations"] = self.annotations
        return d

    def definition_hash(self) -> str:
        return definition_hash(self.definition())


def definition_hash(defn: dict[str, Any]) -> str:
    keys = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
    canon = {k: defn.get(k) for k in keys}
    return hashlib.sha256(json.dumps(canon, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Finding(BaseModel):
    rule: str
    severity: Severity
    message: str
    location: str
    evidence: str = ""


class ScanReport(BaseModel):
    verdict: Verdict
    risk_score: int
    findings: list[Finding]
    source: str  # "publish" | "monitor" | "gateway" | "dry-run"

    @classmethod
    def from_findings(cls, findings: list[Finding], source: str) -> "ScanReport":
        weights = {"info": 0, "low": 5, "medium": 20, "high": 50, "critical": 100}
        score = min(100, sum(weights[f.severity.value] for f in findings))
        worst = max((f.severity.rank for f in findings), default=0)
        if worst >= Severity.high.rank:
            verdict = Verdict.malicious
        elif worst >= Severity.medium.rank:
            verdict = Verdict.suspicious
        else:
            verdict = Verdict.safe
        return cls(verdict=verdict, risk_score=score, findings=findings, source=source)


def status_for(verdict: Verdict) -> ToolStatus:
    return {
        Verdict.safe: ToolStatus.verified,
        Verdict.suspicious: ToolStatus.under_review,
        Verdict.malicious: ToolStatus.quarantined,
    }[verdict]
