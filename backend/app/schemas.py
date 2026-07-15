from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator


ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class RiskLevel(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class FindingSeverity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class CertificateSignals(BaseModel):
    """Certificate facts observed by the browser or another trusted local component."""

    model_config = ConfigDict(extra="forbid")

    present: bool | None = None
    valid: bool | None = None
    hostname_matches: bool | None = None
    self_signed: bool | None = None
    days_until_expiry: int | None = Field(default=None, ge=-36500, le=36500)
    issuer: str | None = Field(default=None, max_length=200)


class VisualMatchSignal(BaseModel):
    """Result from an optional, on-device visual comparison model."""

    model_config = ConfigDict(extra="forbid")

    brand: ShortText
    similarity: float = Field(ge=0, le=1)
    expected_domains: list[str] = Field(default_factory=list, max_length=20)
    processed_locally: bool = True

    @field_validator("expected_domains")
    @classmethod
    def normalize_expected_domains(cls, domains: list[str]) -> list[str]:
        return [domain.strip().lower().rstrip(".") for domain in domains if domain.strip()]


class PageSignals(BaseModel):
    """Privacy-preserving page facts extracted by the extension (never raw page HTML)."""

    model_config = ConfigDict(extra="forbid")

    login_form_count: int = Field(default=0, ge=0, le=100)
    password_field_count: int = Field(default=0, ge=0, le=100)
    form_actions: list[str] = Field(default_factory=list, max_length=50)
    hidden_element_count: int = Field(default=0, ge=0, le=100000)
    iframe_count: int = Field(default=0, ge=0, le=10000)
    external_script_count: int = Field(default=0, ge=0, le=10000)
    total_script_count: int = Field(default=0, ge=0, le=10000)
    suspicious_javascript: list[str] = Field(default_factory=list, max_length=50)
    visual_match: VisualMatchSignal | None = None

    @field_validator("form_actions")
    @classmethod
    def cap_form_action_length(cls, actions: list[str]) -> list[str]:
        if any(len(action) > 2048 for action in actions):
            raise ValueError("form actions must be at most 2048 characters")
        return actions

    @field_validator("suspicious_javascript")
    @classmethod
    def normalize_javascript_labels(cls, labels: list[str]) -> list[str]:
        normalized = []
        for label in labels:
            clean = " ".join(label.strip().lower().split())
            if clean and clean not in normalized:
                normalized.append(clean[:100])
        return normalized


class ObservationSignals(BaseModel):
    """Optional facts already available locally; the API never retrieves these itself."""

    model_config = ConfigDict(extra="forbid")

    domain_age_days: int | None = Field(default=None, ge=0, le=100000)
    redirect_chain: list[str] = Field(default_factory=list, max_length=20)
    certificate: CertificateSignals | None = None
    page: PageSignals | None = None

    @field_validator("redirect_chain")
    @classmethod
    def cap_redirect_length(cls, redirects: list[str]) -> list[str]:
        if any(len(item) > 2048 for item in redirects):
            raise ValueError("redirect URLs must be at most 2048 characters")
        return redirects


class AnalyzeUrlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    signals: ObservationSignals = Field(default_factory=ObservationSignals)


class AnalyzeDomainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(min_length=1, max_length=253)
    signals: ObservationSignals = Field(default_factory=ObservationSignals)


class TlsProbeRequest(BaseModel):
    """Explicit public-port-443 probe requested by the local extension."""

    model_config = ConfigDict(extra="forbid")

    hostname: str = Field(min_length=1, max_length=253)
    port: Literal[443] = 443
    timeout: float = Field(default=4.0, ge=0.25, le=10.0)


class TlsProbeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str
    resolved_ip: str
    port: Literal[443]
    valid: bool
    hostname_matches: bool
    is_self_signed: bool | None = None
    issuer: str | None = None
    subject: str | None = None
    valid_from: datetime | None = None
    valid_to: datetime | None = None
    protocol: str | None = None
    fingerprint_sha256: str | None = None
    source: str


class TargetSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["url", "domain"]
    hostname: str
    registrable_domain: str
    normalized_url: str | None = None
    query_redacted: bool = False
    fragment_redacted: bool = False


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    category: Literal["domain", "url", "redirect", "certificate", "page", "javascript", "visual"]
    title: str
    description: str
    severity: FindingSeverity
    points: int = Field(ge=0, le=100)


class DataHandling(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_network_requests_performed: bool = False
    raw_page_content_received: bool = False
    persisted: bool = False
    query_and_fragment_discarded: bool = True


class AnalysisResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    analyzed_at: datetime
    target: TargetSummary
    score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    summary: str
    findings: list[Finding]
    limitations: list[str]
    data_handling: DataHandling = Field(default_factory=DataHandling)


class ReportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analysis: AnalysisResponse
    title: str | None = Field(default=None, max_length=200)
    notes: str = Field(default="", max_length=10000)
    tags: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("title")
    @classmethod
    def clean_title(cls, title: str | None) -> str | None:
        if title is None:
            return None
        title = title.strip()
        return title or None

    @field_validator("tags")
    @classmethod
    def normalize_tags(cls, tags: list[str]) -> list[str]:
        normalized: list[str] = []
        for tag in tags:
            clean = " ".join(tag.strip().lower().split())[:40]
            if clean and clean not in normalized:
                normalized.append(clean)
        return normalized


class ReportSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    title: str
    target: str
    hostname: str
    risk_score: int
    risk_level: RiskLevel
    tags: list[str]
    created_at: datetime


class ReportDetail(ReportSummary):
    notes: str
    analysis: AnalysisResponse


class ReportList(BaseModel):
    items: list[ReportSummary]
    total: int
    limit: int
    offset: int


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str
    database: Literal["ok"]
    analysis_mode: Literal["offline-passive"] = "offline-passive"
