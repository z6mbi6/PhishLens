from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware

from . import __version__
from .analyzer import InvalidTarget, analyze, parse_domain, parse_url
from .database import ReportNotFound, ReportRepository
from .schemas import (
    AnalysisResponse,
    AnalyzeDomainRequest,
    AnalyzeUrlRequest,
    HealthResponse,
    ReportCreate,
    ReportDetail,
    ReportList,
    TlsProbeRequest,
    TlsProbeResponse,
)
from .tls_probe import TlsProbeError, TlsProbeTimeout, UnsafeTlsTarget, probe_tls


DEFAULT_DATABASE_PATH = Path(__file__).resolve().parents[1] / "data" / "phishlens.db"


def _repository(request: Request) -> ReportRepository:
    return request.app.state.reports


def create_app(database_path: str | Path | None = None) -> FastAPI:
    configured_path = database_path or os.getenv("PHISHLENS_DB_PATH", str(DEFAULT_DATABASE_PATH))
    reports = ReportRepository(configured_path)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        reports.initialize()
        yield

    application = FastAPI(
        title="PhishLens API",
        version=__version__,
        description=(
            "Offline-passive phishing triage endpoints plus a separate explicit TLS probe. "
            "Passive analysis never browses, resolves, or connects to submitted targets."
        ),
        lifespan=lifespan,
    )
    application.state.reports = reports

    cors_origins = [
        origin.strip()
        for origin in os.getenv("PHISHLENS_CORS_ORIGINS", "").split(",")
        if origin.strip()
    ]
    if cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type"],
        )

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    def health(repository: ReportRepository = Depends(_repository)) -> HealthResponse:
        repository.healthcheck()
        return HealthResponse(status="ok", version=__version__, database="ok")

    @application.get("/api/v1/health", response_model=HealthResponse, include_in_schema=False)
    def versioned_health(repository: ReportRepository = Depends(_repository)) -> HealthResponse:
        return health(repository)

    @application.post("/api/v1/analyze", response_model=AnalysisResponse, tags=["analysis"])
    def analyze_url(payload: AnalyzeUrlRequest) -> AnalysisResponse:
        try:
            parsed = parse_url(payload.url)
        except InvalidTarget as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return analyze(parsed, payload.signals)

    @application.post("/api/v1/analyze/domain", response_model=AnalysisResponse, tags=["analysis"])
    def analyze_domain(payload: AnalyzeDomainRequest) -> AnalysisResponse:
        try:
            parsed = parse_domain(payload.domain)
        except InvalidTarget as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return analyze(parsed, payload.signals)

    @application.post("/api/v1/network/tls", response_model=TlsProbeResponse, tags=["optional network"])
    def inspect_tls(payload: TlsProbeRequest) -> TlsProbeResponse:
        """Perform an explicit opt-in TLS handshake; never called by passive analysis."""

        try:
            result = probe_tls(payload.hostname, port=payload.port, timeout=payload.timeout)
        except UnsafeTlsTarget as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except TlsProbeTimeout as exc:
            raise HTTPException(status_code=504, detail="TLS probe timed out") from exc
        except TlsProbeError as exc:
            raise HTTPException(status_code=502, detail="TLS probe failed") from exc
        return TlsProbeResponse(
            hostname=result.hostname,
            resolved_ip=result.resolved_ip,
            port=443,
            valid=result.valid,
            hostname_matches=result.hostname_matches,
            is_self_signed=result.is_self_signed,
            issuer=result.issuer,
            subject=result.subject,
            valid_from=result.valid_from,
            valid_to=result.valid_to,
            protocol=result.protocol,
            fingerprint_sha256=result.fingerprint_sha256,
            source=result.source,
        )

    @application.post(
        "/api/v1/reports",
        response_model=ReportDetail,
        status_code=status.HTTP_201_CREATED,
        tags=["reports"],
    )
    def create_report(
        payload: ReportCreate,
        repository: ReportRepository = Depends(_repository),
    ) -> ReportDetail:
        # Persistence is deliberately explicit; analysis requests themselves are ephemeral.
        return repository.create(payload)

    @application.get("/api/v1/reports", response_model=ReportList, tags=["reports"])
    def list_reports(
        limit: int = Query(default=25, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        repository: ReportRepository = Depends(_repository),
    ) -> ReportList:
        items, total = repository.list(limit=limit, offset=offset)
        return ReportList(items=items, total=total, limit=limit, offset=offset)

    def get_existing_report(report_id: UUID, repository: ReportRepository = Depends(_repository)) -> ReportDetail:
        try:
            return repository.get(report_id)
        except ReportNotFound as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="report not found") from exc

    @application.get("/api/v1/reports/{report_id}", response_model=ReportDetail, tags=["reports"])
    def get_report(report: ReportDetail = Depends(get_existing_report)) -> ReportDetail:
        return report

    @application.get(
        "/api/v1/reports/{report_id}/export",
        response_class=Response,
        responses={200: {"content": {"application/json": {}}, "description": "Downloadable JSON report"}},
        tags=["reports"],
    )
    def export_report(report: ReportDetail = Depends(get_existing_report)) -> Response:
        body = json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False)
        filename = f"phishlens-report-{report.id}.json"
        return Response(
            content=body,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    return application


app = create_app()
