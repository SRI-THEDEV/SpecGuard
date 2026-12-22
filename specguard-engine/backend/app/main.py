"""FastAPI backend API for SpecGuard automated authorization testing engine."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from app import db  # noqa: E402
from app.ai_explainer import check_ai_health, explain_finding  # noqa: E402
from app.comparator import compare_all  # noqa: E402
from app.fuzzer import fuzz_endpoints  # noqa: E402
from app.parser import load_openapi_spec, parse_openapi_spec  # noqa: E402


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    yield


app = FastAPI(
    title="SpecGuard Engine API",
    version="0.1.0",
    description="Automated API security and authorization testing backend with local Ollama AI remediation.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    target_base_url: str = Field(..., description="Base URL of target API, e.g. http://localhost:8001")
    openapi_json: dict[str, Any] | str | None = Field(
        default=None,
        description="Optional uploaded OpenAPI JSON object or raw JSON string",
    )
    openapi_url: str | None = Field(
        default=None,
        description="Optional OpenAPI spec URL (defaults to {target_base_url}/openapi.json)",
    )
    token_a: str = Field(..., description="User A (baseline owner) JWT")
    token_b: str = Field(..., description="User B (cross-user attacker) JWT")
    sample_ids: str | list[str] | dict[str, str] | None = Field(
        default=None,
        description="Sample resource ID(s) owned by User A",
    )
    read_only: bool = Field(
        default=False,
        description="If true, only GET endpoints are scanned and destructive methods are skipped",
    )


class ExplainRequest(BaseModel):
    prefer_local: bool = Field(default=True, description="Try local Ollama first before fallback tiers")


@app.get("/api/health/ai")
async def health_ai() -> dict[str, Any]:
    health = await check_ai_health()
    health["storage_backend"] = db.get_db_backend()
    return health


@app.post("/api/scans")
async def create_scan(payload: ScanRequest) -> dict[str, Any]:
    target_base = payload.target_base_url.strip().rstrip("/")
    if not target_base.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="target_base_url must start with http:// or https://")

    spec_source = "uploaded_json" if payload.openapi_json else (payload.openapi_url or f"{target_base}/openapi.json")
    try:
        spec = await load_openapi_spec(
            source=payload.openapi_json or payload.openapi_url,
            base_url=target_base,
        )
        endpoints = parse_openapi_spec(spec)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to load or parse OpenAPI spec: {exc}") from exc

    fuzz_results = await fuzz_endpoints(
        endpoints=endpoints,
        base_url=target_base,
        token_a=payload.token_a,
        token_b=payload.token_b,
        sample_ids=payload.sample_ids,
        read_only=payload.read_only,
    )
    findings = [f.to_dict() for f in compare_all(fuzz_results)]
    endpoint_dicts = [ep.to_dict() for ep in endpoints]

    try:
        stored = db.persist_scan_bundle(
            target_base_url=target_base,
            spec_source=spec_source,
            openapi_version=str(spec.get("openapi", "3.0")),
            read_only=payload.read_only,
            endpoints=endpoint_dicts,
            findings=findings,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to persist scan results: {exc}") from exc

    return stored


@app.get("/api/scans")
async def get_scans() -> dict[str, Any]:
    return {
        "scans": db.list_scans(),
        "storage_backend": db.get_db_backend(),
    }


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str) -> dict[str, Any]:
    detail = db.get_scan_detail(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan not found")
    return detail


@app.post("/api/findings/{finding_id}/explain")
async def explain_finding_endpoint(finding_id: str, payload: ExplainRequest | None = None) -> dict[str, Any]:
    finding = db.get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    prefer_local = payload.prefer_local if payload is not None else True
    result = await explain_finding(finding, prefer_local=prefer_local)
    db.update_finding_explanation(finding_id, result["source"], result["explanation"])
    return {
        "finding_id": finding_id,
        **result,
    }
