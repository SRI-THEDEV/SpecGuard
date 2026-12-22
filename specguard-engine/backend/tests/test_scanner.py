"""Pytest suite for SpecGuard parser, AI fallback chain, fuzzer/comparator, and API."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = BACKEND_DIR.parent.parent
TARGET_DIR = WORKSPACE_ROOT / "vulnerable-target-api"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(TARGET_DIR) not in sys.path:
    sys.path.insert(0, str(TARGET_DIR))

import main as target_api  # noqa: E402
import seed_tokens  # noqa: E402
from app import ai_explainer, db  # noqa: E402
from app.comparator import compare_all  # noqa: E402
from app.fuzzer import fuzz_endpoints  # noqa: E402
from app.main import app as engine_app  # noqa: E402
from app.parser import parse_openapi_spec  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_target_store():
    target_api.reset_store()
    yield
    target_api.reset_store()


# ---------------------------------------------------------------------------
# 1. OpenAPI 3.0 & 3.1 Parser Tests
# ---------------------------------------------------------------------------

def test_parser_openapi_30_nullable_and_security_inheritance():
    spec_30 = {
        "openapi": "3.0.3",
        "info": {"title": "Test 3.0", "version": "1.0.0"},
        "security": [{"BearerAuth": []}],
        "paths": {
            "/items/{item_id}": {
                "parameters": [
                    {
                        "name": "item_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "nullable": True},
                    }
                ],
                "get": {
                    "operationId": "getItem",
                    "responses": {"200": {"description": "OK"}},
                },
                "delete": {
                    "operationId": "deleteItem",
                    "responses": {"200": {"description": "OK"}},
                },
            },
            "/public/ping": {
                "get": {
                    "operationId": "ping",
                    "security": [],
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    endpoints = parse_openapi_spec(spec_30)
    by_key = {(e.method, e.path): e for e in endpoints}

    assert len(endpoints) == 3
    get_item = by_key[("GET", "/items/{item_id}")]
    assert get_item.requires_auth is True
    assert get_item.openapi_version == "3.0.3"
    assert len(get_item.path_params) == 1
    assert get_item.path_params[0].name == "item_id"
    assert get_item.path_params[0].param_type == "string"
    assert get_item.path_params[0].nullable is True

    delete_item = by_key[("DELETE", "/items/{item_id}")]
    assert delete_item.requires_auth is True

    ping = by_key[("GET", "/public/ping")]
    assert ping.requires_auth is False


def test_parser_openapi_31_anyof_null_and_type_array():
    spec_31 = {
        "openapi": "3.1.0",
        "info": {"title": "Test 3.1", "version": "1.0.0"},
        "paths": {
            "/orders/{order_id}": {
                "get": {
                    "operationId": "getOrder",
                    "security": [{"HTTPBearer": []}],
                    "parameters": [
                        {
                            "name": "order_id",
                            "in": "path",
                            "required": True,
                            "schema": {
                                "anyOf": [{"type": "integer"}, {"type": "null"}]
                            },
                        },
                        {
                            "name": "filter",
                            "in": "query",
                            "required": False,
                            "schema": {"type": ["string", "null"]},
                        },
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }

    endpoints = parse_openapi_spec(spec_31)
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.openapi_version == "3.1.0"
    assert ep.requires_auth is True
    assert ep.path_params[0].param_type == "integer"
    assert ep.path_params[0].nullable is True
    assert ep.query_params[0]["param_type"] == "string"
    assert ep.query_params[0]["nullable"] is True


# ---------------------------------------------------------------------------
# 2. AI Explainer 3-Tier Fallback & Privacy Tests
# ---------------------------------------------------------------------------

SAMPLE_FINDING = {
    "vuln_type": "BOLA_IDOR",
    "severity": "HIGH",
    "method": "GET",
    "path": "/expenses/{expense_id}",
    "context_a_status": 200,
    "context_b_status": 200,
    "context_c_status": 401,
    "leaked_keys": ["id", "owner_id", "amount", "receipt_note"],
    "context_b_body": {"id": "exp-101", "receipt_note": "SUPER_SECRET_VALUE_DO_NOT_SEND"},
}


@pytest.mark.asyncio
async def test_ai_explainer_tier1_ollama_payload_and_privacy(monkeypatch):
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434")
    monkeypatch.setenv("OLLAMA_MODEL", "qwen3.5:4b")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    captured_json: dict[str, Any] = {}

    async def fake_post(self, url, json=None, params=None, **kwargs):
        captured_json["url"] = str(url)
        captured_json["body"] = json
        request = httpx.Request("POST", url)
        return httpx.Response(
            200,
            json={"message": {"content": "### Fix\nCheck `expense.owner_id == current_user.id`."}},
            request=request,
        )

    with patch.object(httpx.AsyncClient, "post", new=fake_post):
        result = await ai_explainer.explain_finding(SAMPLE_FINDING, prefer_local=True)

    assert result["source"] == "ollama:qwen3.5:4b"
    assert result["privacy_mode"] == "local_only"
    assert result["fallback_used"] is False
    assert captured_json["url"].endswith("/api/chat")
    assert captured_json["body"]["think"] is False
    assert captured_json["body"]["options"] == {"num_ctx": 4096}
    prompt_text = captured_json["body"]["messages"][0]["content"]
    assert "BOLA_IDOR" in prompt_text
    assert "receipt_note" in prompt_text
    assert "SUPER_SECRET_VALUE_DO_NOT_SEND" not in prompt_text


@pytest.mark.asyncio
async def test_ai_explainer_tier2_gemini_fallback(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-test-key")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434")

    async def fake_post(self, url, json=None, params=None, **kwargs):
        url_str = str(url)
        if "11434" in url_str:
            raise httpx.ConnectError("Ollama offline")
        request = httpx.Request("POST", url)
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [{"text": "### Gemini Fix\nVerify ownership before returning record."}]
                        }
                    }
                ]
            },
            request=request,
        )

    with patch.object(httpx.AsyncClient, "post", new=fake_post):
        result = await ai_explainer.explain_finding(SAMPLE_FINDING, prefer_local=True)

    assert result["source"] == "gemini"
    assert result["fallback_used"] is True
    assert "Gemini Fix" in result["explanation"]


@pytest.mark.asyncio
async def test_ai_explainer_tier3_template_fallback(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    async def fake_post(self, url, json=None, params=None, **kwargs):
        raise httpx.ConnectError("Ollama offline")

    with patch.object(httpx.AsyncClient, "post", new=fake_post):
        result = await ai_explainer.explain_finding(SAMPLE_FINDING, prefer_local=True)

    assert result["source"] == "template"
    assert result["fallback_used"] is True
    assert "owner_id" in result["explanation"]
    assert "FastAPI Fix" in result["explanation"]


# ---------------------------------------------------------------------------
# 3. End-to-End Differential Fuzzing Against vulnerable-target-api
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_full_differential_scan_catches_all_3_flaws_zero_false_positives():
    bundle = seed_tokens.get_seed_bundle()
    spec = target_api.app.openapi()
    endpoints = parse_openapi_spec(spec)
    transport = httpx.ASGITransport(app=target_api.app)

    fuzz_results = await fuzz_endpoints(
        endpoints=endpoints,
        base_url="http://target.test",
        token_a=bundle["token_a"],
        token_b=bundle["token_b"],
        sample_ids=bundle["sample_ids"],
        read_only=False,
        transport=transport,
    )
    findings = compare_all(fuzz_results)
    by_route = {(f.method, f.path): f for f in findings}

    assert len(findings) == 5

    # Control routes MUST NOT be flagged
    health = by_route[("GET", "/public/health")]
    assert health.severity == "PASS"
    assert health.vuln_type == "PASS"

    profile = by_route[("GET", "/profile/me")]
    assert profile.severity == "PASS"
    assert profile.vuln_type == "PASS"
    assert profile.context_a_status == 200
    assert profile.context_b_status == 200
    assert profile.context_c_status == 401

    # Intentional flaw 1: GET /expenses/{expense_id} BOLA/IDOR
    get_exp = by_route[("GET", "/expenses/{expense_id}")]
    assert get_exp.vuln_type == "BOLA_IDOR"
    assert get_exp.severity in ("HIGH", "CRITICAL")
    assert get_exp.context_a_status == 200
    assert get_exp.context_b_status == 200
    assert "owner_id" in get_exp.leaked_keys

    # Intentional flaw 2: DELETE /expenses/{expense_id} BOLA/IDOR
    del_exp = by_route[("DELETE", "/expenses/{expense_id}")]
    assert del_exp.vuln_type == "BOLA_IDOR"
    assert del_exp.severity == "CRITICAL"
    assert del_exp.context_b_status == 200
    assert del_exp.context_c_status == 401

    # Intentional flaw 3: GET /admin/users MISSING_AUTH
    admin_users = by_route[("GET", "/admin/users")]
    assert admin_users.vuln_type == "MISSING_AUTH"
    assert admin_users.severity == "CRITICAL"
    assert admin_users.context_c_status == 200
    assert "email" in admin_users.leaked_keys


@pytest.mark.asyncio
async def test_read_only_toggle_skips_delete():
    bundle = seed_tokens.get_seed_bundle()
    spec = target_api.app.openapi()
    endpoints = parse_openapi_spec(spec)
    transport = httpx.ASGITransport(app=target_api.app)

    fuzz_results = await fuzz_endpoints(
        endpoints=endpoints,
        base_url="http://target.test",
        token_a=bundle["token_a"],
        token_b=bundle["token_b"],
        sample_ids=bundle["sample_ids"],
        read_only=True,
        transport=transport,
    )
    findings = compare_all(fuzz_results)
    by_route = {(f.method, f.path): f for f in findings}

    assert by_route[("DELETE", "/expenses/{expense_id}")].severity == "SKIPPED"
    assert "exp-101" in target_api.EXPENSES
    assert by_route[("GET", "/expenses/{expense_id}")].vuln_type == "BOLA_IDOR"
    assert by_route[("GET", "/admin/users")].vuln_type == "MISSING_AUTH"


# ---------------------------------------------------------------------------
# 4. FastAPI Engine Endpoints & SQLite Fallback Test
# ---------------------------------------------------------------------------

def test_engine_api_sqlite_and_explain_route(monkeypatch):
    sqlite_file = BACKEND_DIR / ".pytest_temp_specguard.db"
    if sqlite_file.exists():
        sqlite_file.unlink()
    monkeypatch.setenv("SQLITE_DB_PATH", str(sqlite_file))
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    try:
        stored = db.persist_scan_bundle(
            target_base_url="http://127.0.0.1:8001",
            spec_source="uploaded_json",
            openapi_version="3.1.0",
            read_only=False,
            endpoints=[{"method": "GET", "path": "/admin/users", "requires_auth": False}],
            findings=[
                {
                    "method": "GET",
                    "path": "/admin/users",
                    "resolved_path": "/admin/users",
                    "requires_auth": False,
                    "vuln_type": "MISSING_AUTH",
                    "severity": "CRITICAL",
                    "title": "Missing auth",
                    "description": "Leaks users",
                    "context_a_status": 200,
                    "context_b_status": 200,
                    "context_c_status": 200,
                    "context_a_body": {"users": []},
                    "context_b_body": {"users": []},
                    "context_c_body": {"users": []},
                    "leaked_keys": ["users", "email"],
                    "diff_summary": {},
                }
            ],
        )
        assert stored["storage_backend"] == "sqlite"
        scan_id = stored["scan"]["id"]
        finding_id = stored["findings"][0]["id"]

        client = TestClient(engine_app)

        scans_resp = client.get("/api/scans")
        assert scans_resp.status_code == 200
        assert any(s["id"] == scan_id for s in scans_resp.json()["scans"])

        detail_resp = client.get(f"/api/scans/{scan_id}")
        assert detail_resp.status_code == 200
        assert len(detail_resp.json()["findings"]) == 1

        with patch("app.main.explain_finding", new=AsyncMock(return_value={
            "source": "template",
            "explanation": "Add Depends(get_current_user)",
            "privacy_mode": "local_template",
            "fallback_used": True,
        })):
            explain_resp = client.post(f"/api/findings/{finding_id}/explain", json={"prefer_local": True})
        assert explain_resp.status_code == 200
        assert explain_resp.json()["source"] == "template"
        assert db.get_finding(finding_id)["ai_source"] == "template"
    finally:
        if sqlite_file.exists():
            try:
                sqlite_file.unlink()
            except OSError:
                pass
