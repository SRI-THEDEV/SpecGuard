"""Storage layer supporting Supabase PostgreSQL (REST API) with automatic SQLite fallback."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

DEFAULT_SQLITE_PATH = Path(__file__).resolve().parent.parent / "specguard_local.db"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _supabase_config() -> tuple[str, str] | None:
    url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
    key = os.getenv("SUPABASE_KEY", "").strip()
    if url and key:
        return (url, key)
    return None


def _sqlite_path() -> Path:
    configured = os.getenv("SQLITE_DB_PATH", "").strip()
    if configured:
        return Path(configured)
    return DEFAULT_SQLITE_PATH


def get_db_backend() -> str:
    return "supabase" if _supabase_config() else "sqlite"


def _sqlite_conn() -> sqlite3.Connection:
    db_path = _sqlite_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    """Ensure local SQLite tables exist when running in SQLite fallback mode."""
    if _supabase_config():
        return
    with _sqlite_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target_base_url TEXT NOT NULL,
                spec_source TEXT,
                openapi_version TEXT,
                read_only INTEGER NOT NULL DEFAULT 0,
                total_endpoints INTEGER NOT NULL DEFAULT 0,
                passed_count INTEGER NOT NULL DEFAULT 0,
                critical_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL DEFAULT 0,
                skipped_count INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'completed',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS endpoints (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                requires_auth INTEGER NOT NULL DEFAULT 0,
                operation_id TEXT,
                summary TEXT,
                path_params_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                endpoint_id TEXT,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                resolved_path TEXT,
                requires_auth INTEGER NOT NULL DEFAULT 0,
                vuln_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                context_a_status INTEGER,
                context_b_status INTEGER,
                context_c_status INTEGER,
                context_a_body_json TEXT,
                context_b_body_json TEXT,
                context_c_body_json TEXT,
                leaked_keys_json TEXT,
                diff_summary_json TEXT,
                ai_source TEXT,
                ai_explanation TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
                FOREIGN KEY (endpoint_id) REFERENCES endpoints(id) ON DELETE SET NULL
            );
            """
        )


def _supabase_headers(key: str) -> dict[str, str]:
    headers = {
        "apikey": key,
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }
    # New opaque Supabase keys (sb_secret_... / sb_publishable_...) are NOT JWTs
    # and must only be sent on the `apikey` header. Legacy JWT keys also use Bearer.
    if not key.startswith("sb_"):
        headers["Authorization"] = f"Bearer {key}"
    return headers


def _safe_json_loads(raw: Any, fallback: Any = None) -> Any:
    if raw is None:
        return fallback
    if not isinstance(raw, str):
        return raw
    try:
        return json.loads(raw)
    except ValueError:
        return fallback if fallback is not None else raw


def _serialize_finding_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "scan_id": row["scan_id"],
        "endpoint_id": row.get("endpoint_id"),
        "method": row["method"],
        "path": row["path"],
        "resolved_path": row.get("resolved_path") or row["path"],
        "requires_auth": bool(row.get("requires_auth", False)),
        "vuln_type": row["vuln_type"],
        "severity": row["severity"],
        "title": row["title"],
        "description": row.get("description") or "",
        "context_a_status": row.get("context_a_status"),
        "context_b_status": row.get("context_b_status"),
        "context_c_status": row.get("context_c_status"),
        "context_a_body": _safe_json_loads(
            row.get("context_a_body") if "context_a_body" in row else row.get("context_a_body_json")
        ),
        "context_b_body": _safe_json_loads(
            row.get("context_b_body") if "context_b_body" in row else row.get("context_b_body_json")
        ),
        "context_c_body": _safe_json_loads(
            row.get("context_c_body") if "context_c_body" in row else row.get("context_c_body_json")
        ),
        "leaked_keys": _safe_json_loads(
            row.get("leaked_keys") if "leaked_keys" in row else row.get("leaked_keys_json"),
            fallback=[],
        ),
        "diff_summary": _safe_json_loads(
            row.get("diff_summary") if "diff_summary" in row else row.get("diff_summary_json"),
            fallback={},
        ),
        "ai_source": row.get("ai_source"),
        "ai_explanation": row.get("ai_explanation"),
        "created_at": row.get("created_at"),
    }


def _serialize_endpoint_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "scan_id": row["scan_id"],
        "method": row["method"],
        "path": row["path"],
        "requires_auth": bool(row.get("requires_auth", False)),
        "operation_id": row.get("operation_id") or "",
        "summary": row.get("summary") or "",
        "path_params": _safe_json_loads(
            row.get("path_params") if "path_params" in row else row.get("path_params_json"),
            fallback=[],
        ),
        "created_at": row.get("created_at"),
    }


def _serialize_scan_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "target_base_url": row["target_base_url"],
        "spec_source": row.get("spec_source") or "",
        "openapi_version": row.get("openapi_version") or "",
        "read_only": bool(row.get("read_only", False)),
        "total_endpoints": int(row.get("total_endpoints", 0)),
        "passed_count": int(row.get("passed_count", 0)),
        "critical_count": int(row.get("critical_count", 0)),
        "high_count": int(row.get("high_count", 0)),
        "skipped_count": int(row.get("skipped_count", 0)),
        "status": row.get("status") or "completed",
        "created_at": row.get("created_at"),
    }


def persist_scan_bundle(
    target_base_url: str,
    spec_source: str,
    openapi_version: str,
    read_only: bool,
    endpoints: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Persist scan metadata, endpoints, and findings to Supabase or local SQLite."""
    scan_id = str(uuid.uuid4())
    created_at = _now_iso()

    passed_count = sum(1 for f in findings if f.get("severity") == "PASS")
    critical_count = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high_count = sum(1 for f in findings if f.get("severity") == "HIGH")
    skipped_count = sum(1 for f in findings if f.get("severity") == "SKIPPED")

    scan_record = {
        "id": scan_id,
        "target_base_url": target_base_url,
        "spec_source": spec_source,
        "openapi_version": openapi_version,
        "read_only": read_only,
        "total_endpoints": len(endpoints),
        "passed_count": passed_count,
        "critical_count": critical_count,
        "high_count": high_count,
        "skipped_count": skipped_count,
        "status": "completed",
        "created_at": created_at,
    }

    ep_records: list[dict[str, Any]] = []
    ep_id_by_key: dict[tuple[str, str], str] = {}
    for ep in endpoints:
        ep_id = str(uuid.uuid4())
        key = (str(ep["method"]).upper(), str(ep["path"]))
        ep_id_by_key[key] = ep_id
        ep_records.append(
            {
                "id": ep_id,
                "scan_id": scan_id,
                "method": key[0],
                "path": key[1],
                "requires_auth": bool(ep.get("requires_auth", False)),
                "operation_id": ep.get("operation_id") or "",
                "summary": ep.get("summary") or "",
                "path_params": ep.get("path_params", []),
                "created_at": created_at,
            }
        )

    finding_records: list[dict[str, Any]] = []
    for f in findings:
        key = (str(f["method"]).upper(), str(f["path"]))
        finding_records.append(
            {
                "id": str(uuid.uuid4()),
                "scan_id": scan_id,
                "endpoint_id": ep_id_by_key.get(key),
                "method": key[0],
                "path": key[1],
                "resolved_path": f.get("resolved_path") or key[1],
                "requires_auth": bool(f.get("requires_auth", False)),
                "vuln_type": f["vuln_type"],
                "severity": f["severity"],
                "title": f["title"],
                "description": f.get("description") or "",
                "context_a_status": f.get("context_a_status"),
                "context_b_status": f.get("context_b_status"),
                "context_c_status": f.get("context_c_status"),
                "context_a_body": f.get("context_a_body"),
                "context_b_body": f.get("context_b_body"),
                "context_c_body": f.get("context_c_body"),
                "leaked_keys": f.get("leaked_keys", []),
                "diff_summary": f.get("diff_summary", {}),
                "ai_source": None,
                "ai_explanation": None,
                "created_at": created_at,
            }
        )

    sb = _supabase_config()
    if sb:
        url, key = sb
        headers = _supabase_headers(key)
        with httpx.Client(timeout=15.0) as client:
            client.post(f"{url}/rest/v1/scans", headers=headers, json=scan_record).raise_for_status()
            if ep_records:
                client.post(f"{url}/rest/v1/endpoints", headers=headers, json=ep_records).raise_for_status()
            if finding_records:
                client.post(f"{url}/rest/v1/findings", headers=headers, json=finding_records).raise_for_status()
    else:
        init_db()
        with _sqlite_conn() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, target_base_url, spec_source, openapi_version, read_only,
                    total_endpoints, passed_count, critical_count, high_count,
                    skipped_count, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_record["id"],
                    scan_record["target_base_url"],
                    scan_record["spec_source"],
                    scan_record["openapi_version"],
                    int(scan_record["read_only"]),
                    scan_record["total_endpoints"],
                    scan_record["passed_count"],
                    scan_record["critical_count"],
                    scan_record["high_count"],
                    scan_record["skipped_count"],
                    scan_record["status"],
                    scan_record["created_at"],
                ),
            )
            for ep in ep_records:
                conn.execute(
                    """
                    INSERT INTO endpoints (
                        id, scan_id, method, path, requires_auth,
                        operation_id, summary, path_params_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ep["id"],
                        ep["scan_id"],
                        ep["method"],
                        ep["path"],
                        int(ep["requires_auth"]),
                        ep["operation_id"],
                        ep["summary"],
                        json.dumps(ep["path_params"]),
                        ep["created_at"],
                    ),
                )
            for fr in finding_records:
                conn.execute(
                    """
                    INSERT INTO findings (
                        id, scan_id, endpoint_id, method, path, resolved_path,
                        requires_auth, vuln_type, severity, title, description,
                        context_a_status, context_b_status, context_c_status,
                        context_a_body_json, context_b_body_json, context_c_body_json,
                        leaked_keys_json, diff_summary_json, ai_source, ai_explanation, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fr["id"],
                        fr["scan_id"],
                        fr["endpoint_id"],
                        fr["method"],
                        fr["path"],
                        fr["resolved_path"],
                        int(fr["requires_auth"]),
                        fr["vuln_type"],
                        fr["severity"],
                        fr["title"],
                        fr["description"],
                        fr["context_a_status"],
                        fr["context_b_status"],
                        fr["context_c_status"],
                        json.dumps(fr["context_a_body"]),
                        json.dumps(fr["context_b_body"]),
                        json.dumps(fr["context_c_body"]),
                        json.dumps(fr["leaked_keys"]),
                        json.dumps(fr["diff_summary"]),
                        fr["ai_source"],
                        fr["ai_explanation"],
                        fr["created_at"],
                    ),
                )

    return {
        "scan": scan_record,
        "endpoints": ep_records,
        "findings": finding_records,
        "storage_backend": get_db_backend(),
    }


def list_scans(limit: int = 50) -> list[dict[str, Any]]:
    """Return past scans ordered newest first."""
    sb = _supabase_config()
    if sb:
        url, key = sb
        with httpx.Client(timeout=15.0) as client:
            resp = client.get(
                f"{url}/rest/v1/scans",
                headers=_supabase_headers(key),
                params={"select": "*", "order": "created_at.desc", "limit": str(limit)},
            )
            resp.raise_for_status()
            return [_serialize_scan_row(row) for row in resp.json()]

    init_db()
    with _sqlite_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [_serialize_scan_row(dict(row)) for row in rows]


def get_scan_detail(scan_id: str) -> dict[str, Any] | None:
    """Return a single scan along with its endpoints and findings."""
    sb = _supabase_config()
    if sb:
        url, key = sb
        headers = _supabase_headers(key)
        with httpx.Client(timeout=15.0) as client:
            s_resp = client.get(
                f"{url}/rest/v1/scans",
                headers=headers,
                params={"id": f"eq.{scan_id}", "select": "*"},
            )
            s_resp.raise_for_status()
            scans = s_resp.json()
            if not scans:
                return None

            ep_resp = client.get(
                f"{url}/rest/v1/endpoints",
                headers=headers,
                params={"scan_id": f"eq.{scan_id}", "select": "*"},
            )
            ep_resp.raise_for_status()

            f_resp = client.get(
                f"{url}/rest/v1/findings",
                headers=headers,
                params={"scan_id": f"eq.{scan_id}", "select": "*"},
            )
            f_resp.raise_for_status()

            return {
                "scan": _serialize_scan_row(scans[0]),
                "endpoints": [_serialize_endpoint_row(r) for r in ep_resp.json()],
                "findings": [_serialize_finding_row(r) for r in f_resp.json()],
                "storage_backend": "supabase",
            }

    init_db()
    with _sqlite_conn() as conn:
        scan_row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan_row:
            return None
        ep_rows = conn.execute("SELECT * FROM endpoints WHERE scan_id = ?", (scan_id,)).fetchall()
        finding_rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
        return {
            "scan": _serialize_scan_row(dict(scan_row)),
            "endpoints": [_serialize_endpoint_row(dict(r)) for r in ep_rows],
            "findings": [_serialize_finding_row(dict(r)) for r in finding_rows],
            "storage_backend": "sqlite",
        }


def get_finding(finding_id: str) -> dict[str, Any] | None:
    """Fetch a single finding by ID."""
    sb = _supabase_config()
    if sb:
        url, key = sb
        with httpx.Client(timeout=15.0) as client:
            resp = client.get(
                f"{url}/rest/v1/findings",
                headers=_supabase_headers(key),
                params={"id": f"eq.{finding_id}", "select": "*"},
            )
            resp.raise_for_status()
            rows = resp.json()
            return _serialize_finding_row(rows[0]) if rows else None

    init_db()
    with _sqlite_conn() as conn:
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return _serialize_finding_row(dict(row)) if row else None


def update_finding_explanation(finding_id: str, source: str, explanation: str) -> None:
    """Persist AI remediation output on the finding record."""
    sb = _supabase_config()
    if sb:
        url, key = sb
        with httpx.Client(timeout=15.0) as client:
            resp = client.patch(
                f"{url}/rest/v1/findings",
                headers=_supabase_headers(key),
                params={"id": f"eq.{finding_id}"},
                json={"ai_source": source, "ai_explanation": explanation},
            )
            resp.raise_for_status()
        return

    init_db()
    with _sqlite_conn() as conn:
        conn.execute(
            "UPDATE findings SET ai_source = ?, ai_explanation = ? WHERE id = ?",
            (source, explanation, finding_id),
        )
