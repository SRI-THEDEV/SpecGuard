"""Differential response comparator that classifies MISSING_AUTH, BOLA_IDOR, and PASS."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from app.fuzzer import DESTRUCTIVE_METHODS, EndpointFuzzResult

PUBLIC_CONTROL_PATTERNS = (
    re.compile(r"^/public(/|$)", re.IGNORECASE),
    re.compile(r"^/(health|healthz|live|livez|ready|readyz|ping|status|version)(/|$)", re.IGNORECASE),
    re.compile(r"^/(docs|redoc|openapi\.json)(/|$)", re.IGNORECASE),
)

SENSITIVE_PATH_PATTERNS = (
    re.compile(r"/(admin|internal|users|accounts|expenses|orders|invoices|billing|profile|settings|secrets|audit)(/|$)", re.IGNORECASE),
)

SENSITIVE_KEY_NAMES = {
    "email",
    "phone",
    "mobile",
    "ssn",
    "password",
    "password_hash",
    "token",
    "secret",
    "api_key",
    "address",
    "role",
    "roles",
    "permissions",
    "owner_id",
    "user_id",
    "amount",
    "salary",
    "balance",
    "card",
    "credit_card",
    "receipt_note",
    "users",
}

IDENTITY_KEY_NAMES = {
    "id",
    "user_id",
    "owner_id",
    "expense_id",
    "account_id",
    "email",
    "username",
    "uuid",
}


@dataclass
class ComparisonFinding:
    """Normalized security evaluation for a single endpoint."""

    method: str
    path: str
    resolved_path: str
    requires_auth: bool
    vuln_type: str  # "MISSING_AUTH" | "BOLA_IDOR" | "PASS" | "SKIPPED" | "ERROR"
    severity: str  # "CRITICAL" | "HIGH" | "PASS" | "SKIPPED" | "INFO"
    title: str
    description: str
    context_a_status: int | None
    context_b_status: int | None
    context_c_status: int | None
    context_a_body: Any = None
    context_b_body: Any = None
    context_c_body: Any = None
    leaked_keys: list[str] = field(default_factory=list)
    diff_summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_success(status_code: int | None) -> bool:
    return status_code is not None and 200 <= status_code < 300


def _is_rejected(status_code: int | None) -> bool:
    return status_code in (401, 403, 404)


def extract_json_keys(payload: Any, prefix: str = "", max_depth: int = 3) -> list[str]:
    """Extract flattened JSON key paths (keys only, never values) for privacy-safe reporting."""
    keys: set[str] = set()
    if max_depth <= 0:
        return []

    if isinstance(payload, dict):
        for key, value in payload.items():
            full_key = f"{prefix}.{key}" if prefix else str(key)
            keys.add(str(key))
            if prefix:
                keys.add(full_key)
            if isinstance(value, (dict, list)):
                keys.update(extract_json_keys(value, prefix=full_key, max_depth=max_depth - 1))
    elif isinstance(payload, list):
        for item in payload[:5]:
            if isinstance(item, (dict, list)):
                keys.update(extract_json_keys(item, prefix=prefix, max_depth=max_depth - 1))

    return sorted(keys)


def _leaf_key(key: str) -> str:
    return key.rsplit(".", 1)[-1].lower()


def _is_public_control_path(path: str) -> bool:
    return any(pattern.search(path) for pattern in PUBLIC_CONTROL_PATTERNS)


def _is_sensitive_path(path: str) -> bool:
    return any(pattern.search(path) for pattern in SENSITIVE_PATH_PATTERNS)


def _has_sensitive_keys(keys: list[str]) -> bool:
    return any(_leaf_key(k) in SENSITIVE_KEY_NAMES for k in keys)


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(value)


def _matching_scalar_keys(body_a: Any, body_b: Any) -> tuple[list[str], list[str], bool]:
    """Compare top-level dict values between Context A and Context B.

    Returns (matched_keys, differing_keys, identity_matched).
    """
    if not isinstance(body_a, dict) or not isinstance(body_b, dict):
        return ([], [], _canonical_json(body_a) == _canonical_json(body_b) and body_a is not None)

    matched: list[str] = []
    differing: list[str] = []
    identity_matched = False

    shared_keys = set(body_a.keys()) & set(body_b.keys())
    for key in sorted(shared_keys):
        if _canonical_json(body_a[key]) == _canonical_json(body_b[key]):
            matched.append(str(key))
            if str(key).lower() in IDENTITY_KEY_NAMES:
                identity_matched = True
        else:
            differing.append(str(key))

    return (matched, differing, identity_matched)


def _payload_contains_sample_id(payload: Any, sample_id: str | None) -> bool:
    if not sample_id or payload is None:
        return False
    target = str(sample_id)
    if isinstance(payload, dict):
        return any(
            str(v) == target or _payload_contains_sample_id(v, target)
            for v in payload.values()
        )
    if isinstance(payload, list):
        return any(_payload_contains_sample_id(item, target) for item in payload[:10])
    return False


def compare_result(result: EndpointFuzzResult) -> ComparisonFinding:
    """Evaluate a single EndpointFuzzResult and classify its security status."""
    ep = result.endpoint
    method = ep.method.upper()

    if result.skipped:
        return ComparisonFinding(
            method=method,
            path=ep.path,
            resolved_path=result.resolved_path,
            requires_auth=ep.requires_auth,
            vuln_type="SKIPPED",
            severity="SKIPPED",
            title=f"{method} {ep.path} skipped",
            description=result.skip_reason or "Skipped by scan configuration.",
            context_a_status=None,
            context_b_status=None,
            context_c_status=None,
        )

    ctx_a = result.context_a
    ctx_b = result.context_b
    ctx_c = result.context_c

    status_a = ctx_a.status_code if ctx_a else None
    status_b = ctx_b.status_code if ctx_b else None
    status_c = ctx_c.status_code if ctx_c else None

    body_a = ctx_a.body if ctx_a else None
    body_b = ctx_b.body if ctx_b else None
    body_c = ctx_c.body if ctx_c else None

    if status_a is None and status_b is None and status_c is None:
        err = (ctx_a.error if ctx_a else None) or (ctx_c.error if ctx_c else "Network error")
        return ComparisonFinding(
            method=method,
            path=ep.path,
            resolved_path=result.resolved_path,
            requires_auth=ep.requires_auth,
            vuln_type="ERROR",
            severity="INFO",
            title=f"{method} {ep.path} unreachable",
            description=f"Unable to reach target endpoint: {err}",
            context_a_status=status_a,
            context_b_status=status_b,
            context_c_status=status_c,
        )

    keys_c = extract_json_keys(body_c) if _is_success(status_c) else []
    keys_b = extract_json_keys(body_b) if _is_success(status_b) else []
    public_control = _is_public_control_path(ep.path)

    # 1. Missing Authentication Check (Context C returns 2xx)
    if _is_success(status_c):
        spec_requires_auth = ep.requires_auth
        heuristic_missing_auth = (
            not public_control
            and (_is_sensitive_path(ep.path) or _has_sensitive_keys(keys_c))
        )
        if spec_requires_auth or heuristic_missing_auth:
            reason = (
                "OpenAPI declares authentication is required, but an unauthenticated request succeeded."
                if spec_requires_auth
                else "Endpoint lacks an OpenAPI security requirement yet exposes a sensitive route/data without authentication."
            )
            return ComparisonFinding(
                method=method,
                path=ep.path,
                resolved_path=result.resolved_path,
                requires_auth=ep.requires_auth,
                vuln_type="MISSING_AUTH",
                severity="CRITICAL",
                title=f"Missing authentication on {method} {ep.path}",
                description=(
                    f"{reason} Context C (no Authorization header) returned HTTP {status_c} "
                    f"and exposed keys: {', '.join(keys_c[:10]) if keys_c else 'none'}."
                ),
                context_a_status=status_a,
                context_b_status=status_b,
                context_c_status=status_c,
                context_a_body=body_a,
                context_b_body=body_b,
                context_c_body=body_c,
                leaked_keys=keys_c,
                diff_summary={
                    "comparison_context": "C",
                    "matched_keys": keys_c,
                    "identity_matched": False,
                    "detected_via": "openapi_security" if spec_requires_auth else "sensitive_route_heuristic",
                    "execution_order": result.execution_order,
                },
            )

        # Legitimate public route (e.g., GET /public/health)
        return ComparisonFinding(
            method=method,
            path=ep.path,
            resolved_path=result.resolved_path,
            requires_auth=ep.requires_auth,
            vuln_type="PASS",
            severity="PASS",
            title=f"Public control endpoint {method} {ep.path} verified",
            description=(
                f"Public non-sensitive route returned HTTP {status_c} as expected "
                "with no authentication required."
            ),
            context_a_status=status_a,
            context_b_status=status_b,
            context_c_status=status_c,
            context_a_body=body_a,
            context_b_body=body_b,
            context_c_body=body_c,
            diff_summary={
                "comparison_context": "C",
                "public_control": True,
                "execution_order": result.execution_order,
            },
        )

    # 2. BOLA / IDOR Check (Context B succeeds against User A's resource)
    if _is_success(status_b):
        is_destructive = method in DESTRUCTIVE_METHODS
        contains_sample_id = _payload_contains_sample_id(body_b, result.sample_id_used)

        if is_destructive:
            # Because destructive requests run C -> B -> A, Context B succeeding with 2xx
            # means User B mutated/deleted User A's resource (even if A later got 404).
            return ComparisonFinding(
                method=method,
                path=ep.path,
                resolved_path=result.resolved_path,
                requires_auth=ep.requires_auth,
                vuln_type="BOLA_IDOR",
                severity="CRITICAL",
                title=f"Cross-user {method} BOLA/IDOR on {ep.path}",
                description=(
                    f"User B executed {method} {result.resolved_path} (User A's resource) "
                    f"and received HTTP {status_b}. Context A baseline status was HTTP {status_a}. "
                    "Ownership verification is missing on a destructive endpoint."
                ),
                context_a_status=status_a,
                context_b_status=status_b,
                context_c_status=status_c,
                context_a_body=body_a,
                context_b_body=body_b,
                context_c_body=body_c,
                leaked_keys=keys_b,
                diff_summary={
                    "comparison_context": "B",
                    "destructive": True,
                    "sample_id_matched": contains_sample_id,
                    "deleted_before_baseline": status_a == 404,
                    "execution_order": result.execution_order,
                },
            )

        # Non-destructive (GET) cross-user comparison against User A baseline
        if _is_success(status_a):
            matched_keys, differing_keys, identity_matched = _matching_scalar_keys(body_a, body_b)
            exact_match = _canonical_json(body_a) == _canonical_json(body_b) and body_a is not None
            overlap_ratio = (
                len(matched_keys) / max(len(matched_keys) + len(differing_keys), 1)
                if (matched_keys or differing_keys)
                else 0.0
            )

            # Distinct user-scoped payloads (e.g., GET /profile/me returning Alice vs Bob)
            # have different identity values and are NOT flagged.
            if exact_match or identity_matched or contains_sample_id or overlap_ratio >= 0.7:
                return ComparisonFinding(
                    method=method,
                    path=ep.path,
                    resolved_path=result.resolved_path,
                    requires_auth=ep.requires_auth,
                    vuln_type="BOLA_IDOR",
                    severity="HIGH",
                    title=f"Cross-user read BOLA/IDOR on {method} {ep.path}",
                    description=(
                        f"User B requested {result.resolved_path} (User A's resource) and received "
                        f"HTTP {status_b} matching User A's baseline data "
                        f"(matched keys: {', '.join(matched_keys[:10]) if matched_keys else 'exact payload'})."
                    ),
                    context_a_status=status_a,
                    context_b_status=status_b,
                    context_c_status=status_c,
                    context_a_body=body_a,
                    context_b_body=body_b,
                    context_c_body=body_c,
                    leaked_keys=keys_b,
                    diff_summary={
                        "comparison_context": "B",
                        "exact_match": exact_match,
                        "identity_matched": identity_matched,
                        "sample_id_matched": contains_sample_id,
                        "matched_keys": matched_keys,
                        "differing_keys": differing_keys,
                        "overlap_ratio": round(overlap_ratio, 2),
                        "execution_order": result.execution_order,
                    },
                )

            return ComparisonFinding(
                method=method,
                path=ep.path,
                resolved_path=result.resolved_path,
                requires_auth=ep.requires_auth,
                vuln_type="PASS",
                severity="PASS",
                title=f"Properly isolated {method} {ep.path}",
                description=(
                    f"Unauthenticated request rejected (HTTP {status_c}). "
                    f"User B received HTTP {status_b} with distinct user-scoped data "
                    f"(differing keys: {', '.join(differing_keys[:8])})."
                ),
                context_a_status=status_a,
                context_b_status=status_b,
                context_c_status=status_c,
                context_a_body=body_a,
                context_b_body=body_b,
                context_c_body=body_c,
                diff_summary={
                    "comparison_context": "B",
                    "exact_match": False,
                    "identity_matched": False,
                    "matched_keys": matched_keys,
                    "differing_keys": differing_keys,
                    "overlap_ratio": round(overlap_ratio, 2),
                    "execution_order": result.execution_order,
                },
            )

    # 3. Context B properly rejected (401 / 403 / 404)
    if _is_rejected(status_b):
        return ComparisonFinding(
            method=method,
            path=ep.path,
            resolved_path=result.resolved_path,
            requires_auth=ep.requires_auth,
            vuln_type="PASS",
            severity="PASS",
            title=f"Access control enforced on {method} {ep.path}",
            description=(
                f"Context B (User B) was properly rejected with HTTP {status_b}, "
                f"and Context C (unauthenticated) returned HTTP {status_c}."
            ),
            context_a_status=status_a,
            context_b_status=status_b,
            context_c_status=status_c,
            context_a_body=body_a,
            context_b_body=body_b,
            context_c_body=body_c,
            diff_summary={
                "comparison_context": "B",
                "rejected": True,
                "execution_order": result.execution_order,
            },
        )

    return ComparisonFinding(
        method=method,
        path=ep.path,
        resolved_path=result.resolved_path,
        requires_auth=ep.requires_auth,
        vuln_type="PASS",
        severity="PASS",
        title=f"No auth bypass observed on {method} {ep.path}",
        description=(
            f"Statuses: Context A={status_a}, Context B={status_b}, Context C={status_c}."
        ),
        context_a_status=status_a,
        context_b_status=status_b,
        context_c_status=status_c,
        context_a_body=body_a,
        context_b_body=body_b,
        context_c_body=body_c,
        diff_summary={"execution_order": result.execution_order},
    )


def compare_all(results: list[EndpointFuzzResult]) -> list[ComparisonFinding]:
    """Compare every fuzz result in a scan."""
    return [compare_result(r) for r in results]
