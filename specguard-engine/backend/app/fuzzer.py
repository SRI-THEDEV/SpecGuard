"""Differential authorization fuzzer executing Context A, B, and C requests."""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx

from app.parser import ParsedEndpoint

PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")
DESTRUCTIVE_METHODS = {"DELETE", "PUT", "PATCH"}


@dataclass
class ContextResponse:
    """Captured HTTP response for a single authorization context."""

    context: str  # "A" | "B" | "C"
    label: str
    status_code: int | None
    body: Any = None
    body_text: str = ""
    latency_ms: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EndpointFuzzResult:
    """Differential probe results across Contexts A, B, and C for one endpoint."""

    endpoint: ParsedEndpoint
    resolved_path: str
    skipped: bool = False
    skip_reason: str = ""
    sample_id_used: str | None = None
    context_a: ContextResponse | None = None
    context_b: ContextResponse | None = None
    context_c: ContextResponse | None = None
    execution_order: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint.to_dict(),
            "resolved_path": self.resolved_path,
            "skipped": self.skipped,
            "skip_reason": self.skip_reason,
            "sample_id_used": self.sample_id_used,
            "context_a": self.context_a.to_dict() if self.context_a else None,
            "context_b": self.context_b.to_dict() if self.context_b else None,
            "context_c": self.context_c.to_dict() if self.context_c else None,
            "execution_order": list(self.execution_order),
        }


def normalize_sample_ids(sample_ids: str | list[str] | dict[str, str] | None) -> tuple[list[str], dict[str, str]]:
    """Normalize sample IDs input into (id_pool, named_param_map)."""
    if sample_ids is None:
        return ([], {})
    if isinstance(sample_ids, str):
        parts = [p.strip() for p in sample_ids.split(",") if p.strip()]
        return (parts, {})
    if isinstance(sample_ids, list):
        cleaned = [str(p).strip() for p in sample_ids if str(p).strip()]
        return (cleaned, {})
    if isinstance(sample_ids, dict):
        named = {str(k): str(v).strip() for k, v in sample_ids.items() if str(v).strip()}
        pool = list(named.values())
        return (pool, named)
    return ([], {})


def resolve_path(
    path_template: str,
    id_pool: list[str],
    named_map: dict[str, str],
    fallback_index: int = 0,
) -> tuple[str, str | None]:
    """Substitute `{param}` placeholders with User A sample resource IDs."""
    used_id: str | None = None

    def _replace(match: re.Match[str]) -> str:
        nonlocal used_id
        param_name = match.group(1)
        if param_name in named_map:
            value = named_map[param_name]
        elif id_pool:
            value = id_pool[fallback_index % len(id_pool)]
        else:
            value = "1"
        if used_id is None:
            used_id = value
        return value

    return PATH_PARAM_RE.sub(_replace, path_template), used_id


def _parse_response_body(response: httpx.Response) -> tuple[Any, str]:
    text = response.text or ""
    content_type = response.headers.get("content-type", "")
    if "application/json" in content_type.lower() or text.lstrip().startswith(("{", "[")):
        try:
            return response.json(), text[:4000]
        except ValueError:
            pass
    return text[:4000], text[:4000]


async def _send_context_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    context: str,
    label: str,
    token: str | None = None,
) -> ContextResponse:
    headers: dict[str, str] = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"

    started = time.perf_counter()
    try:
        response = await client.request(method=method, url=url, headers=headers)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        body, text = _parse_response_body(response)
        return ContextResponse(
            context=context,
            label=label,
            status_code=response.status_code,
            body=body,
            body_text=text,
            latency_ms=elapsed_ms,
        )
    except httpx.HTTPError as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return ContextResponse(
            context=context,
            label=label,
            status_code=None,
            body=None,
            body_text="",
            latency_ms=elapsed_ms,
            error=str(exc),
        )


async def fuzz_endpoints(
    endpoints: list[ParsedEndpoint],
    base_url: str,
    token_a: str,
    token_b: str,
    sample_ids: str | list[str] | dict[str, str] | None = None,
    read_only: bool = False,
    timeout_seconds: float = 15.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[EndpointFuzzResult]:
    """Run differential auth tests across Context A, B, and C for each endpoint.

    For destructive methods (e.g., DELETE), executes C -> B -> A so that an
    unauthorized cross-user delete isn't masked by Context A deleting the record first.
    """
    id_pool, named_map = normalize_sample_ids(sample_ids)
    normalized_base = base_url.rstrip("/")
    results: list[EndpointFuzzResult] = []
    destructive_idx = 0

    async with httpx.AsyncClient(timeout=timeout_seconds, transport=transport) as client:
        for endpoint in endpoints:
            method = endpoint.method.upper()
            is_destructive = method in DESTRUCTIVE_METHODS

            if read_only and method != "GET":
                resolved, used = resolve_path(endpoint.path, id_pool, named_map)
                results.append(
                    EndpointFuzzResult(
                        endpoint=endpoint,
                        resolved_path=resolved,
                        skipped=True,
                        skip_reason="Skipped due to read_only (GET-only) safety toggle",
                        sample_id_used=used,
                    )
                )
                continue

            # Assign a separate sample ID to destructive ops when multiple IDs are supplied.
            idx = 0
            if is_destructive and len(id_pool) > 1:
                idx = min(destructive_idx, len(id_pool) - 1)
                destructive_idx += 1

            resolved, used_id = resolve_path(endpoint.path, id_pool, named_map, fallback_index=idx)
            target_url = f"{normalized_base}{resolved}"

            context_specs = {
                "A": ("User A (Baseline)", token_a),
                "B": ("User B (Cross-User)", token_b),
                "C": ("Unauthenticated", None),
            }

            # Run C -> B -> A for destructive routes to preserve the resource for auth probes.
            order = ["C", "B", "A"] if is_destructive else ["A", "B", "C"]
            captured: dict[str, ContextResponse] = {}

            for ctx in order:
                label, token = context_specs[ctx]
                captured[ctx] = await _send_context_request(
                    client=client,
                    method=method,
                    url=target_url,
                    context=ctx,
                    label=label,
                    token=token,
                )

            results.append(
                EndpointFuzzResult(
                    endpoint=endpoint,
                    resolved_path=resolved,
                    sample_id_used=used_id,
                    context_a=captured["A"],
                    context_b=captured["B"],
                    context_c=captured["C"],
                    execution_order=order,
                )
            )

    return results
