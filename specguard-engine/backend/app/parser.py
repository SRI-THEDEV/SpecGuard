"""OpenAPI 3.0 and 3.1 specification parser for SpecGuard."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx

SUPPORTED_HTTP_METHODS = ("get", "post", "put", "patch", "delete")


@dataclass
class PathParameter:
    """Represents a path parameter extracted from an OpenAPI operation."""

    name: str
    required: bool = True
    param_type: str = "string"
    nullable: bool = False
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ParsedEndpoint:
    """Normalized endpoint metadata derived from OpenAPI 3.0 or 3.1."""

    method: str
    path: str
    requires_auth: bool
    operation_id: str = ""
    summary: str = ""
    tags: list[str] = field(default_factory=list)
    path_params: list[PathParameter] = field(default_factory=list)
    query_params: list[dict[str, Any]] = field(default_factory=list)
    openapi_version: str = "3.0"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["path_params"] = [p.to_dict() for p in self.path_params]
        return data


def resolve_schema_ref(schema: dict[str, Any], spec: dict[str, Any]) -> dict[str, Any]:
    """Follow a local JSON pointer $ref inside the OpenAPI document."""
    ref = schema.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return schema

    node: Any = spec
    for part in ref[2:].split("/"):
        unescaped = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and unescaped in node:
            node = node[unescaped]
        else:
            return schema
    return node if isinstance(node, dict) else schema


def extract_type_and_nullability(schema: dict[str, Any] | None, spec: dict[str, Any]) -> tuple[str, bool]:
    """Normalize type and nullability across OpenAPI 3.0 and 3.1 schemas.

    Handles:
    - OpenAPI 3.0: `type: "string"`, `nullable: true`
    - OpenAPI 3.1: `anyOf: [{"type": "string"}, {"type": "null"}]`
    - OpenAPI 3.1: `type: ["string", "null"]`
    """
    if not schema or not isinstance(schema, dict):
        return ("string", False)

    resolved = resolve_schema_ref(schema, spec)
    nullable = bool(resolved.get("nullable", False))
    raw_type = resolved.get("type")

    # OpenAPI 3.1 type array, e.g. ["string", "null"]
    if isinstance(raw_type, list):
        non_null_types = [t for t in raw_type if isinstance(t, str) and t != "null"]
        if "null" in raw_type:
            nullable = True
        return (non_null_types[0] if non_null_types else "string", nullable)

    if isinstance(raw_type, str):
        return (raw_type, nullable)

    # OpenAPI 3.1 anyOf / oneOf with {"type": "null"}
    for combiner in ("anyOf", "oneOf"):
        variants = resolved.get(combiner)
        if isinstance(variants, list):
            detected_type: str | None = None
            for variant in variants:
                if not isinstance(variant, dict):
                    continue
                v_type, v_null = extract_type_and_nullability(variant, spec)
                raw_v_type = resolve_schema_ref(variant, spec).get("type")
                if raw_v_type == "null" or v_null:
                    nullable = True
                if raw_v_type != "null" and detected_type is None:
                    detected_type = v_type
            return (detected_type or "string", nullable)

    return ("string", nullable)


def _merge_parameters(
    path_level_params: list[dict[str, Any]],
    operation_params: list[dict[str, Any]],
    spec: dict[str, Any],
) -> list[dict[str, Any]]:
    """Merge path-level and operation-level parameters with operation taking precedence."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in [*path_level_params, *operation_params]:
        if not isinstance(raw, dict):
            continue
        param = resolve_schema_ref(raw, spec)
        name = param.get("name")
        location = param.get("in")
        if name and location:
            merged[(str(location), str(name))] = param
    return list(merged.values())


def parse_openapi_spec(spec: dict[str, Any]) -> list[ParsedEndpoint]:
    """Parse an OpenAPI 3.0 or 3.1 dict into a list of ParsedEndpoint objects."""
    if not isinstance(spec, dict) or "paths" not in spec:
        raise ValueError("Invalid OpenAPI specification: missing 'paths' object")

    openapi_version = str(spec.get("openapi", "3.0.0"))
    root_security = spec.get("security")
    paths = spec.get("paths", {})
    if not isinstance(paths, dict):
        raise ValueError("Invalid OpenAPI specification: 'paths' must be an object")

    endpoints: list[ParsedEndpoint] = []

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue

        path_level_params = path_item.get("parameters", [])
        if not isinstance(path_level_params, list):
            path_level_params = []

        for method in SUPPORTED_HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue

            # Operation-level security overrides root-level security.
            # An explicit empty list `security: []` means public/no auth required.
            if "security" in operation:
                op_security = operation.get("security")
                requires_auth = bool(op_security)
            else:
                requires_auth = bool(root_security)

            op_params = operation.get("parameters", [])
            if not isinstance(op_params, list):
                op_params = []

            merged_params = _merge_parameters(path_level_params, op_params, spec)
            path_params: list[PathParameter] = []
            query_params: list[dict[str, Any]] = []

            for param in merged_params:
                location = param.get("in")
                schema = param.get("schema", {})
                param_type, nullable = extract_type_and_nullability(schema, spec)

                if location == "path":
                    path_params.append(
                        PathParameter(
                            name=str(param.get("name")),
                            required=bool(param.get("required", True)),
                            param_type=param_type,
                            nullable=nullable,
                            description=str(param.get("description", "")),
                        )
                    )
                elif location == "query":
                    query_params.append(
                        {
                            "name": str(param.get("name")),
                            "required": bool(param.get("required", False)),
                            "param_type": param_type,
                            "nullable": nullable,
                        }
                    )

            endpoints.append(
                ParsedEndpoint(
                    method=method.upper(),
                    path=str(path),
                    requires_auth=requires_auth,
                    operation_id=str(operation.get("operationId", "")),
                    summary=str(operation.get("summary", "")),
                    tags=[str(t) for t in operation.get("tags", []) if isinstance(t, str)],
                    path_params=path_params,
                    query_params=query_params,
                    openapi_version=openapi_version,
                )
            )

    return endpoints


async def load_openapi_spec(
    source: str | dict[str, Any] | Path | None = None,
    base_url: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Load an OpenAPI JSON spec from dict, JSON string, file path, URL, or `{base_url}/openapi.json`."""
    if isinstance(source, dict):
        return source

    if isinstance(source, Path):
        return json.loads(source.read_text(encoding="utf-8"))

    if isinstance(source, str):
        stripped = source.strip()
        if stripped.startswith("{"):
            return json.loads(stripped)
        if stripped.startswith(("http://", "https://")):
            async with httpx.AsyncClient(timeout=15.0, transport=transport) as client:
                resp = await client.get(stripped)
                resp.raise_for_status()
                return resp.json()
        file_path = Path(stripped)
        if file_path.exists():
            return json.loads(file_path.read_text(encoding="utf-8"))
        raise FileNotFoundError(f"OpenAPI spec file not found: {source}")

    if base_url:
        spec_url = f"{base_url.rstrip('/')}/openapi.json"
        async with httpx.AsyncClient(timeout=15.0, transport=transport) as client:
            resp = await client.get(spec_url)
            resp.raise_for_status()
            return resp.json()

    raise ValueError("Provide an OpenAPI spec dict, file path, URL, or target base_url")
