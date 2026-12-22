"""Privacy-first 3-tier AI remediation engine (Ollama -> Gemini -> Template)."""

from __future__ import annotations

import os
from typing import Any

import httpx

DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"
DEFAULT_OLLAMA_MODEL = "qwen3.5:4b"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"


def get_ollama_config() -> tuple[str, str]:
    base_url = os.getenv("OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE_URL).strip().rstrip("/")
    model = os.getenv("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL).strip()
    return (base_url or DEFAULT_OLLAMA_BASE_URL, model or DEFAULT_OLLAMA_MODEL)


def _model_is_present(target_model: str, installed_names: list[str]) -> bool:
    normalized_target = target_model.lower()
    target_base = normalized_target.split(":", 1)[0]
    for name in installed_names:
        low = name.lower()
        if low == normalized_target:
            return True
        if ":" not in normalized_target and low.split(":", 1)[0] == target_base:
            return True
    return False


async def check_ai_health(timeout_seconds: float = 2.5) -> dict[str, Any]:
    """Check whether local Ollama is reachable and whether the configured model is pulled."""
    ollama_url, model = get_ollama_config()
    gemini_configured = bool(os.getenv("GEMINI_API_KEY", "").strip())

    try:
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            resp = await client.get(f"{ollama_url}/api/tags")
            resp.raise_for_status()
            data = resp.json()
            models = [m.get("name", "") for m in data.get("models", []) if isinstance(m, dict)]
            model_available = _model_is_present(model, models)
            return {
                "ollama_reachable": True,
                "ollama_base_url": ollama_url,
                "model": model,
                "model_available": model_available,
                "installed_models": models,
                "gemini_configured": gemini_configured,
                "ready": model_available,
                "active_tier": f"ollama:{model}" if model_available else ("gemini" if gemini_configured else "template"),
            }
    except Exception as exc:
        return {
            "ollama_reachable": False,
            "ollama_base_url": ollama_url,
            "model": model,
            "model_available": False,
            "installed_models": [],
            "gemini_configured": gemini_configured,
            "ready": False,
            "active_tier": "gemini" if gemini_configured else "template",
            "detail": str(exc),
        }


def build_privacy_safe_prompt(finding: dict[str, Any]) -> str:
    """Build a concise prompt containing only structural metadata (never tokens or PII values)."""
    vuln_type = finding.get("vuln_type", "UNKNOWN")
    severity = finding.get("severity", "UNKNOWN")
    method = finding.get("method", "GET")
    path = finding.get("path", "/")
    status_a = finding.get("context_a_status")
    status_b = finding.get("context_b_status")
    status_c = finding.get("context_c_status")
    leaked_keys = finding.get("leaked_keys") or []
    keys_str = ", ".join(str(k) for k in leaked_keys[:12]) if leaked_keys else "none"

    return (
        "You are a senior application security engineer. Write a concise remediation guide "
        "in Markdown with: (1) Root Cause (2 sentences max), (2) Fixed FastAPI Python code snippet, "
        "and (3) Regression test idea.\n\n"
        f"Vulnerability: {vuln_type} ({severity})\n"
        f"Endpoint: {method} {path}\n"
        f"Observed HTTP statuses: UserA={status_a}, UserB={status_b}, Unauthenticated={status_c}\n"
        f"Leaked JSON keys (values omitted for privacy): {keys_str}\n"
        "Keep it crisp, actionable, and specific to this endpoint."
    )


def _render_template_explanation(finding: dict[str, Any]) -> str:
    vuln_type = str(finding.get("vuln_type", "")).upper()
    method = str(finding.get("method", "GET")).upper()
    path = str(finding.get("path", "/"))
    leaked_keys = finding.get("leaked_keys") or []
    keys_line = ", ".join(f"`{k}`" for k in leaked_keys[:10]) if leaked_keys else "resource fields"

    if vuln_type == "MISSING_AUTH":
        return f"""### Root Cause
`{method} {path}` returned HTTP `{finding.get("context_c_status")}` without an `Authorization` header, exposing {keys_line}. The route is missing an authentication dependency and role check.

### FastAPI Fix
```python
from fastapi import Depends, HTTPException, status

@app.{method.lower()}("{path}")
def secured_handler(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    # Return authorized data only
```

### Express.js Equivalent
```js
app.{method.lower()}("{path}", requireAuth, requireRole("admin"), (req, res) => {{
  // Return authorized data only
}});
```

### Verification
Re-run SpecGuard and confirm Context C (unauthenticated) returns `401` and non-admin callers receive `403`."""

    if vuln_type == "BOLA_IDOR":
        action = "delete" if method == "DELETE" else "read"
        return f"""### Root Cause
`{method} {path}` validates the caller's JWT but omits an object-level ownership check. User B was able to {action} User A's resource (HTTP `{finding.get("context_b_status")}`), exposing {keys_line}.

### FastAPI Fix
```python
from fastapi import Depends, HTTPException, status

@app.{method.lower()}("{path}")
def handler(resource_id: str, current_user: dict = Depends(get_current_user)):
    resource = STORE.get(resource_id)
    if not resource:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    if resource["owner_id"] != current_user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
    # Proceed with authorized {action}
```

### Express.js Equivalent
```js
app.{method.lower()}("{path}", requireAuth, async (req, res) => {{
  const resource = await Resource.findById(req.params.id);
  if (!resource) return res.status(404).json({{ error: "Not found" }});
  if (resource.ownerId !== req.user.id) return res.status(403).json({{ error: "Forbidden" }});
  // Proceed with authorized {action}
}});
```

### Verification
Re-run SpecGuard and confirm Context B receives `403 Forbidden` (or `404 Not Found`) while Context A continues to succeed."""

    return f"""### Status: {vuln_type or "PASS"}
`{method} {path}` did not exhibit an authorization bypass in differential testing (A={finding.get("context_a_status")}, B={finding.get("context_b_status")}, C={finding.get("context_c_status")}).

### Recommended Maintenance
Keep an automated SpecGuard check in CI to guard against future authorization regressions."""


async def _call_ollama(prompt: str, timeout_seconds: float = 90.0) -> tuple[str, str]:
    ollama_url, model = get_ollama_config()
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "think": False,
        "options": {"num_ctx": 4096},
    }
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        resp = await client.post(f"{ollama_url}/api/chat", json=payload)
        resp.raise_for_status()
        data = resp.json()
        message = data.get("message") or {}
        content = str(message.get("content", "")).strip()
        if not content:
            raise ValueError("Empty response from Ollama")
        return (f"ollama:{model}", content)


async def _call_gemini(prompt: str, timeout_seconds: float = 30.0) -> tuple[str, str]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY not configured")
    gemini_model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{gemini_model}:generateContent"
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2},
    }
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        resp = await client.post(endpoint, params={"key": api_key}, json=payload)
        resp.raise_for_status()
        data = resp.json()
        candidates = data.get("candidates") or []
        parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
        text = "".join(str(p.get("text", "")) for p in parts).strip()
        if not text:
            raise ValueError("Empty response from Gemini")
        return ("gemini", text)


async def explain_finding(finding: dict[str, Any], prefer_local: bool = True) -> dict[str, Any]:
    """Generate a remediation explanation using Tier 1 (Ollama) -> Tier 2 (Gemini) -> Tier 3 (Template)."""
    prompt = build_privacy_safe_prompt(finding)
    errors: list[str] = []

    # Tier 1: Local Ollama (privacy-first default)
    if prefer_local:
        try:
            source, explanation = await _call_ollama(prompt)
            return {
                "source": source,
                "explanation": explanation,
                "privacy_mode": "local_only",
                "fallback_used": False,
            }
        except Exception as exc:
            errors.append(f"ollama: {exc}")

    # Tier 2: Cloud Gemini API fallback (only if configured)
    if os.getenv("GEMINI_API_KEY", "").strip():
        try:
            source, explanation = await _call_gemini(prompt)
            return {
                "source": source,
                "explanation": explanation,
                "privacy_mode": "cloud_fallback",
                "fallback_used": True,
                "notes": errors,
            }
        except Exception as exc:
            errors.append(f"gemini: {exc}")

    # Tier 3: Deterministic built-in FastAPI/Express template
    return {
        "source": "template",
        "explanation": _render_template_explanation(finding),
        "privacy_mode": "local_template",
        "fallback_used": True,
        "notes": errors,
    }
