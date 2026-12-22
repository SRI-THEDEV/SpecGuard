const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");

async function request(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
    ...options,
  });

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const data = await response.json();
      detail = data.detail || data.message || detail;
    } catch {
      // keep fallback detail
    }
    throw new Error(detail);
  }
  return response.json();
}

export function fetchAiHealth() {
  return request("/api/health/ai");
}

export function fetchScans() {
  return request("/api/scans");
}

export function fetchScanDetail(scanId) {
  return request(`/api/scans/${encodeURIComponent(scanId)}`);
}

export function runNewScan(payload) {
  return request("/api/scans", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function explainFinding(findingId, preferLocal = true) {
  return request(`/api/findings/${encodeURIComponent(findingId)}/explain`, {
    method: "POST",
    body: JSON.stringify({ prefer_local: preferLocal }),
  });
}
