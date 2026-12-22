import { useState } from "react";
import { Play, ShieldCheck, Upload, X } from "lucide-react";

export default function NewScanForm({ onSubmit, onCancel, loading, error }) {
  const [targetBaseUrl, setTargetBaseUrl] = useState("http://127.0.0.1:8001");
  const [openapiUrl, setOpenapiUrl] = useState("");
  const [uploadedFileName, setUploadedFileName] = useState("");
  const [uploadedSpecJson, setUploadedSpecJson] = useState(null);
  const [tokenA, setTokenA] = useState("");
  const [tokenB, setTokenB] = useState("");
  const [sampleIds, setSampleIds] = useState("exp-101, exp-102");
  const [readOnly, setReadOnly] = useState(false);
  const [fileError, setFileError] = useState("");

  async function handleFileChange(event) {
    const file = event.target.files?.[0];
    setFileError("");
    if (!file) {
      setUploadedFileName("");
      setUploadedSpecJson(null);
      return;
    }
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      setUploadedFileName(file.name);
      setUploadedSpecJson(parsed);
      setOpenapiUrl("");
    } catch {
      setFileError("Selected file is not valid JSON.");
      setUploadedFileName("");
      setUploadedSpecJson(null);
    }
  }

  function handleSubmit(event) {
    event.preventDefault();
    const cleanedIds = sampleIds
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    onSubmit({
      target_base_url: targetBaseUrl.trim(),
      openapi_json: uploadedSpecJson || undefined,
      openapi_url: !uploadedSpecJson && openapiUrl.trim() ? openapiUrl.trim() : undefined,
      token_a: tokenA.trim(),
      token_b: tokenB.trim(),
      sample_ids: cleanedIds,
      read_only: readOnly,
    });
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/90 p-5 shadow-xl">
      <div className="mb-4 flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-white">Launch Differential Authorization Scan</h2>
          <p className="text-xs text-slate-400">
            Compares User A (Baseline), User B (Cross-User), and Unauthenticated contexts against your OpenAPI 3.0 / 3.1 spec.
          </p>
        </div>
        {onCancel && (
          <button
            type="button"
            onClick={onCancel}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
            aria-label="Close scan form"
          >
            <X className="h-4 w-4" />
          </button>
        )}
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              Target Base URL <span className="text-rose-400">*</span>
            </label>
            <input
              type="url"
              required
              value={targetBaseUrl}
              onChange={(e) => setTargetBaseUrl(e.target.value)}
              placeholder="http://127.0.0.1:8001"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              Sample Resource ID(s) owned by User A
            </label>
            <input
              type="text"
              value={sampleIds}
              onChange={(e) => setSampleIds(e.target.value)}
              placeholder="exp-101, exp-102"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              OpenAPI JSON URL (optional — defaults to <code>{"{base_url}/openapi.json"}</code>)
            </label>
            <input
              type="url"
              value={openapiUrl}
              disabled={Boolean(uploadedSpecJson)}
              onChange={(e) => setOpenapiUrl(e.target.value)}
              placeholder="http://127.0.0.1:8001/openapi.json"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none disabled:opacity-50"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              Or Upload OpenAPI JSON File
            </label>
            <div className="flex items-center gap-2">
              <label className="flex flex-1 cursor-pointer items-center justify-center gap-2 rounded-lg border border-dashed border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-300 transition hover:border-emerald-500/70 hover:text-white">
                <Upload className="h-3.5 w-3.5" />
                <span className="truncate">{uploadedFileName || "Choose openapi.json"}</span>
                <input type="file" accept=".json,application/json" onChange={handleFileChange} className="hidden" />
              </label>
              {uploadedSpecJson && (
                <button
                  type="button"
                  onClick={() => {
                    setUploadedSpecJson(null);
                    setUploadedFileName("");
                  }}
                  className="rounded-lg border border-slate-700 px-2.5 py-2 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Clear
                </button>
              )}
            </div>
            {fileError && <p className="mt-1 text-xs text-rose-400">{fileError}</p>}
          </div>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              User A JWT (Baseline Owner) <span className="text-rose-400">*</span>
            </label>
            <textarea
              required
              rows={2}
              value={tokenA}
              onChange={(e) => setTokenA(e.target.value)}
              placeholder="eyJhbGciOiJIUzI1NiIs..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 placeholder-slate-600 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              User B JWT (Cross-User Context) <span className="text-rose-400">*</span>
            </label>
            <textarea
              required
              rows={2}
              value={tokenB}
              onChange={(e) => setTokenB(e.target.value)}
              placeholder="eyJhbGciOiJIUzI1NiIs..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 placeholder-slate-600 focus:border-emerald-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 pt-4">
          <label className="flex cursor-pointer items-center gap-2.5 text-sm text-slate-300">
            <input
              type="checkbox"
              checked={readOnly}
              onChange={(e) => setReadOnly(e.target.checked)}
              className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-emerald-500 focus:ring-emerald-500"
            />
            <span className="flex items-center gap-1.5">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              Read-Only Mode <span className="text-xs text-slate-400">(GET only, skips DELETE)</span>
            </span>
          </label>

          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
          >
            <Play className="h-4 w-4" />
            {loading ? "Scanning..." : "Run SpecGuard Scan"}
          </button>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}
      </form>
    </div>
  );
}
