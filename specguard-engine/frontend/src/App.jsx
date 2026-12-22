import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  History,
  Plus,
  RefreshCw,
  Shield,
  ShieldAlert,
} from "lucide-react";
import { explainFinding, fetchAiHealth, fetchScanDetail, fetchScans, runNewScan } from "./api.js";
import DiffViewer from "./components/DiffViewer.jsx";
import NewScanForm from "./components/NewScanForm.jsx";

const SEVERITY_STYLES = {
  CRITICAL: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  HIGH: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  PASS: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  SKIPPED: "border-slate-600 bg-slate-800 text-slate-400",
  INFO: "border-sky-500/40 bg-sky-500/15 text-sky-300",
};

const FILTER_OPTIONS = ["ALL", "CRITICAL", "HIGH", "PASS", "SKIPPED"];

export default function App() {
  const [aiHealth, setAiHealth] = useState(null);
  const [storageBackend, setStorageBackend] = useState("sqlite");
  const [scans, setScans] = useState([]);
  const [activeScan, setActiveScan] = useState(null);
  const [activeFindings, setActiveFindings] = useState([]);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [filterSeverity, setFilterSeverity] = useState("ALL");
  const [showNewScan, setShowNewScan] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState("");
  const [explaining, setExplaining] = useState(false);
  const [loadingList, setLoadingList] = useState(true);

  async function loadInitial() {
    setLoadingList(true);
    try {
      const [healthRes, scansRes] = await Promise.all([
        fetchAiHealth().catch(() => null),
        fetchScans().catch(() => ({ scans: [], storage_backend: "sqlite" })),
      ]);
      if (healthRes) {
        setAiHealth(healthRes);
        if (healthRes.storage_backend) setStorageBackend(healthRes.storage_backend);
      }
      const list = scansRes.scans || [];
      setScans(list);
      if (scansRes.storage_backend) setStorageBackend(scansRes.storage_backend);

      if (list.length > 0) {
        await selectScan(list[0].id);
      } else {
        setShowNewScan(true);
      }
    } finally {
      setLoadingList(false);
    }
  }

  async function selectScan(scanId) {
    const detail = await fetchScanDetail(scanId);
    setActiveScan(detail.scan);
    setActiveFindings(detail.findings || []);
    setFilterSeverity("ALL");
    if (detail.storage_backend) setStorageBackend(detail.storage_backend);
  }

  useEffect(() => {
    loadInitial();
  }, []);

  async function handleRunScan(payload) {
    setScanning(true);
    setScanError("");
    try {
      const created = await runNewScan(payload);
      setActiveScan(created.scan);
      setActiveFindings(created.findings || []);
      if (created.storage_backend) setStorageBackend(created.storage_backend);
      setScans((prev) => [created.scan, ...prev.filter((s) => s.id !== created.scan.id)]);
      setShowNewScan(false);
      setFilterSeverity("ALL");
    } catch (err) {
      setScanError(err.message || "Scan failed. Verify target URL and backend server.");
    } finally {
      setScanning(false);
    }
  }

  async function handleExplain(findingId) {
    setExplaining(true);
    try {
      const res = await explainFinding(findingId, true);
      setActiveFindings((prev) =>
        prev.map((f) =>
          f.id === findingId ? { ...f, ai_source: res.source, ai_explanation: res.explanation } : f
        )
      );
      setSelectedFinding((prev) =>
        prev && prev.id === findingId
          ? { ...prev, ai_source: res.source, ai_explanation: res.explanation }
          : prev
      );
    } finally {
      setExplaining(false);
    }
  }

  const filteredFindings = useMemo(() => {
    if (filterSeverity === "ALL") return activeFindings;
    return activeFindings.filter((f) => f.severity === filterSeverity);
  }, [activeFindings, filterSeverity]);

  const kpis = useMemo(() => {
    const total = activeFindings.length;
    const passed = activeFindings.filter((f) => f.severity === "PASS").length;
    const critHigh = activeFindings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length;
    return { total, passed, critHigh };
  }, [activeFindings]);

  const localAiReady = Boolean(aiHealth?.ready);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Top Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-500/15 ring-1 ring-emerald-500/40">
              <Shield className="h-5 w-5 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-white">SpecGuard</h1>
              <p className="text-[11px] text-slate-400">Automated API Security &amp; Authorization Engine</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {/* Local AI Health Status Pill */}
            <div
              className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${
                localAiReady
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : "border-amber-500/40 bg-amber-500/10 text-amber-300"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${localAiReady ? "bg-emerald-400" : "bg-amber-400"}`}
              />
              {localAiReady
                ? `Local AI Ready (Ollama: ${aiHealth.model})`
                : "Local AI Offline (Fallback Mode)"}
            </div>

            <div className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-900 px-3 py-1 text-xs text-slate-300">
              <Database className="h-3.5 w-3.5 text-slate-400" />
              {storageBackend === "supabase" ? "Supabase" : "SQLite Local"}
            </div>

            <button
              type="button"
              onClick={() => setShowNewScan((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
            >
              <Plus className="h-3.5 w-3.5" />
              New Scan
            </button>
          </div>
        </div>
      </header>

      {/* Main Layout */}
      <div className="mx-auto grid max-w-7xl gap-6 px-5 py-6 lg:grid-cols-[260px_1fr]">
        {/* Scan History Sidebar */}
        <aside className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
              <History className="h-3.5 w-3.5" />
              Scan History
            </h2>
            <button
              type="button"
              onClick={loadInitial}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              title="Refresh"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>

          {loadingList ? (
            <p className="text-xs text-slate-500">Loading scans...</p>
          ) : scans.length === 0 ? (
            <p className="text-xs text-slate-500">No scans yet. Launch your first scan to begin.</p>
          ) : (
            <div className="space-y-2">
              {scans.map((scan) => {
                const isSelected = activeScan?.id === scan.id;
                const issues = (scan.critical_count || 0) + (scan.high_count || 0);
                return (
                  <button
                    key={scan.id}
                    type="button"
                    onClick={() => selectScan(scan.id)}
                    className={`w-full rounded-lg border p-3 text-left transition ${
                      isSelected
                        ? "border-emerald-500/50 bg-emerald-500/10"
                        : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                    }`}
                  >
                    <div className="truncate font-mono text-xs font-medium text-white">
                      {scan.target_base_url}
                    </div>
                    <div className="mt-1.5 flex items-center justify-between text-[11px]">
                      <span className="text-slate-400">{scan.total_endpoints} endpoints</span>
                      <span className={issues > 0 ? "font-semibold text-rose-400" : "text-emerald-400"}>
                        {issues > 0 ? `${issues} issues` : "Clean"}
                      </span>
                    </div>
                    <div className="mt-1 text-[10px] text-slate-500">
                      {scan.created_at ? new Date(scan.created_at).toLocaleString() : ""}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </aside>

        {/* Main Content */}
        <main className="min-w-0 space-y-6">
          {showNewScan && (
            <NewScanForm
              onSubmit={handleRunScan}
              onCancel={scans.length > 0 ? () => setShowNewScan(false) : null}
              loading={scanning}
              error={scanError}
            />
          )}

          {/* KPI Cards */}
          <div className="grid gap-4 sm:grid-cols-3">
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">Total Endpoints</span>
                <Activity className="h-4 w-4 text-sky-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-white">{kpis.total}</div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">Passed</span>
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-emerald-300">{kpis.passed}</div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">Critical / High Findings</span>
                {kpis.critHigh > 0 ? (
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                ) : (
                  <AlertTriangle className="h-4 w-4 text-slate-500" />
                )}
              </div>
              <div className={`mt-2 text-2xl font-bold ${kpis.critHigh > 0 ? "text-rose-400" : "text-white"}`}>
                {kpis.critHigh}
              </div>
            </div>
          </div>

          {/* Filterable Findings Table */}
          <section className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-3.5">
              <div>
                <h2 className="text-sm font-semibold text-white">Authorization Findings</h2>
                {activeScan && (
                  <p className="text-xs text-slate-400">
                    Target: <code className="font-mono text-slate-300">{activeScan.target_base_url}</code>
                    {activeScan.openapi_version ? ` • OpenAPI ${activeScan.openapi_version}` : ""}
                    {activeScan.read_only ? " • Read-Only" : ""}
                  </p>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {FILTER_OPTIONS.map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setFilterSeverity(sev)}
                    className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition ${
                      filterSeverity === sev
                        ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                        : "border-slate-700 bg-slate-950 text-slate-400 hover:text-white"
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>
            </div>

            {filteredFindings.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-500">
                {activeScan
                  ? "No findings match the selected severity filter."
                  : "Run a scan to inspect differential authorization results."}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-4 py-3">Severity</th>
                      <th className="px-4 py-3">Type</th>
                      <th className="px-4 py-3">Endpoint</th>
                      <th className="px-4 py-3">A / B / C</th>
                      <th className="px-4 py-3">AI Engine</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredFindings.map((finding) => (
                      <tr
                        key={finding.id}
                        onClick={() => setSelectedFinding(finding)}
                        className="cursor-pointer transition hover:bg-slate-800/50"
                      >
                        <td className="px-4 py-3">
                          <span
                            className={`inline-block rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
                              SEVERITY_STYLES[finding.severity] || SEVERITY_STYLES.INFO
                            }`}
                          >
                            {finding.severity}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-300">{finding.vuln_type}</td>
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-2">
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-bold text-slate-200">
                              {finding.method}
                            </span>
                            <code className="font-mono text-xs text-white">{finding.path}</code>
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-300">
                          {finding.context_a_status ?? "—"} / {finding.context_b_status ?? "—"} /{" "}
                          {finding.context_c_status ?? "—"}
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-400">
                          {finding.ai_source || "Click to inspect"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </main>
      </div>

      {/* Side-by-Side Diff Viewer Modal */}
      {selectedFinding && (
        <DiffViewer
          finding={selectedFinding}
          onClose={() => setSelectedFinding(null)}
          onExplain={handleExplain}
          explaining={explaining}
        />
      )}
    </div>
  );
}
