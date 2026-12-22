import { useState } from "react";
import { Cpu, KeyRound, Sparkles, X } from "lucide-react";

function statusTone(code) {
  if (code == null) return "border-slate-700 bg-slate-800 text-slate-400";
  if (code >= 200 && code < 300) return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
  if (code === 401 || code === 403 || code === 404) {
    return "border-sky-500/40 bg-sky-500/15 text-sky-300";
  }
  return "border-amber-500/40 bg-amber-500/15 text-amber-300";
}

function formatJson(value) {
  if (value === null || value === undefined || value === "") {
    return "(empty response body)";
  }
  if (typeof value === "string") {
    return value;
  }
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function engineBadgeStyle(source) {
  if (!source) return "border-slate-700 bg-slate-800 text-slate-300";
  if (source.startsWith("ollama")) return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
  if (source === "gemini") return "border-indigo-500/40 bg-indigo-500/15 text-indigo-300";
  return "border-amber-500/40 bg-amber-500/15 text-amber-300";
}

function SimpleMarkdown({ content }) {
  const blocks = [];
  const lines = String(content || "").split("\n");
  let inCode = false;
  let codeLang = "";
  let codeLines = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.startsWith("```")) {
      if (inCode) {
        blocks.push({ type: "code", lang: codeLang, text: codeLines.join("\n") });
        inCode = false;
        codeLang = "";
        codeLines = [];
      } else {
        inCode = true;
        codeLang = line.slice(3).trim();
      }
      continue;
    }
    if (inCode) {
      codeLines.push(line);
      continue;
    }
    if (line.startsWith("### ")) {
      blocks.push({ type: "h3", text: line.slice(4) });
    } else if (line.startsWith("## ")) {
      blocks.push({ type: "h2", text: line.slice(3) });
    } else if (line.trim() === "") {
      blocks.push({ type: "spacer" });
    } else {
      blocks.push({ type: "p", text: line });
    }
  }
  if (inCode && codeLines.length) {
    blocks.push({ type: "code", lang: codeLang, text: codeLines.join("\n") });
  }

  return (
    <div className="space-y-2 text-sm leading-relaxed text-slate-200">
      {blocks.map((block, idx) => {
        if (block.type === "code") {
          return (
            <div key={idx} className="overflow-hidden rounded-lg border border-slate-800 bg-slate-950">
              {block.lang && (
                <div className="border-b border-slate-800 px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {block.lang}
                </div>
              )}
              <pre className="overflow-x-auto p-3 font-mono text-xs text-emerald-200">{block.text}</pre>
            </div>
          );
        }
        if (block.type === "h2" || block.type === "h3") {
          return (
            <h4 key={idx} className="pt-2 text-xs font-semibold uppercase tracking-wider text-emerald-300">
              {block.text}
            </h4>
          );
        }
        if (block.type === "spacer") {
          return <div key={idx} className="h-1" />;
        }
        return (
          <p key={idx} className="whitespace-pre-wrap text-slate-300">
            {block.text}
          </p>
        );
      })}
    </div>
  );
}

export default function DiffViewer({ finding, onClose, onExplain, explaining }) {
  const [error, setError] = useState("");
  if (!finding) return null;

  const isMissingAuth = finding.vuln_type === "MISSING_AUTH";
  const rightLabel = isMissingAuth ? "Context C — Unauthenticated" : "Context B — User B (Cross-User)";
  const rightStatus = isMissingAuth ? finding.context_c_status : finding.context_b_status;
  const rightBody = isMissingAuth ? finding.context_c_body : finding.context_b_body;
  const leakedKeys = Array.isArray(finding.leaked_keys) ? finding.leaked_keys : [];
  const leakedSet = new Set(leakedKeys.map((k) => String(k).split(".").pop()));

  async function handleGenerateFix() {
    setError("");
    try {
      await onExplain(finding.id);
    } catch (err) {
      setError(err.message || "Failed to generate remediation hint.");
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
      <div className="flex max-h-[90vh] w-full max-w-5xl flex-col overflow-hidden rounded-2xl border border-slate-700 bg-slate-900 shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between border-b border-slate-800 px-6 py-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs font-bold text-white">
                {finding.method}
              </span>
              <code className="font-mono text-sm font-semibold text-emerald-300">
                {finding.resolved_path || finding.path}
              </code>
              <span className="rounded-full border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                {finding.vuln_type}
              </span>
            </div>
            <p className="text-xs text-slate-400">{finding.description}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
            aria-label="Close diff viewer"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-5 overflow-y-auto p-6">
          {/* Status Strip + Leaked Keys */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className={`rounded border px-2 py-0.5 font-mono ${statusTone(finding.context_a_status)}`}>
                User A: {finding.context_a_status ?? "—"}
              </span>
              <span className={`rounded border px-2 py-0.5 font-mono ${statusTone(finding.context_b_status)}`}>
                User B: {finding.context_b_status ?? "—"}
              </span>
              <span className={`rounded border px-2 py-0.5 font-mono ${statusTone(finding.context_c_status)}`}>
                Unauth: {finding.context_c_status ?? "—"}
              </span>
            </div>

            {leakedKeys.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="flex items-center gap-1 text-rose-400">
                  <KeyRound className="h-3.5 w-3.5" />
                  Leaked keys:
                </span>
                {leakedKeys.slice(0, 8).map((k) => (
                  <code
                    key={k}
                    className="rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[11px] text-rose-300"
                  >
                    {k}
                  </code>
                ))}
              </div>
            )}
          </div>

          {/* Side-by-Side JSON Diff */}
          <div className="grid gap-4 md:grid-cols-2">
            <div className="flex flex-col overflow-hidden rounded-xl border border-slate-800 bg-slate-950">
              <div className="flex items-center justify-between border-b border-slate-800 px-3.5 py-2">
                <span className="text-xs font-semibold text-slate-300">Context A — User A (Baseline)</span>
                <span className={`rounded border px-2 py-0.5 font-mono text-[11px] ${statusTone(finding.context_a_status)}`}>
                  HTTP {finding.context_a_status ?? "—"}
                </span>
              </div>
              <pre className="max-h-64 overflow-auto p-3.5 font-mono text-xs text-slate-300">
                {formatJson(finding.context_a_body)}
              </pre>
            </div>

            <div
              className={`flex flex-col overflow-hidden rounded-xl border bg-slate-950 ${
                finding.severity === "CRITICAL" || finding.severity === "HIGH"
                  ? "border-rose-500/40"
                  : "border-slate-800"
              }`}
            >
              <div className="flex items-center justify-between border-b border-slate-800 px-3.5 py-2">
                <span className="text-xs font-semibold text-slate-200">{rightLabel}</span>
                <span className={`rounded border px-2 py-0.5 font-mono text-[11px] ${statusTone(rightStatus)}`}>
                  HTTP {rightStatus ?? "—"}
                </span>
              </div>
              <pre className="max-h-64 overflow-auto p-3.5 font-mono text-xs">
                {formatJson(rightBody)
                  .split("\n")
                  .map((line, i) => {
                    const match = line.match(/^\s*"([^"]+)":/);
                    const isLeaked = match && leakedSet.has(match[1]);
                    return (
                      <div
                        key={i}
                        className={isLeaked ? "-mx-1 rounded bg-rose-500/15 px-1 text-rose-200" : "text-slate-300"}
                      >
                        {line}
                      </div>
                    );
                  })}
              </pre>
            </div>
          </div>

          {/* Local AI Remediation Engine */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-emerald-400" />
                <h3 className="text-sm font-semibold text-white">Privacy-First AI Remediation</h3>
                {finding.ai_source && (
                  <span className={`rounded-full border px-2 py-0.5 font-mono text-[11px] ${engineBadgeStyle(finding.ai_source)}`}>
                    {finding.ai_source}
                  </span>
                )}
              </div>

              <button
                type="button"
                onClick={handleGenerateFix}
                disabled={explaining}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
              >
                <Sparkles className="h-3.5 w-3.5" />
                {explaining ? "Generating Fix..." : finding.ai_explanation ? "Regenerate Local AI Fix" : "Generate Local AI Fix"}
              </button>
            </div>

            {error && (
              <p className="mb-2 rounded border border-rose-500/30 bg-rose-950/40 px-3 py-1.5 text-xs text-rose-300">
                {error}
              </p>
            )}

            {finding.ai_explanation ? (
              <SimpleMarkdown content={finding.ai_explanation} />
            ) : (
              <p className="text-xs text-slate-400">
                Only structural metadata (vulnerability type, method, endpoint path, HTTP status codes, and leaked JSON key names) is sent to your local Ollama model (<code>qwen3.5:4b</code>). Raw payload values and JWT tokens never leave your machine.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
