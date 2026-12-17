import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Download, FileCheck2, ShieldCheck } from "lucide-react";

import { generateJsonReport, listForensicEvidence } from "../../api/cyberhunter";

interface ForensicsWorkspaceViewProps {
  activeCaseId: string | null;
  onError: (err: unknown) => void;
}

export function ForensicsWorkspaceView({ activeCaseId, onError }: ForensicsWorkspaceViewProps) {
  const [report, setReport] = useState<Record<string, unknown> | null>(null);
  const forensicsQuery = useQuery({
    queryKey: ["forensic-evidence"],
    queryFn: () => listForensicEvidence(100)
  });

  const reportMutation = useMutation({
    mutationFn: () => generateJsonReport(activeCaseId!),
    onSuccess: setReport,
    onError
  });

  function downloadForensicBundle() {
    const payload = {
      exported_at: new Date().toISOString(),
      case_report: report,
      evidence_integrity: forensicsQuery.data ?? []
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cyberhunter-forensic-report-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  const items = forensicsQuery.data ?? [];
  const verifiedCount = items.filter((i) => i.integrity_status === "verified").length;
  const mismatchCount = items.filter((i) => i.integrity_status === "hash_mismatch").length;

  return (
    <div className="space-y-4">
      <div className="soc-panel flex flex-wrap items-center justify-between gap-3 p-4 text-xs">
        <div className="flex items-center gap-3">
          <FileCheck2 size={18} className="text-cyan-400" />
          <div>
            <h3 className="font-bold uppercase tracking-wider text-slate-100">
              Forensic Evidence Integrity &amp; Provenance Ledger
            </h3>
            <p className="text-[11px] text-slate-400">
              {items.length} active evidence records checked | {verifiedCount} SHA-256 verified |{" "}
              {mismatchCount} integrity mismatches
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {activeCaseId ? (
            <button
              type="button"
              onClick={() => reportMutation.mutate()}
              disabled={reportMutation.isPending}
              className="rounded border border-blue-700/60 bg-blue-950/50 px-3 py-1.5 font-semibold text-blue-200 hover:bg-blue-900/60"
            >
              {reportMutation.isPending ? "Generating Case Report..." : "Build Case Forensic Report"}
            </button>
          ) : null}
          <button
            type="button"
            onClick={downloadForensicBundle}
            className="inline-flex items-center gap-1.5 rounded bg-blue-600 px-3 py-1.5 font-semibold text-white hover:bg-blue-500"
          >
            <Download size={13} /> Export Forensic JSON
          </button>
        </div>
      </div>

      {report ? (
        <section className="soc-panel p-4">
          <h4 className="mb-2 text-xs font-bold uppercase tracking-wider text-cyan-300">
            Generated Case Forensic Report
          </h4>
          <pre className="max-h-72 overflow-auto rounded border border-line bg-[#06090d] p-3 font-mono text-[11px] text-slate-200">
            {JSON.stringify(report, null, 2)}
          </pre>
        </section>
      ) : null}

      <section className="soc-panel overflow-hidden">
        <header className="soc-panel-header">
          <div className="flex items-center gap-2">
            <ShieldCheck size={14} className="text-emerald-400" />
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
              Chain of Custody &amp; Cryptographic Hash Verification
            </h3>
          </div>
        </header>
        <div className="overflow-x-auto max-h-[540px]">
          <table className="soc-table">
            <thead>
              <tr>
                <th>Evidence Summary</th>
                <th>Source / Producer</th>
                <th>Integrity</th>
                <th>Computed SHA-256</th>
                <th>Access Audits</th>
                <th>Observed / Created</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    No active forensic evidence objects stored.
                  </td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr key={item.evidence_id}>
                    <td className="font-medium text-slate-100">{item.summary}</td>
                    <td className="text-xs text-slate-300">
                      <div>{item.source}</div>
                      <div className="text-[10px] text-slate-400">
                        {item.producer_agent ?? "Unattributed"}
                      </div>
                    </td>
                    <td>
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          item.integrity_status === "verified"
                            ? "border-emerald-700/60 bg-emerald-950/60 text-emerald-300"
                            : item.integrity_status === "hash_mismatch"
                              ? "border-red-700/60 bg-red-950/60 text-red-300"
                              : "border-slate-700 bg-slate-800 text-slate-300"
                        }`}
                      >
                        {item.integrity_status.replace("_", " ")}
                      </span>
                    </td>
                    <td className="font-mono text-[11px] text-cyan-300">
                      {item.computed_sha256.slice(0, 24)}...
                    </td>
                    <td className="font-mono tabular-nums text-slate-300">
                      {item.access_audit_count}
                    </td>
                    <td className="text-[11px] text-slate-400 tabular-nums">
                      {new Date(item.observed_at ?? item.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
