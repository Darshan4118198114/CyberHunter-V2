import type { CaseStatus, Severity } from "../types/cyberhunter";

const severityStyles: Record<Severity, string> = {
  low: "bg-emerald-50 text-emerald-800 ring-emerald-200",
  medium: "bg-amber-50 text-amber-800 ring-amber-200",
  high: "bg-orange-50 text-orange-800 ring-orange-200",
  critical: "bg-red-50 text-red-800 ring-red-200"
};

const statusStyles: Record<CaseStatus, string> = {
  open: "bg-sky-50 text-sky-800 ring-sky-200",
  investigating: "bg-indigo-50 text-indigo-800 ring-indigo-200",
  contained: "bg-teal-50 text-teal-800 ring-teal-200",
  closed: "bg-zinc-100 text-zinc-700 ring-zinc-200"
};

export function SeverityBadge({ value }: { value: Severity }) {
  return <span className={`rounded px-2 py-1 text-xs font-semibold ring-1 ${severityStyles[value]}`}>{value}</span>;
}

export function StatusBadge({ value }: { value: CaseStatus }) {
  return <span className={`rounded px-2 py-1 text-xs font-semibold ring-1 ${statusStyles[value]}`}>{value}</span>;
}
