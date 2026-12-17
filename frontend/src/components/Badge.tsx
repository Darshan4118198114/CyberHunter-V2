import type {
  CaseStatus,
  DataEnvironment,
  EventClassification,
  IncidentStatus,
  ResponseActionStatus,
  Severity,
  ThreatIntelVerdict
} from "../types/cyberhunter";

const severityStyles: Record<Severity, string> = {
  low: "bg-slate-800/80 text-slate-300 border-slate-700",
  medium: "bg-amber-950/60 text-amber-300 border-amber-700/50",
  high: "bg-orange-950/70 text-orange-300 border-orange-700/60",
  critical: "bg-red-950/80 text-red-300 border-red-600/70"
};

const statusStyles: Record<CaseStatus, string> = {
  open: "bg-blue-950/60 text-blue-300 border-blue-700/50",
  investigating: "bg-cyan-950/60 text-cyan-300 border-cyan-700/50",
  contained: "bg-emerald-950/60 text-emerald-300 border-emerald-700/50",
  closed: "bg-slate-800 text-slate-400 border-slate-700"
};

const incidentStatusStyles: Record<IncidentStatus, string> = {
  new: "bg-red-950/60 text-red-300 border-red-700/60",
  investigating: "bg-blue-950/60 text-blue-300 border-blue-700/60",
  contained: "bg-cyan-950/60 text-cyan-300 border-cyan-700/60",
  resolved: "bg-emerald-950/60 text-emerald-300 border-emerald-700/60",
  false_positive: "bg-slate-800 text-slate-400 border-slate-700"
};

const classificationStyles: Record<EventClassification, string> = {
  observed_event: "bg-slate-800/80 text-slate-300 border-slate-700",
  suspicious_activity: "bg-amber-950/60 text-amber-300 border-amber-700/50",
  potential_attack: "bg-orange-950/60 text-orange-300 border-orange-700/60",
  confirmed_incident: "bg-red-950/80 text-red-300 border-red-600/70"
};

const environmentStyles: Record<DataEnvironment, string> = {
  live: "bg-cyan-950/50 text-cyan-300 border-cyan-700/50",
  historical: "bg-slate-800 text-slate-300 border-slate-700",
  simulated: "bg-indigo-950/60 text-indigo-300 border-indigo-700/50",
  test: "bg-amber-950/50 text-amber-300 border-amber-700/50"
};

const responseStatusStyles: Record<ResponseActionStatus, string> = {
  pending_approval: "bg-amber-950/60 text-amber-300 border-amber-700/60",
  approved: "bg-blue-950/60 text-blue-300 border-blue-700/60",
  executing: "bg-cyan-950/60 text-cyan-300 border-cyan-700/60",
  executed: "bg-emerald-950/60 text-emerald-300 border-emerald-700/60",
  rejected: "bg-slate-800 text-slate-400 border-slate-700",
  failed: "bg-red-950/70 text-red-300 border-red-700/60",
  rolled_back: "bg-indigo-950/60 text-indigo-300 border-indigo-700/60",
  cancelled: "bg-slate-800 text-slate-400 border-slate-700"
};

const verdictStyles: Record<ThreatIntelVerdict, string> = {
  malicious: "bg-red-950/80 text-red-300 border-red-600/70",
  suspicious: "bg-amber-950/60 text-amber-300 border-amber-700/60",
  benign: "bg-emerald-950/60 text-emerald-300 border-emerald-700/60",
  unknown: "bg-slate-800 text-slate-300 border-slate-700",
  unavailable: "bg-slate-900 text-slate-500 border-slate-800"
};

export function SeverityBadge({ value }: { value: Severity }) {
  return (
    <span className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${severityStyles[value]}`}>
      {value}
    </span>
  );
}

export function StatusBadge({ value }: { value: CaseStatus }) {
  return (
    <span className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${statusStyles[value]}`}>
      {value}
    </span>
  );
}

export function IncidentStatusBadge({ value }: { value: IncidentStatus }) {
  return (
    <span className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${incidentStatusStyles[value]}`}>
      {value.replace("_", " ")}
    </span>
  );
}

export function ClassificationBadge({ value }: { value: EventClassification }) {
  return (
    <span className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${classificationStyles[value]}`}>
      {value.replace("_", " ")}
    </span>
  );
}

export function EnvironmentBadge({ value }: { value: DataEnvironment }) {
  return (
    <span className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${environmentStyles[value]}`}>
      {value}
    </span>
  );
}

export function ResponseStatusBadge({ value }: { value: ResponseActionStatus }) {
  return (
    <span className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${responseStatusStyles[value]}`}>
      {value.replace("_", " ")}
    </span>
  );
}

export function VerdictBadge({ value }: { value: ThreatIntelVerdict }) {
  return (
    <span className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${verdictStyles[value]}`}>
      {value}
    </span>
  );
}
