import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  OctagonAlert,
  Play,
  RotateCcw,
  ShieldAlert,
  X
} from "lucide-react";

import {
  addIncidentNote,
  createIncident,
  decideResponseAction,
  executeResponseAction,
  getIncidentDetail,
  getResponseControl,
  listIncidents,
  listResponseActions,
  listUsers,
  requestResponseAction,
  rollbackResponseAction,
  toggleEmergencyStop,
  updateIncident
} from "../../api/cyberhunter";
import type {
  IncidentStatus,
  ResponseActionType,
  Severity
} from "../../types/cyberhunter";
import {
  EnvironmentBadge,
  IncidentStatusBadge,
  ResponseStatusBadge,
  SeverityBadge
} from "../Badge";

interface IncidentsAndResponseViewProps {
  mode: "incidents" | "response";
  selectedIncidentId: string | null;
  onSelectIncident: (id: string) => void;
  canWrite: boolean;
  isResponder: boolean;
  onNotify: (msg: string) => void;
  onError: (err: unknown) => void;
}

const INCIDENT_STATUSES: IncidentStatus[] = [
  "new",
  "investigating",
  "contained",
  "resolved",
  "false_positive"
];

const RESPONSE_TYPES: ResponseActionType[] = [
  "block_ip",
  "block_domain",
  "isolate_endpoint",
  "create_firewall_rule",
  "disable_session",
  "disable_account",
  "quarantine_file",
  "collect_forensics",
  "trigger_notification",
  "escalate_incident"
];

export function IncidentsAndResponseView({
  mode,
  selectedIncidentId,
  onSelectIncident,
  canWrite,
  isResponder,
  onNotify,
  onError
}: IncidentsAndResponseViewProps) {
  const queryClient = useQueryClient();
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [newInc, setNewInc] = useState({
    title: "",
    description: "",
    severity: "high" as Severity
  });
  const [noteText, setNoteText] = useState("");
  const [resolutionText, setResolutionText] = useState("");

  // Response request state
  const [respForm, setRespForm] = useState({
    action_type: "block_ip" as ResponseActionType,
    target: "",
    rationale: ""
  });
  const [stopReason, setStopReason] = useState("Manual SOC safety halt");

  const incidentsQuery = useQuery({
    queryKey: ["incidents", statusFilter],
    queryFn: () =>
      listIncidents({ status: (statusFilter as IncidentStatus) || undefined })
  });

  const activeIncidentId = selectedIncidentId || incidentsQuery.data?.[0]?.id || "";

  const incidentDetailQuery = useQuery({
    queryKey: ["incident-detail", activeIncidentId],
    queryFn: () => getIncidentDetail(activeIncidentId),
    enabled: mode === "incidents" && Boolean(activeIncidentId)
  });

  const usersQuery = useQuery({
    queryKey: ["users"],
    queryFn: listUsers,
    enabled: canWrite
  });

  const actionsQuery = useQuery({
    queryKey: ["response-actions"],
    queryFn: () => listResponseActions()
  });

  const controlQuery = useQuery({
    queryKey: ["response-control"],
    queryFn: getResponseControl
  });

  const createIncMutation = useMutation({
    mutationFn: createIncident,
    onSuccess: (inc) => {
      setNewInc({ title: "", description: "", severity: "high" });
      onSelectIncident(inc.id);
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
      void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
      onNotify(`Created incident ${inc.incident_key}.`);
    },
    onError
  });

  const updateIncMutation = useMutation({
    mutationFn: ({
      id,
      payload
    }: {
      id: string;
      payload: Parameters<typeof updateIncident>[1];
    }) => updateIncident(id, payload),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
      void queryClient.invalidateQueries({ queryKey: ["incident-detail", activeIncidentId] });
      void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
    },
    onError
  });

  const noteMutation = useMutation({
    mutationFn: ({ id, note }: { id: string; note: string }) => addIncidentNote(id, note),
    onSuccess: () => {
      setNoteText("");
      void queryClient.invalidateQueries({ queryKey: ["incident-detail", activeIncidentId] });
    },
    onError
  });

  const reqActionMutation = useMutation({
    mutationFn: requestResponseAction,
    onSuccess: (act) => {
      setRespForm({ action_type: "block_ip", target: "", rationale: "" });
      void queryClient.invalidateQueries({ queryKey: ["response-actions"] });
      void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
      onNotify(`Response action queued (${act.status}).`);
    },
    onError
  });

  const decideMutation = useMutation({
    mutationFn: ({
      id,
      approve,
      execute_now
    }: {
      id: string;
      approve: boolean;
      execute_now?: boolean;
    }) => decideResponseAction(id, { approve, execute_now }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["response-actions"] });
      void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
    },
    onError
  });

  const executeMutation = useMutation({
    mutationFn: executeResponseAction,
    onSuccess: (act) => {
      void queryClient.invalidateQueries({ queryKey: ["response-actions"] });
      void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
      onNotify(`Action ${act.action_type} -> ${act.status} (${act.execution_mode}).`);
    },
    onError
  });

  const rollbackMutation = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      rollbackResponseAction(id, reason),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["response-actions"] });
      onNotify("Response action rolled back.");
    },
    onError
  });

  const emergencyMutation = useMutation({
    mutationFn: ({ active, reason }: { active: boolean; reason: string }) =>
      toggleEmergencyStop(active, reason),
    onSuccess: (state) => {
      void queryClient.invalidateQueries({ queryKey: ["response-control"] });
      void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
      onNotify(
        state.emergency_stop_active
          ? "EMERGENCY STOP ACTIVATED: All defensive execution halted."
          : "Emergency stop cleared."
      );
    },
    onError
  });

  if (mode === "incidents") {
    const detail = incidentDetailQuery.data;
    return (
      <div className="grid gap-4 xl:grid-cols-[360px_1fr]">
        <aside className="space-y-4">
          {canWrite ? (
            <form
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                createIncMutation.mutate(newInc);
              }}
              className="soc-panel p-4 space-y-2.5 text-xs"
            >
              <h3 className="font-bold uppercase tracking-wider text-slate-200">
                Create Incident
              </h3>
              <input
                value={newInc.title}
                onChange={(e) => setNewInc({ ...newInc, title: e.target.value })}
                placeholder="Incident title"
                required
                className="w-full rounded border border-line px-2.5 py-1.5"
              />
              <select
                value={newInc.severity}
                onChange={(e) => setNewInc({ ...newInc, severity: e.target.value as Severity })}
                className="w-full rounded border border-line px-2.5 py-1.5"
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
              <textarea
                value={newInc.description}
                onChange={(e) => setNewInc({ ...newInc, description: e.target.value })}
                placeholder="Incident scope and summary..."
                required
                className="min-h-20 w-full rounded border border-line px-2.5 py-1.5"
              />
              <button
                type="submit"
                disabled={createIncMutation.isPending}
                className="w-full rounded bg-blue-600 px-3 py-1.5 font-semibold text-white hover:bg-blue-500"
              >
                Create Incident
              </button>
            </form>
          ) : null}

          <section className="soc-panel overflow-hidden">
            <header className="soc-panel-header">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                Incidents ({incidentsQuery.data?.length ?? 0})
              </h3>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="rounded border border-line px-2 py-1 text-[11px]"
              >
                <option value="">All Status</option>
                {INCIDENT_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s.replace("_", " ")}
                  </option>
                ))}
              </select>
            </header>
            <div className="max-h-[520px] divide-y divide-line overflow-y-auto">
              {(incidentsQuery.data ?? []).map((inc) => (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => onSelectIncident(inc.id)}
                  className={`block w-full p-3 text-left text-xs hover:bg-panel ${
                    activeIncidentId === inc.id ? "bg-cyan-950/25" : ""
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-bold text-cyan-400">{inc.incident_key}</span>
                    <SeverityBadge value={inc.severity} />
                  </div>
                  <p className="mt-1 font-medium text-slate-100">{inc.title}</p>
                  <div className="mt-1.5 flex items-center justify-between">
                    <IncidentStatusBadge value={inc.status} />
                    <span className="font-mono text-[10px] text-slate-400">
                      Risk {inc.risk_score}/100
                    </span>
                  </div>
                </button>
              ))}
            </div>
          </section>
        </aside>

        <section className="soc-panel p-5">
          {detail ? (
            <div className="space-y-4 text-xs">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm font-bold text-cyan-400">
                      {detail.incident_key}
                    </span>
                    <SeverityBadge value={detail.severity} />
                    <IncidentStatusBadge value={detail.status} />
                    <EnvironmentBadge value={detail.environment} />
                  </div>
                  <h2 className="mt-1.5 text-base font-bold text-slate-100">{detail.title}</h2>
                  <p className="mt-1 text-slate-300">{detail.description}</p>
                </div>

                {canWrite ? (
                  <div className="flex flex-wrap gap-2">
                    <select
                      value={detail.status}
                      onChange={(e) =>
                        updateIncMutation.mutate({
                          id: detail.id,
                          payload: { status: e.target.value as IncidentStatus }
                        })
                      }
                      className="rounded border border-line px-2.5 py-1.5"
                    >
                      {INCIDENT_STATUSES.map((s) => (
                        <option key={s} value={s}>
                          {s.replace("_", " ")}
                        </option>
                      ))}
                    </select>
                    <select
                      value={detail.assigned_to_id ?? ""}
                      onChange={(e) =>
                        updateIncMutation.mutate({
                          id: detail.id,
                          payload: { assigned_to_id: e.target.value || null }
                        })
                      }
                      className="rounded border border-line px-2.5 py-1.5"
                    >
                      <option value="">Unassigned</option>
                      {(usersQuery.data ?? [])
                        .filter((u) => u.is_active)
                        .map((u) => (
                          <option key={u.id} value={u.id}>
                            {u.full_name}
                          </option>
                        ))}
                    </select>
                  </div>
                ) : null}
              </div>

              <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded border border-line bg-panel p-2.5">
                  <dt className="text-[10px] uppercase text-slate-400">First Observed</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {new Date(detail.first_observed_at).toLocaleString()}
                  </dd>
                </div>
                <div className="rounded border border-line bg-panel p-2.5">
                  <dt className="text-[10px] uppercase text-slate-400">Last Observed</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {new Date(detail.last_observed_at).toLocaleString()}
                  </dd>
                </div>
                <div className="rounded border border-line bg-panel p-2.5">
                  <dt className="text-[10px] uppercase text-slate-400">Risk / Confidence</dt>
                  <dd className="mt-0.5 font-mono text-slate-100">
                    {detail.risk_score}/100 ({detail.confidence}%)
                  </dd>
                </div>
                <div className="rounded border border-line bg-panel p-2.5">
                  <dt className="text-[10px] uppercase text-slate-400">MITRE Techniques</dt>
                  <dd className="mt-0.5 font-mono text-cyan-400">
                    {detail.mitre_techniques.join(", ") || "None"}
                  </dd>
                </div>
              </dl>

              <div className="grid gap-4 lg:grid-cols-2">
                <div className="space-y-2">
                  <h3 className="font-bold uppercase tracking-wider text-slate-300">
                    Linked Security Events ({detail.security_events.length})
                  </h3>
                  <div className="max-h-52 space-y-1.5 overflow-y-auto">
                    {detail.security_events.map((ev) => (
                      <div key={ev.id} className="rounded border border-line bg-panel p-2.5">
                        <div className="flex justify-between">
                          <span className="font-semibold text-slate-100">
                            {ev.attack_category.replace(/_/g, " ")}
                          </span>
                          <SeverityBadge value={ev.severity} />
                        </div>
                        <p className="mt-1 text-slate-300">{ev.evidence_summary}</p>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="space-y-2">
                  <h3 className="font-bold uppercase tracking-wider text-slate-300">
                    Investigation Notes ({detail.investigation_notes.length})
                  </h3>
                  <div className="max-h-40 space-y-1.5 overflow-y-auto">
                    {detail.investigation_notes.map((n, idx) => (
                      <div key={idx} className="rounded border border-line bg-panel p-2.5">
                        <div className="flex justify-between text-[10px] text-slate-400">
                          <span>{n.author_name}</span>
                          <span>{new Date(n.created_at).toLocaleString()}</span>
                        </div>
                        <p className="mt-1 text-slate-200">{n.note}</p>
                      </div>
                    ))}
                  </div>
                  {canWrite ? (
                    <form
                      onSubmit={(e: FormEvent) => {
                        e.preventDefault();
                        if (!noteText.trim()) return;
                        noteMutation.mutate({ id: detail.id, note: noteText.trim() });
                      }}
                      className="flex gap-2"
                    >
                      <input
                        value={noteText}
                        onChange={(e) => setNoteText(e.target.value)}
                        placeholder="Add analyst investigation note..."
                        className="flex-1 rounded border border-line px-2.5 py-1.5"
                      />
                      <button
                        type="submit"
                        className="rounded border border-line bg-surface-alt px-3 py-1.5 font-semibold text-slate-100"
                      >
                        Add Note
                      </button>
                    </form>
                  ) : null}
                </div>
              </div>

              {canWrite ? (
                <form
                  onSubmit={(e: FormEvent) => {
                    e.preventDefault();
                    updateIncMutation.mutate({
                      id: detail.id,
                      payload: {
                        status: "resolved",
                        resolution_details: resolutionText
                      }
                    });
                  }}
                  className="flex flex-wrap gap-2 border-t border-line pt-3"
                >
                  <input
                    value={resolutionText}
                    onChange={(e) => setResolutionText(e.target.value)}
                    placeholder="Resolution summary (root cause, containment verified)..."
                    className="flex-1 rounded border border-line px-2.5 py-1.5"
                  />
                  <button
                    type="submit"
                    className="rounded bg-emerald-700 px-3 py-1.5 font-semibold text-white hover:bg-emerald-600"
                  >
                    Mark Resolved
                  </button>
                </form>
              ) : null}
            </div>
          ) : (
            <p className="py-12 text-center text-xs text-slate-500">
              Select or create a security incident to manage its lifecycle.
            </p>
          )}
        </section>
      </div>
    );
  }

  // Automated Response Centre (Module J)
  const control = controlQuery.data;
  const actions = actionsQuery.data ?? [];

  return (
    <div className="space-y-4">
      {/* Emergency Stop & Integration Status Banner */}
      <div className="soc-panel flex flex-wrap items-center justify-between gap-4 p-4 text-xs">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <ShieldAlert
              size={16}
              className={control?.emergency_stop_active ? "text-red-400" : "text-cyan-400"}
            />
            <h3 className="font-bold uppercase tracking-wider text-slate-100">
              Automated Response Safety Control
            </h3>
            <span
              className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${
                control?.emergency_stop_active
                  ? "bg-red-950/80 text-red-300 border border-red-600"
                  : "bg-emerald-950/60 text-emerald-300 border border-emerald-700/60"
              }`}
            >
              {control?.emergency_stop_active ? "EMERGENCY STOP ACTIVE" : "ARMED (APPROVAL-GATED)"}
            </span>
          </div>
          <div className="flex flex-wrap gap-3 text-[11px] text-slate-400">
            <span>
              Firewall Webhook:{" "}
              {control?.integrations_configured.firewall_webhook ? "Configured" : "Not Configured"}
            </span>
            <span>
              EDR Webhook:{" "}
              {control?.integrations_configured.edr_webhook ? "Configured" : "Not Configured"}
            </span>
            <span>Local Session &amp; Account Containment: Ready</span>
          </div>
        </div>

        {isResponder ? (
          <div className="flex items-center gap-2">
            <input
              value={stopReason}
              onChange={(e) => setStopReason(e.target.value)}
              placeholder="Reason..."
              className="rounded border border-line px-2.5 py-1.5 text-xs"
            />
            <button
              type="button"
              onClick={() =>
                emergencyMutation.mutate({
                  active: !control?.emergency_stop_active,
                  reason: stopReason
                })
              }
              className={`inline-flex items-center gap-1.5 rounded px-3.5 py-1.5 font-bold text-white ${
                control?.emergency_stop_active
                  ? "bg-emerald-700 hover:bg-emerald-600"
                  : "bg-red-700 hover:bg-red-600"
              }`}
            >
              <OctagonAlert size={14} />
              {control?.emergency_stop_active ? "Resume Execution" : "Emergency Stop"}
            </button>
          </div>
        ) : null}
      </div>

      <div className="grid gap-4 xl:grid-cols-[340px_1fr]">
        {canWrite ? (
          <form
            onSubmit={(e: FormEvent) => {
              e.preventDefault();
              reqActionMutation.mutate({
                action_type: respForm.action_type,
                target: respForm.target.trim(),
                rationale: respForm.rationale.trim(),
                incident_id: activeIncidentId || null
              });
            }}
            className="soc-panel p-4 space-y-3 text-xs"
          >
            <h3 className="font-bold uppercase tracking-wider text-slate-200">
              Queue Defensive Action
            </h3>
            <select
              value={respForm.action_type}
              onChange={(e) =>
                setRespForm({ ...respForm, action_type: e.target.value as ResponseActionType })
              }
              className="w-full rounded border border-line px-2.5 py-1.5"
            >
              {RESPONSE_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t.replace(/_/g, " ")}
                </option>
              ))}
            </select>
            <input
              value={respForm.target}
              onChange={(e) => setRespForm({ ...respForm, target: e.target.value })}
              placeholder="Target IP, domain, host, user email, session ID..."
              required
              className="w-full rounded border border-line px-2.5 py-1.5 font-mono"
            />
            <textarea
              value={respForm.rationale}
              onChange={(e) => setRespForm({ ...respForm, rationale: e.target.value })}
              placeholder="Evidence-backed justification for containment..."
              required
              minLength={5}
              className="min-h-20 w-full rounded border border-line px-2.5 py-1.5"
            />
            <button
              type="submit"
              disabled={reqActionMutation.isPending}
              className="w-full rounded bg-blue-600 px-3 py-2 font-semibold text-white hover:bg-blue-500"
            >
              Submit for Approval
            </button>
          </form>
        ) : null}

        <section className="soc-panel overflow-hidden">
          <header className="soc-panel-header">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
              Response Action Queue &amp; Audit Ledger ({actions.length})
            </h3>
          </header>
          <div className="overflow-x-auto max-h-[540px]">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Adapter / Mode</th>
                  <th>Result / Error</th>
                  <th className="text-right">Controls</th>
                </tr>
              </thead>
              <tbody>
                {actions.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      No defensive response actions queued yet.
                    </td>
                  </tr>
                ) : (
                  actions.map((act) => (
                    <tr key={act.id}>
                      <td className="font-semibold text-slate-100">
                        {act.action_type.replace(/_/g, " ")}
                      </td>
                      <td className="font-mono text-xs text-cyan-300">{act.target}</td>
                      <td>
                        <ResponseStatusBadge value={act.status} />
                      </td>
                      <td className="text-[11px] text-slate-400">
                        {act.integration_adapter} / {act.execution_mode}
                      </td>
                      <td className="max-w-xs truncate text-[11px] text-slate-300" title={act.error_message || JSON.stringify(act.execution_result)}>
                        {act.error_message || JSON.stringify(act.execution_result)}
                      </td>
                      <td className="text-right whitespace-nowrap space-x-1.5">
                        {isResponder && act.status === "pending_approval" ? (
                          <>
                            <button
                              type="button"
                              onClick={() =>
                                decideMutation.mutate({ id: act.id, approve: true, execute_now: true })
                              }
                              className="inline-flex items-center gap-1 rounded bg-emerald-700 px-2 py-1 text-[11px] font-semibold text-white hover:bg-emerald-600"
                              title="Approve and Execute"
                            >
                              <Check size={11} /> Approve &amp; Run
                            </button>
                            <button
                              type="button"
                              onClick={() => decideMutation.mutate({ id: act.id, approve: false })}
                              className="inline-flex items-center gap-1 rounded border border-line bg-panel px-2 py-1 text-[11px] text-slate-300 hover:text-red-300"
                            >
                              <X size={11} /> Reject
                            </button>
                          </>
                        ) : null}
                        {isResponder && act.status === "approved" ? (
                          <button
                            type="button"
                            onClick={() => executeMutation.mutate(act.id)}
                            className="inline-flex items-center gap-1 rounded bg-blue-600 px-2 py-1 text-[11px] font-semibold text-white"
                          >
                            <Play size={11} /> Execute
                          </button>
                        ) : null}
                        {isResponder && act.status === "executed" ? (
                          <button
                            type="button"
                            onClick={() =>
                              rollbackMutation.mutate({
                                id: act.id,
                                reason: "Analyst initiated rollback from Response Centre"
                              })
                            }
                            className="inline-flex items-center gap-1 rounded border border-amber-700/60 bg-amber-950/40 px-2 py-1 text-[11px] text-amber-200"
                          >
                            <RotateCcw size={11} /> Rollback
                          </button>
                        ) : null}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
