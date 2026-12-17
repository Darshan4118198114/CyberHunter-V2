import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BookmarkPlus, Play, Search, Trash2 } from "lucide-react";

import {
  createSavedHuntQuery,
  deleteSavedHuntQuery,
  listSavedHuntQueries,
  runThreatHunt
} from "../../api/cyberhunter";
import type { DataEnvironment, HuntResult, Severity } from "../../types/cyberhunter";
import { ClassificationBadge, EnvironmentBadge, SeverityBadge } from "../Badge";

interface ThreatHuntingViewProps {
  canWrite: boolean;
  onNotify: (msg: string) => void;
  onError: (err: unknown) => void;
}

export function ThreatHuntingView({ canWrite, onNotify, onError }: ThreatHuntingViewProps) {
  const queryClient = useQueryClient();
  const [params, setParams] = useState({
    query: "",
    ip: "",
    domain: "",
    file_hash: "",
    username: "",
    hostname: "",
    process_name: "",
    event_id: "",
    severity: "" as "" | Severity,
    environment: "" as "" | DataEnvironment,
    date_from: "",
    date_to: ""
  });
  const [saveName, setSaveName] = useState("");
  const [result, setResult] = useState<HuntResult | null>(null);

  const savedQuery = useQuery({
    queryKey: ["saved-hunts"],
    queryFn: listSavedHuntQueries
  });

  const huntMutation = useMutation({
    mutationFn: runThreatHunt,
    onSuccess: setResult,
    onError
  });

  const saveMutation = useMutation({
    mutationFn: createSavedHuntQuery,
    onSuccess: () => {
      setSaveName("");
      void queryClient.invalidateQueries({ queryKey: ["saved-hunts"] });
      onNotify("Saved threat hunt query.");
    },
    onError
  });

  const deleteMutation = useMutation({
    mutationFn: deleteSavedHuntQuery,
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["saved-hunts"] }),
    onError
  });

  function executeHunt(e?: FormEvent) {
    e?.preventDefault();
    huntMutation.mutate({
      query: params.query || undefined,
      ip: params.ip || undefined,
      domain: params.domain || undefined,
      file_hash: params.file_hash || undefined,
      username: params.username || undefined,
      hostname: params.hostname || undefined,
      process_name: params.process_name || undefined,
      event_id: params.event_id || undefined,
      severity: params.severity || undefined,
      environment: params.environment || undefined,
      date_from: params.date_from ? new Date(params.date_from).toISOString() : undefined,
      date_to: params.date_to ? new Date(params.date_to).toISOString() : undefined,
      limit: 150
    });
  }

  function saveCurrentHunt() {
    if (!saveName.trim()) return;
    saveMutation.mutate({
      name: saveName.trim(),
      description: "Saved from SOC Threat Hunting Workspace",
      query_params: params
    });
  }

  return (
    <div className="grid gap-4 xl:grid-cols-[340px_1fr]">
      {/* Structured Hunt Builder & Saved Queries */}
      <aside className="space-y-4">
        <form onSubmit={executeHunt} className="soc-panel p-4 space-y-2.5 text-xs">
          <div className="flex items-center gap-2 border-b border-line pb-2">
            <Search size={14} className="text-cyan-400" />
            <h3 className="font-bold uppercase tracking-wider text-slate-200">
              Structured Hunt Parameters
            </h3>
          </div>
          <input
            value={params.query}
            onChange={(e) => setParams({ ...params, query: e.target.value })}
            placeholder="Free-text / MITRE / summary"
            className="w-full rounded border border-line px-2.5 py-1.5"
          />
          <div className="grid grid-cols-2 gap-2">
            <input
              value={params.ip}
              onChange={(e) => setParams({ ...params, ip: e.target.value })}
              placeholder="IP address"
              className="rounded border border-line px-2.5 py-1.5 font-mono"
            />
            <input
              value={params.domain}
              onChange={(e) => setParams({ ...params, domain: e.target.value })}
              placeholder="Domain"
              className="rounded border border-line px-2.5 py-1.5 font-mono"
            />
            <input
              value={params.hostname}
              onChange={(e) => setParams({ ...params, hostname: e.target.value })}
              placeholder="Hostname"
              className="rounded border border-line px-2.5 py-1.5"
            />
            <input
              value={params.username}
              onChange={(e) => setParams({ ...params, username: e.target.value })}
              placeholder="Username"
              className="rounded border border-line px-2.5 py-1.5"
            />
            <input
              value={params.process_name}
              onChange={(e) => setParams({ ...params, process_name: e.target.value })}
              placeholder="Process name"
              className="rounded border border-line px-2.5 py-1.5 font-mono"
            />
            <input
              value={params.file_hash}
              onChange={(e) => setParams({ ...params, file_hash: e.target.value })}
              placeholder="File hash"
              className="rounded border border-line px-2.5 py-1.5 font-mono"
            />
          </div>
          <input
            value={params.event_id}
            onChange={(e) => setParams({ ...params, event_id: e.target.value })}
            placeholder="Exact Event UUID"
            className="w-full rounded border border-line px-2.5 py-1.5 font-mono"
          />
          <div className="grid grid-cols-2 gap-2">
            <select
              value={params.severity}
              onChange={(e) => setParams({ ...params, severity: e.target.value as "" | Severity })}
              className="rounded border border-line px-2 py-1.5"
            >
              <option value="">Any Severity</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select
              value={params.environment}
              onChange={(e) =>
                setParams({ ...params, environment: e.target.value as "" | DataEnvironment })
              }
              className="rounded border border-line px-2 py-1.5"
            >
              <option value="">Any Env</option>
              <option value="live">Live</option>
              <option value="historical">Historical</option>
              <option value="simulated">Simulated</option>
              <option value="test">Test</option>
            </select>
            <label className="block">
              <span className="text-[10px] text-slate-400">From date</span>
              <input
                type="datetime-local"
                value={params.date_from}
                onChange={(e) => setParams({ ...params, date_from: e.target.value })}
                className="mt-0.5 w-full rounded border border-line px-2 py-1 text-[11px]"
              />
            </label>
            <label className="block">
              <span className="text-[10px] text-slate-400">To date</span>
              <input
                type="datetime-local"
                value={params.date_to}
                onChange={(e) => setParams({ ...params, date_to: e.target.value })}
                className="mt-0.5 w-full rounded border border-line px-2 py-1 text-[11px]"
              />
            </label>
          </div>
          <button
            type="submit"
            disabled={huntMutation.isPending}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded bg-blue-600 px-3 py-2 font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
          >
            <Play size={13} /> {huntMutation.isPending ? "Hunting..." : "Execute Hunt"}
          </button>

          {canWrite ? (
            <div className="flex gap-2 border-t border-line pt-2.5">
              <input
                value={saveName}
                onChange={(e) => setSaveName(e.target.value)}
                placeholder="Save hunt name..."
                className="flex-1 rounded border border-line px-2 py-1"
              />
              <button
                type="button"
                onClick={saveCurrentHunt}
                disabled={!saveName.trim() || saveMutation.isPending}
                className="inline-flex items-center gap-1 rounded border border-line bg-panel px-2.5 py-1 font-semibold text-slate-200 hover:border-cyan-500/50 disabled:opacity-50"
              >
                <BookmarkPlus size={12} /> Save
              </button>
            </div>
          ) : null}
        </form>

        <section className="soc-panel p-4">
          <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-200">
            Reusable Saved Hunts ({savedQuery.data?.length ?? 0})
          </h3>
          <div className="space-y-2 text-xs">
            {!savedQuery.data?.length ? (
              <p className="text-slate-500">No saved hunt queries yet.</p>
            ) : (
              savedQuery.data.map((q) => (
                <div
                  key={q.id}
                  className="flex items-center justify-between rounded border border-line bg-panel p-2"
                >
                  <button
                    type="button"
                    onClick={() => {
                      const merged = { ...params, ...(q.query_params as typeof params) };
                      setParams(merged);
                      huntMutation.mutate({
                        query: merged.query || undefined,
                        ip: merged.ip || undefined,
                        domain: merged.domain || undefined,
                        file_hash: merged.file_hash || undefined,
                        username: merged.username || undefined,
                        hostname: merged.hostname || undefined,
                        process_name: merged.process_name || undefined,
                        event_id: merged.event_id || undefined,
                        severity: merged.severity || undefined,
                        environment: merged.environment || undefined,
                        date_from: merged.date_from ? new Date(merged.date_from).toISOString() : undefined,
                        date_to: merged.date_to ? new Date(merged.date_to).toISOString() : undefined,
                        limit: 150
                      });
                    }}
                    className="text-left font-medium text-cyan-300 hover:underline"
                  >
                    {q.name}
                  </button>
                  {canWrite ? (
                    <button
                      type="button"
                      onClick={() => deleteMutation.mutate(q.id)}
                      className="text-slate-400 hover:text-red-400"
                      title="Delete saved hunt"
                    >
                      <Trash2 size={13} />
                    </button>
                  ) : null}
                </div>
              ))
            )}
          </div>
        </section>
      </aside>

      {/* Hunt Results & Entity Correlations */}
      <div className="space-y-4">
        {result ? (
          <>
            <div className="grid gap-3 md:grid-cols-3">
              <div className="soc-panel p-3 text-xs">
                <span className="text-[10px] uppercase text-slate-400">Matched Events</span>
                <p className="mt-1 text-xl font-bold text-slate-100 tabular-nums">
                  {result.total_matches}
                </p>
              </div>
              <div className="soc-panel p-3 text-xs">
                <span className="text-[10px] uppercase text-slate-400">Correlated IOCs</span>
                <p className="mt-1 text-xl font-bold text-cyan-400 tabular-nums">
                  {result.related_iocs.length}
                </p>
              </div>
              <div className="soc-panel p-3 text-xs">
                <span className="text-[10px] uppercase text-slate-400">Linked Incidents</span>
                <p className="mt-1 text-xl font-bold text-red-400 tabular-nums">
                  {result.related_incidents.length}
                </p>
              </div>
            </div>

            {result.correlated_entities.length ? (
              <section className="soc-panel p-3">
                <h4 className="mb-2 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  Top Correlated Entities (Click to Pivot)
                </h4>
                <div className="flex flex-wrap gap-1.5">
                  {result.correlated_entities.map((ent) => (
                    <button
                      key={`${ent.entity_type}-${ent.value}`}
                      type="button"
                      onClick={() => {
                        const next = { ...params };
                        if (ent.entity_type.includes("ip")) next.ip = ent.value;
                        else if (ent.entity_type === "hostname") next.hostname = ent.value;
                        else if (ent.entity_type === "username") next.username = ent.value;
                        else if (ent.entity_type === "domain") next.domain = ent.value;
                        else if (ent.entity_type === "process") next.process_name = ent.value;
                        setParams(next);
                        huntMutation.mutate({
                          query: next.query || undefined,
                          ip: next.ip || undefined,
                          domain: next.domain || undefined,
                          file_hash: next.file_hash || undefined,
                          username: next.username || undefined,
                          hostname: next.hostname || undefined,
                          process_name: next.process_name || undefined,
                          event_id: next.event_id || undefined,
                          severity: next.severity || undefined,
                          environment: next.environment || undefined,
                          date_from: next.date_from ? new Date(next.date_from).toISOString() : undefined,
                          date_to: next.date_to ? new Date(next.date_to).toISOString() : undefined,
                          limit: 150
                        });
                      }}
                      className="rounded border border-line bg-panel px-2 py-1 text-[11px] font-mono text-slate-200 hover:border-cyan-500/60"
                    >
                      <span className="text-slate-400">{ent.entity_type}:</span> {ent.value} (
                      {ent.event_count})
                    </button>
                  ))}
                </div>
              </section>
            ) : null}

            <section className="soc-panel overflow-hidden">
              <header className="soc-panel-header">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                  Hunt Matches ({result.security_events.length})
                </h3>
              </header>
              <div className="max-h-[480px] overflow-auto">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Env</th>
                      <th>Classification</th>
                      <th>Summary</th>
                      <th>Source -&gt; Dest</th>
                      <th>Host / User</th>
                      <th>Severity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.security_events.map((ev) => (
                      <tr key={ev.id}>
                        <td className="whitespace-nowrap font-mono text-[11px] text-slate-400">
                          {new Date(ev.timestamp).toLocaleString()}
                        </td>
                        <td>
                          <EnvironmentBadge value={ev.environment} />
                        </td>
                        <td>
                          <ClassificationBadge value={ev.classification} />
                        </td>
                        <td className="text-slate-200">{ev.evidence_summary}</td>
                        <td className="font-mono text-[11px] text-slate-300">
                          {ev.src_ip || "-"} -&gt; {ev.dest_ip || "-"}
                        </td>
                        <td className="font-mono text-[11px] text-slate-300">
                          {ev.hostname || "-"} / {ev.username || "-"}
                        </td>
                        <td>
                          <SeverityBadge value={ev.severity} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        ) : (
          <div className="soc-panel p-8 text-center text-xs text-slate-400">
            Configure hunt filters on the left and click <strong>Execute Hunt</strong> to search correlated telemetry, IOCs, and incidents.
          </div>
        )}
      </div>
    </div>
  );
}
