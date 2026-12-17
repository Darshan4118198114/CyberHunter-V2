import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Globe, Grid3X3, RefreshCw, Search, ShieldAlert } from "lucide-react";

import {
  getMitreCoverage,
  listIocs,
  listThreatIntelPluginStatus,
  listThreatIntelRecords,
  lookupThreatIntel
} from "../../api/cyberhunter";
import type { IOCType, ThreatIntelEnrichmentResult } from "../../types/cyberhunter";
import { VerdictBadge } from "../Badge";

interface ThreatIntelCentreViewProps {
  onError: (err: unknown) => void;
}

const IOC_TYPES: IOCType[] = ["ip", "domain", "url", "hash", "email"];

export function ThreatIntelCentreView({ onError }: ThreatIntelCentreViewProps) {
  const queryClient = useQueryClient();
  const [iocType, setIocType] = useState<IOCType>("ip");
  const [value, setValue] = useState("");
  const [forceRefresh, setForceRefresh] = useState(false);
  const [lookupResult, setLookupResult] = useState<ThreatIntelEnrichmentResult | null>(null);
  const [iocSearch, setIocSearch] = useState("");

  const pluginsQuery = useQuery({
    queryKey: ["intel-plugin-status"],
    queryFn: listThreatIntelPluginStatus
  });

  const recordsQuery = useQuery({
    queryKey: ["intel-records"],
    queryFn: () => listThreatIntelRecords(100)
  });

  const iocsQuery = useQuery({
    queryKey: ["iocs", iocSearch],
    queryFn: () => listIocs({ query: iocSearch || undefined })
  });

  const mitreQuery = useQuery({
    queryKey: ["mitre-coverage"],
    queryFn: getMitreCoverage
  });

  const lookupMutation = useMutation({
    mutationFn: lookupThreatIntel,
    onSuccess: (res) => {
      setLookupResult(res);
      void queryClient.invalidateQueries({ queryKey: ["intel-records"] });
      void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
    },
    onError
  });

  function submitLookup(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!value.trim()) return;
    lookupMutation.mutate({ ioc_type: iocType, value: value.trim(), force_refresh: forceRefresh });
  }

  return (
    <div className="space-y-4">
      <div className="grid gap-4 xl:grid-cols-[440px_1fr]">
        {/* Reputation Lookup Workbench */}
        <section className="soc-panel p-4 space-y-4">
          <div className="flex items-center gap-2 border-b border-line pb-2.5">
            <Globe size={15} className="text-cyan-400" />
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
              IOC Reputation &amp; Enrichment Lookup
            </h3>
          </div>

          <form onSubmit={submitLookup} className="space-y-3 text-xs">
            <div className="grid grid-cols-[120px_1fr] gap-2">
              <select
                value={iocType}
                onChange={(e) => setIocType(e.target.value as IOCType)}
                className="rounded border border-line px-2 py-2"
              >
                {IOC_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t.toUpperCase()}
                  </option>
                ))}
              </select>
              <input
                value={value}
                onChange={(e) => setValue(e.target.value)}
                placeholder="e.g. 203.0.113.10, malware.example, SHA256..."
                className="rounded border border-line px-3 py-2 font-mono"
                required
              />
            </div>

            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={forceRefresh}
                  onChange={(e) => setForceRefresh(e.target.checked)}
                />
                Bypass cache (force live provider query)
              </label>
              <button
                type="submit"
                disabled={lookupMutation.isPending}
                className="inline-flex items-center gap-1.5 rounded bg-blue-600 px-3.5 py-1.5 font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
              >
                <RefreshCw size={13} className={lookupMutation.isPending ? "animate-spin" : ""} />
                Enrich IOC
              </button>
            </div>
          </form>

          {lookupResult ? (
            <div className="space-y-3 rounded border border-line bg-panel p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-slate-100 break-all">
                  {lookupResult.normalized_value}
                </span>
                <VerdictBadge value={lookupResult.aggregated_verdict} />
              </div>
              <p className="text-[11px] text-slate-400">
                Aggregated Confidence: {lookupResult.aggregated_confidence}% | Source Reliability:{" "}
                {lookupResult.source_reliability}/100
              </p>
              <div className="space-y-2">
                {lookupResult.provider_results.map((pr) => (
                  <div
                    key={pr.provider}
                    className="rounded border border-line bg-surface p-2 text-[11px]"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-200">{pr.provider}</span>
                      <div className="flex items-center gap-1.5">
                        <span className="text-[10px] text-slate-400">({pr.status})</span>
                        <VerdictBadge value={pr.verdict} />
                      </div>
                    </div>
                    <p className="mt-1 text-slate-400">
                      Conf: {pr.confidence}% | Reliability: {pr.source_reliability}% | Fresh:{" "}
                      {pr.is_fresh ? "Yes" : "Expired"}
                    </p>
                    <pre className="mt-1 overflow-x-auto text-[10px] text-slate-300">
                      {JSON.stringify(pr.attributes)}
                    </pre>
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          {/* Configured Providers Status */}
          <div className="border-t border-line pt-3">
            <p className="mb-2 text-[10px] font-bold uppercase tracking-wider text-slate-400">
              Threat Intelligence Providers
            </p>
            <div className="space-y-1.5">
              {(pluginsQuery.data ?? []).map((p) => (
                <div
                  key={p.name}
                  className="flex items-center justify-between rounded border border-line bg-panel px-2.5 py-1.5 text-xs"
                >
                  <div>
                    <span className="font-semibold text-slate-200">{p.name}</span>
                    <p className="text-[10px] text-slate-400">{p.description}</p>
                  </div>
                  <span
                    className={`ml-2 shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                      p.configured
                        ? "bg-emerald-950/60 text-emerald-300"
                        : "bg-slate-800 text-slate-400"
                    }`}
                  >
                    {p.configured ? "Configured" : "Key Missing"}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Cached Enrichments & Extracted Case IOCs */}
        <div className="space-y-4">
          <section className="soc-panel overflow-hidden">
            <header className="soc-panel-header">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                Indicator Enrichment Cache &amp; Freshness ({recordsQuery.data?.length ?? 0})
              </h3>
            </header>
            <div className="max-h-64 overflow-auto">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Indicator</th>
                    <th>Type</th>
                    <th>Provider</th>
                    <th>Verdict</th>
                    <th>Conf</th>
                    <th>Reliability</th>
                    <th>Freshness</th>
                  </tr>
                </thead>
                <tbody>
                  {!recordsQuery.data?.length ? (
                    <tr>
                      <td colSpan={7} className="py-6 text-center text-slate-500">
                        Run an IOC lookup above to populate enrichment records.
                      </td>
                    </tr>
                  ) : (
                    recordsQuery.data.map((r) => (
                      <tr key={r.id}>
                        <td className="font-mono text-xs text-slate-200">{r.normalized_value}</td>
                        <td className="uppercase text-[11px] text-slate-400">{r.ioc_type}</td>
                        <td className="text-slate-300">{r.provider}</td>
                        <td>
                          <VerdictBadge value={r.verdict} />
                        </td>
                        <td className="font-mono tabular-nums">{r.confidence}%</td>
                        <td className="font-mono tabular-nums">{r.source_reliability}%</td>
                        <td className="text-[11px]">
                          {r.is_fresh ? (
                            <span className="text-cyan-400">Fresh</span>
                          ) : (
                            <span className="text-amber-400">Expired</span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <section className="soc-panel overflow-hidden">
            <header className="soc-panel-header">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                Extracted IOC Database ({iocsQuery.data?.length ?? 0})
              </h3>
              <div className="relative w-56">
                <Search size={12} className="absolute left-2.5 top-2 text-slate-400" />
                <input
                  value={iocSearch}
                  onChange={(e) => setIocSearch(e.target.value)}
                  placeholder="Filter IOCs..."
                  className="w-full rounded border border-line py-1 pl-7 pr-2 text-xs"
                />
              </div>
            </header>
            <div className="max-h-56 overflow-auto">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Value</th>
                    <th>Type</th>
                    <th>Source</th>
                    <th>Confidence</th>
                    <th>Last Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {(iocsQuery.data ?? []).map((ioc) => (
                    <tr
                      key={ioc.id}
                      className="cursor-pointer"
                      onClick={() => {
                        if (IOC_TYPES.includes(ioc.ioc_type)) {
                          setIocType(ioc.ioc_type);
                          setValue(ioc.normalized_value);
                        }
                      }}
                    >
                      <td className="font-mono text-xs text-cyan-300">{ioc.value}</td>
                      <td className="uppercase text-[11px] text-slate-400">{ioc.ioc_type}</td>
                      <td className="text-slate-300">{ioc.source}</td>
                      <td className="font-mono tabular-nums">{ioc.confidence}%</td>
                      <td className="text-xs text-slate-400">
                        {ioc.last_seen_at ? new Date(ioc.last_seen_at).toLocaleString() : "-"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>

      {/* MITRE ATT&CK Coverage & Detection Gaps (Module G) */}
      <section className="soc-panel overflow-hidden">
        <header className="soc-panel-header">
          <div className="flex items-center gap-2">
            <Grid3X3 size={14} className="text-blue-400" />
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
              MITRE ATT&amp;CK Coverage Matrix &amp; Detection Gaps
            </h3>
          </div>
          <span className="font-mono text-xs text-cyan-300">
            {mitreQuery.data?.covered_techniques ?? 0}/{mitreQuery.data?.total_techniques ?? 0} covered (
            {mitreQuery.data?.coverage_percentage ?? 0}%)
          </span>
        </header>

        <div className="grid gap-4 p-4 lg:grid-cols-[1fr_340px]">
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {(mitreQuery.data?.items ?? []).map((item) => (
              <article
                key={item.technique_id}
                className={`rounded border p-3 text-xs ${
                  item.covered
                    ? "border-line bg-panel"
                    : "border-amber-800/50 bg-amber-950/20"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-bold text-cyan-400">{item.technique_id}</span>
                  <span className="text-[10px] uppercase text-slate-400">{item.tactic}</span>
                </div>
                <p className="mt-1 font-semibold text-slate-100">{item.name}</p>
                <p className="mt-1 text-[11px] text-slate-400">
                  Rules: {item.detection_rules.join(", ") || "None (Detection Gap)"}
                </p>
                <div className="mt-2 flex items-center justify-between text-[10px] text-slate-300">
                  <span>Events: {item.event_hits} | Obs: {item.observation_hits}</span>
                  {item.covered ? (
                    <CheckCircle2 size={13} className="text-emerald-400" />
                  ) : (
                    <ShieldAlert size={13} className="text-amber-400" />
                  )}
                </div>
              </article>
            ))}
          </div>

          <aside className="rounded border border-amber-800/40 bg-panel p-3 text-xs">
            <h4 className="font-bold uppercase tracking-wider text-amber-300">
              Identified Detection Gaps ({mitreQuery.data?.detection_gaps.length ?? 0})
            </h4>
            <ul className="mt-2 space-y-2 text-[11px] text-slate-300">
              {(mitreQuery.data?.detection_gaps ?? []).length === 0 ? (
                <li className="text-slate-400">All seeded ATT&amp;CK techniques have mapped rules.</li>
              ) : (
                mitreQuery.data?.detection_gaps.map((gap) => (
                  <li key={gap} className="rounded border border-line bg-surface p-2">
                    {gap}
                  </li>
                ))
              )}
            </ul>
          </aside>
        </div>
      </section>
    </div>
  );
}
