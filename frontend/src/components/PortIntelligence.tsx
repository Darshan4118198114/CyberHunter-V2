import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Globe,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
  XCircle
} from "lucide-react";

import {
  acknowledgePortAlert,
  createPortBaseline,
  deletePortBaseline,
  getPortOverview,
  listMonitoredHosts,
  listPortAlerts,
  listPortBaselines,
  listPortEvents,
  listPorts,
  triggerPortScan
} from "../api/cyberhunter";
import { SeverityBadge } from "./Badge";
import type {
  BaselineStatus,
  ExposureLevel,
  PortAlertRecord,
  PortBaselineRecord,
  PortEventRecord,
  PortObservationRecord,
  PortProtocol,
  RiskLevel
} from "../types/cyberhunter";

interface PortIntelligenceProps {
  canWrite: boolean;
}

export function PortIntelligence({ canWrite }: PortIntelligenceProps) {
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<"ports" | "baselines" | "alerts">("ports");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedHostId, setSelectedHostId] = useState<string>("");
  const [protocolFilter, setProtocolFilter] = useState<string>("");
  const [exposureFilter, setExposureFilter] = useState<string>("");
  const [riskFilter, setRiskFilter] = useState<string>("");
  const [baselineFilter, setBaselineFilter] = useState<string>("");
  const [inspectingPort, setInspectingPort] = useState<PortObservationRecord | null>(null);
  const [showAddBaselineModal, setShowAddBaselineModal] = useState(false);

  // Queries
  const overviewQuery = useQuery({
    queryKey: ["port-overview"],
    queryFn: getPortOverview,
    refetchInterval: 15_000
  });

  const hostsQuery = useQuery({
    queryKey: ["monitored-hosts"],
    queryFn: listMonitoredHosts
  });

  const portsQuery = useQuery({
    queryKey: [
      "port-observations",
      selectedHostId,
      protocolFilter,
      exposureFilter,
      riskFilter,
      baselineFilter
    ],
    queryFn: () =>
      listPorts({
        hostId: selectedHostId || undefined,
        protocol: (protocolFilter as PortProtocol) || undefined,
        exposure: (exposureFilter as ExposureLevel) || undefined,
        riskLevel: (riskFilter as RiskLevel) || undefined,
        baselineStatus: (baselineFilter as BaselineStatus) || undefined
      }),
    refetchInterval: 15_000
  });

  const baselinesQuery = useQuery({
    queryKey: ["port-baselines", selectedHostId],
    queryFn: () => listPortBaselines({ hostId: selectedHostId || undefined }),
    enabled: activeTab === "baselines"
  });

  const alertsQuery = useQuery({
    queryKey: ["port-alerts", selectedHostId],
    queryFn: () => listPortAlerts({ hostId: selectedHostId || undefined }),
    enabled: activeTab === "alerts",
    refetchInterval: 10_000
  });

  const eventsQuery = useQuery({
    queryKey: ["port-events", selectedHostId],
    queryFn: () => listPortEvents({ hostId: selectedHostId || undefined }),
    enabled: activeTab === "alerts",
    refetchInterval: 10_000
  });

  // Mutations
  const scanMutation = useMutation({
    mutationFn: () => triggerPortScan(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["port-overview"] });
      queryClient.invalidateQueries({ queryKey: ["port-observations"] });
      queryClient.invalidateQueries({ queryKey: ["port-alerts"] });
      queryClient.invalidateQueries({ queryKey: ["port-events"] });
      queryClient.invalidateQueries({ queryKey: ["monitored-hosts"] });
    }
  });

  const ackAlertMutation = useMutation({
    mutationFn: (alertId: string) => acknowledgePortAlert(alertId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["port-alerts"] });
      queryClient.invalidateQueries({ queryKey: ["port-overview"] });
    }
  });

  const deleteBaselineMutation = useMutation({
    mutationFn: (baselineId: string) => deletePortBaseline(baselineId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["port-baselines"] });
      queryClient.invalidateQueries({ queryKey: ["port-observations"] });
      queryClient.invalidateQueries({ queryKey: ["port-overview"] });
    }
  });

  const createBaselineMutation = useMutation({
    mutationFn: (payload: {
      protocol: PortProtocol;
      port: number;
      address_pattern?: string;
      process_name_pattern?: string;
      service_name?: string;
      is_allowed: boolean;
      description: string;
    }) => createPortBaseline({ ...payload, host_id: selectedHostId || null }),
    onSuccess: () => {
      setShowAddBaselineModal(false);
      queryClient.invalidateQueries({ queryKey: ["port-baselines"] });
      queryClient.invalidateQueries({ queryKey: ["port-observations"] });
      queryClient.invalidateQueries({ queryKey: ["port-overview"] });
    }
  });

  // Filtered Ports
  const filteredPorts = (portsQuery.data || []).filter((p) => {
    if (!searchQuery) return true;
    const q = searchQuery.toLowerCase();
    return (
      p.port.toString().includes(q) ||
      p.service_name.toLowerCase().includes(q) ||
      p.process_name.toLowerCase().includes(q) ||
      p.address.toLowerCase().includes(q) ||
      p.protocol.toLowerCase().includes(q)
    );
  });

  const overview = overviewQuery.data;

  return (
    <div className="space-y-6">
      {/* Overview Metric KPI Cards */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 lg:grid-cols-8">
        <div className="rounded-lg border border-line bg-surface p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted">Listening</p>
          <p className="mt-1 text-2xl font-bold text-ink">{overview?.total_listening_ports ?? 0}</p>
          <p className="mt-1 text-xs text-muted">Across {overview?.total_hosts ?? 0} hosts</p>
        </div>
        <div className="rounded-lg border border-line bg-surface p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted">TCP Ports</p>
          <p className="mt-1 text-2xl font-bold text-ink">{overview?.tcp_ports ?? 0}</p>
          <p className="mt-1 text-xs text-muted">Active listeners</p>
        </div>
        <div className="rounded-lg border border-line bg-surface p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted">UDP Sockets</p>
          <p className="mt-1 text-2xl font-bold text-ink">{overview?.udp_ports ?? 0}</p>
          <p className="mt-1 text-xs text-muted">Bound endpoints</p>
        </div>
        <div className="rounded-lg border border-line bg-surface p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted">New (24h)</p>
          <p className="mt-1 text-2xl font-bold text-indigo-600 dark:text-indigo-400">
            {overview?.new_ports_24h ?? 0}
          </p>
          <p className="mt-1 text-xs text-muted">Recent discovery</p>
        </div>
        <div className="rounded-lg border border-line bg-surface p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted">Unexpected</p>
          <p className="mt-1 text-2xl font-bold text-amber-600 dark:text-amber-400">
            {overview?.unexpected_ports ?? 0}
          </p>
          <p className="mt-1 text-xs text-muted">Baseline anomaly</p>
        </div>
        <div className="rounded-lg border border-line bg-surface p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted">High Risk</p>
          <p className="mt-1 text-2xl font-bold text-orange-600 dark:text-orange-400">
            {overview?.high_risk_ports ?? 0}
          </p>
          <p className="mt-1 text-xs text-muted">Score 50-74</p>
        </div>
        <div className="rounded-lg border border-line bg-surface p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted">Critical Risk</p>
          <p className="mt-1 text-2xl font-bold text-rose-600 dark:text-rose-400">
            {overview?.critical_risk_ports ?? 0}
          </p>
          <p className="mt-1 text-xs text-muted">Score 75+</p>
        </div>
        <div className="rounded-lg border border-line bg-surface p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted">Alerts</p>
          <p className="mt-1 text-2xl font-bold text-rose-600 dark:text-rose-400">
            {overview?.unacknowledged_alerts ?? 0}
          </p>
          <p className="mt-1 text-xs text-muted">Pending review</p>
        </div>
      </div>

      {/* Control Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line pb-4">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setActiveTab("ports")}
            className={`rounded-md px-3.5 py-1.5 text-sm font-medium transition-colors ${
              activeTab === "ports"
                ? "bg-indigo-600 text-white shadow-sm"
                : "bg-surface text-muted hover:text-ink"
            }`}
          >
            Active Ports ({portsQuery.data?.length ?? 0})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("baselines")}
            className={`rounded-md px-3.5 py-1.5 text-sm font-medium transition-colors ${
              activeTab === "baselines"
                ? "bg-indigo-600 text-white shadow-sm"
                : "bg-surface text-muted hover:text-ink"
            }`}
          >
            Security Baselines
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("alerts")}
            className={`flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-sm font-medium transition-colors ${
              activeTab === "alerts"
                ? "bg-indigo-600 text-white shadow-sm"
                : "bg-surface text-muted hover:text-ink"
            }`}
          >
            Alerts & Events
            {(overview?.unacknowledged_alerts ?? 0) > 0 ? (
              <span className="rounded-full bg-rose-500 px-1.5 py-0.5 text-xs text-white">
                {overview?.unacknowledged_alerts}
              </span>
            ) : null}
          </button>
        </div>

        <div className="flex items-center gap-3">
          {hostsQuery.data && hostsQuery.data.length > 1 ? (
            <select
              value={selectedHostId}
              onChange={(e) => setSelectedHostId(e.target.value)}
              className="rounded-md border border-line bg-surface px-3 py-1.5 text-sm text-ink focus:outline-none focus:ring-1 focus:ring-indigo-500"
            >
              <option value="">All Monitored Hosts</option>
              {hostsQuery.data.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.hostname} ({h.os_type})
                </option>
              ))}
            </select>
          ) : null}

          {canWrite ? (
            <button
              type="button"
              onClick={() => scanMutation.mutate()}
              disabled={scanMutation.isPending}
              className="flex items-center gap-2 rounded-md bg-indigo-600 px-3.5 py-1.5 text-sm font-medium text-white shadow-sm hover:bg-indigo-700 disabled:opacity-50"
            >
              <RefreshCw size={14} className={scanMutation.isPending ? "animate-spin" : ""} />
              {scanMutation.isPending ? "Scanning Host..." : "Scan Local Host"}
            </button>
          ) : null}
        </div>
      </div>

      {/* TAB 1: ACTIVE PORTS */}
      {activeTab === "ports" && (
        <div className="space-y-4">
          {/* Filters */}
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="absolute left-3 top-2.5 text-muted" size={16} />
              <input
                type="text"
                placeholder="Search ports, services, processes, IP..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full rounded-md border border-line bg-surface py-2 pl-9 pr-4 text-sm text-ink placeholder-muted focus:outline-none focus:ring-1 focus:ring-indigo-500"
              />
            </div>
            <select
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value)}
              className="rounded-md border border-line bg-surface px-3 py-2 text-sm text-ink"
            >
              <option value="">All Protocols</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
            <select
              value={exposureFilter}
              onChange={(e) => setExposureFilter(e.target.value)}
              className="rounded-md border border-line bg-surface px-3 py-2 text-sm text-ink"
            >
              <option value="">All Exposure Tiers</option>
              <option value="locally_accessible">Locally Accessible</option>
              <option value="network_accessible">Network Accessible</option>
              <option value="internet_exposed">Internet Exposed</option>
            </select>
            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
              className="rounded-md border border-line bg-surface px-3 py-2 text-sm text-ink"
            >
              <option value="">All Risk Levels</option>
              <option value="low">Low (0-24)</option>
              <option value="medium">Medium (25-49)</option>
              <option value="high">High (50-74)</option>
              <option value="critical">Critical (75-100)</option>
            </select>
            <select
              value={baselineFilter}
              onChange={(e) => setBaselineFilter(e.target.value)}
              className="rounded-md border border-line bg-surface px-3 py-2 text-sm text-ink"
            >
              <option value="">All Baseline States</option>
              <option value="approved">Approved</option>
              <option value="expected">Expected</option>
              <option value="unexpected">Unexpected</option>
              <option value="violation">Violation</option>
            </select>
          </div>

          {/* Port Table */}
          <div className="overflow-x-auto rounded-lg border border-line bg-surface shadow-sm">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-line bg-surface-alt text-xs uppercase text-muted">
                <tr>
                  <th className="px-4 py-3">Port / Proto</th>
                  <th className="px-4 py-3">Address</th>
                  <th className="px-4 py-3">Service</th>
                  <th className="px-4 py-3">Process (PID)</th>
                  <th className="px-4 py-3">Exposure</th>
                  <th className="px-4 py-3">Baseline</th>
                  <th className="px-4 py-3">Risk Score</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {filteredPorts.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-8 text-center text-muted">
                      {portsQuery.isLoading ? "Loading port telemetry..." : "No listening ports found matching the criteria."}
                    </td>
                  </tr>
                ) : (
                  filteredPorts.map((port) => (
                    <tr
                      key={port.id}
                      className="hover:bg-surface-alt/50 transition-colors cursor-pointer"
                      onClick={() => setInspectingPort(port)}
                    >
                      <td className="px-4 py-3 font-semibold text-ink">
                        <span className="font-mono text-indigo-600 dark:text-indigo-400">
                          {port.port}
                        </span>
                        <span className="ml-1 text-xs uppercase text-muted">/{port.protocol}</span>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-ink">{port.address}</td>
                      <td className="px-4 py-3">
                        <div className="font-medium text-ink">{port.service_name}</div>
                        <div className="text-xs text-muted capitalize">{port.service_confidence} confidence</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-ink">
                        {port.process_name}
                        {port.process_id ? (
                          <span className="ml-1 text-muted">({port.process_id})</span>
                        ) : null}
                      </td>
                      <td className="px-4 py-3">
                        <ExposureBadge exposure={port.exposure} />
                      </td>
                      <td className="px-4 py-3">
                        <BaselineBadge status={port.baseline_status} />
                      </td>
                      <td className="px-4 py-3">
                        <RiskScoreBadge score={port.risk_score} level={port.risk_level} />
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setInspectingPort(port);
                          }}
                          className="rounded px-2.5 py-1 text-xs font-medium text-indigo-600 hover:bg-indigo-50 dark:hover:bg-indigo-950/50"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: SECURITY BASELINES */}
      {activeTab === "baselines" && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-base font-semibold text-ink">Approved Port Baseline Rules</h3>
              <p className="text-xs text-muted">
                Define ports and services authorized to listen across host environments.
              </p>
            </div>
            {canWrite ? (
              <button
                type="button"
                onClick={() => setShowAddBaselineModal(true)}
                className="flex items-center gap-1.5 rounded-md bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700"
              >
                <Plus size={14} /> Add Baseline Rule
              </button>
            ) : null}
          </div>

          <div className="overflow-x-auto rounded-lg border border-line bg-surface shadow-sm">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-line bg-surface-alt text-xs uppercase text-muted">
                <tr>
                  <th className="px-4 py-3">Port / Proto</th>
                  <th className="px-4 py-3">Binding Pattern</th>
                  <th className="px-4 py-3">Process Pattern</th>
                  <th className="px-4 py-3">Service</th>
                  <th className="px-4 py-3">Policy</th>
                  <th className="px-4 py-3">Description</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {(baselinesQuery.data || []).length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-8 text-center text-muted">
                      No baseline rules configured. Click "Add Baseline Rule" to establish security expectations.
                    </td>
                  </tr>
                ) : (
                  (baselinesQuery.data || []).map((rule) => (
                    <tr key={rule.id} className="hover:bg-surface-alt/50">
                      <td className="px-4 py-3 font-mono font-semibold text-ink">
                        {rule.port}/{rule.protocol.toUpperCase()}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-ink">
                        {rule.address_pattern || "*"}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-ink">
                        {rule.process_name_pattern || "*"}
                      </td>
                      <td className="px-4 py-3 text-ink">{rule.service_name || "Any"}</td>
                      <td className="px-4 py-3">
                        {rule.is_allowed ? (
                          <span className="inline-flex items-center gap-1 rounded bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-300">
                            <CheckCircle2 size={12} /> Allowed
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded bg-rose-50 px-2 py-0.5 text-xs font-medium text-rose-700 dark:bg-rose-950/50 dark:text-rose-300">
                            <XCircle size={12} /> Denied
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-xs text-muted">{rule.description}</td>
                      <td className="px-4 py-3 text-right">
                        {canWrite ? (
                          <button
                            type="button"
                            onClick={() => deleteBaselineMutation.mutate(rule.id)}
                            className="rounded p-1 text-muted hover:text-rose-600"
                            title="Delete rule"
                          >
                            <Trash2 size={14} />
                          </button>
                        ) : null}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: ALERTS & CHANGE EVENTS */}
      {activeTab === "alerts" && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          {/* Active Alerts */}
          <div className="space-y-3">
            <h3 className="text-base font-semibold text-ink flex items-center gap-2">
              <ShieldAlert size={18} className="text-rose-500" />
              Exposure Alerts ({alertsQuery.data?.length ?? 0})
            </h3>
            <div className="space-y-2">
              {(alertsQuery.data || []).length === 0 ? (
                <p className="rounded-lg border border-line bg-surface p-6 text-center text-sm text-muted">
                  No active exposure alerts. Host attack surface matches baseline.
                </p>
              ) : (
                (alertsQuery.data || []).map((alert) => (
                  <div
                    key={alert.id}
                    className={`rounded-lg border p-4 shadow-sm transition-colors ${
                      alert.is_acknowledged
                        ? "border-line bg-surface opacity-60"
                        : "border-rose-200 bg-rose-50/50 dark:border-rose-900/50 dark:bg-rose-950/20"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <div className="flex items-center gap-2">
                          <SeverityBadge value={alert.severity} />
                          <h4 className="text-sm font-semibold text-ink">{alert.title}</h4>
                        </div>

                        <p className="mt-1 text-xs text-ink">{alert.description}</p>
                        <p className="mt-2 text-xs text-muted">
                          {new Date(alert.created_at).toLocaleString()}
                        </p>
                      </div>
                      {!alert.is_acknowledged && canWrite ? (
                        <button
                          type="button"
                          onClick={() => ackAlertMutation.mutate(alert.id)}
                          className="rounded bg-white px-2.5 py-1 text-xs font-medium text-ink shadow-sm border border-line hover:bg-surface-alt"
                        >
                          Acknowledge
                        </button>
                      ) : (
                        <span className="text-xs text-muted">Acknowledged</span>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Change Events Stream */}
          <div className="space-y-3">
            <h3 className="text-base font-semibold text-ink flex items-center gap-2">
              <Terminal size={18} className="text-indigo-500" />
              Port State Transitions ({eventsQuery.data?.length ?? 0})
            </h3>
            <div className="space-y-2 max-h-[500px] overflow-y-auto pr-1">
              {(eventsQuery.data || []).length === 0 ? (
                <p className="rounded-lg border border-line bg-surface p-6 text-center text-sm text-muted">
                  No port transition events recorded.
                </p>
              ) : (
                (eventsQuery.data || []).map((event) => (
                  <div
                    key={event.id}
                    className="rounded-lg border border-line bg-surface p-3 text-xs shadow-sm font-mono"
                  >
                    <div className="flex items-center justify-between text-muted">
                      <span className="font-semibold text-indigo-600 dark:text-indigo-400">
                        {event.event_type.toUpperCase()}
                      </span>
                      <span>{new Date(event.event_time).toLocaleTimeString()}</span>
                    </div>
                    <p className="mt-1 text-ink">
                      Port <strong>{event.port}/{event.protocol.toUpperCase()}</strong> ({event.service_name}) on {event.address}
                    </p>
                    <p className="text-muted">Process: {event.process_name} (PID: {event.process_id ?? "unknown"})</p>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* PORT INSPECTOR MODAL / DRAWER */}
      {inspectingPort && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="relative w-full max-w-2xl rounded-xl border border-line bg-surface p-6 shadow-xl max-h-[90vh] overflow-y-auto">
            <button
              type="button"
              onClick={() => setInspectingPort(null)}
              className="absolute right-4 top-4 rounded p-1 text-muted hover:text-ink"
            >
              <X size={18} />
            </button>

            <div className="flex items-center gap-3">
              <div className="rounded-lg bg-indigo-50 p-3 dark:bg-indigo-950/50">
                <Globe size={24} className="text-indigo-600 dark:text-indigo-400" />
              </div>
              <div>
                <h3 className="text-lg font-bold text-ink">
                  Port {inspectingPort.port}/{inspectingPort.protocol.toUpperCase()} Detail
                </h3>
                <p className="text-xs text-muted">
                  Socket binding on {inspectingPort.address} &middot; Status: {inspectingPort.state}
                </p>
              </div>
            </div>

            <div className="mt-6 grid grid-cols-2 gap-4 text-sm">
              <div className="rounded-lg border border-line bg-surface-alt/50 p-3">
                <span className="text-xs font-medium text-muted">Identified Service</span>
                <p className="font-semibold text-ink">{inspectingPort.service_name}</p>
                <p className="text-xs text-muted capitalize">Confidence: {inspectingPort.service_confidence}</p>
              </div>

              <div className="rounded-lg border border-line bg-surface-alt/50 p-3">
                <span className="text-xs font-medium text-muted">Owning Process</span>
                <p className="font-mono font-semibold text-ink">{inspectingPort.process_name}</p>
                <p className="text-xs font-mono text-muted">PID: {inspectingPort.process_id ?? "UNKNOWN"}</p>
              </div>

              <div className="rounded-lg border border-line bg-surface-alt/50 p-3">
                <span className="text-xs font-medium text-muted">Reachability & Exposure</span>
                <div className="mt-1">
                  <ExposureBadge exposure={inspectingPort.exposure} />
                </div>
              </div>

              <div className="rounded-lg border border-line bg-surface-alt/50 p-3">
                <span className="text-xs font-medium text-muted">Baseline Policy</span>
                <div className="mt-1">
                  <BaselineBadge status={inspectingPort.baseline_status} />
                </div>
              </div>
            </div>

            {inspectingPort.executable_path && (
              <div className="mt-3 rounded-lg border border-line bg-surface-alt/50 p-3 text-xs font-mono text-ink">
                <span className="text-muted block">Executable Path:</span>
                <span className="break-all">{inspectingPort.executable_path}</span>
              </div>
            )}

            {/* Explainable Risk Breakdown */}
            <div className="mt-6 rounded-lg border border-line bg-surface-alt/30 p-4">
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-semibold text-ink flex items-center gap-2">
                  <Shield size={16} className="text-indigo-600" />
                  Risk Assessment Breakdown
                </h4>
                <RiskScoreBadge score={inspectingPort.risk_score} level={inspectingPort.risk_level} />
              </div>

              <ul className="mt-3 space-y-1.5 text-xs text-ink font-mono">
                {inspectingPort.risk_reasons.map((reason, idx) => (
                  <li key={idx} className="flex items-center gap-2">
                    <span className="text-indigo-500">&bull;</span>
                    <span>{reason}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* Timeline */}
            <div className="mt-4 flex items-center justify-between text-xs text-muted border-t border-line pt-3">
              <span>First Seen: {new Date(inspectingPort.first_seen_at).toLocaleString()}</span>
              <span>Last Seen: {new Date(inspectingPort.last_seen_at).toLocaleString()}</span>
            </div>

            {/* Actions */}
            <div className="mt-6 flex items-center justify-end gap-3">
              {canWrite && inspectingPort.baseline_status === "unexpected" && (
                <button
                  type="button"
                  onClick={() => {
                    createBaselineMutation.mutate({
                      protocol: inspectingPort.protocol,
                      port: inspectingPort.port,
                      address_pattern: inspectingPort.address,
                      process_name_pattern: inspectingPort.process_name,
                      service_name: inspectingPort.service_name,
                      is_allowed: true,
                      description: `Approved service ${inspectingPort.service_name} on port ${inspectingPort.port}`
                    });
                    setInspectingPort(null);
                  }}
                  className="rounded-md bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-700"
                >
                  Approve into Baseline
                </button>
              )}
              <button
                type="button"
                onClick={() => setInspectingPort(null)}
                className="rounded-md border border-line px-3.5 py-1.5 text-xs font-medium text-ink hover:bg-surface-alt"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ADD BASELINE RULE MODAL */}
      {showAddBaselineModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="relative w-full max-w-md rounded-xl border border-line bg-surface p-6 shadow-xl">
            <button
              type="button"
              onClick={() => setShowAddBaselineModal(false)}
              className="absolute right-4 top-4 rounded p-1 text-muted hover:text-ink"
            >
              <X size={18} />
            </button>

            <h3 className="text-base font-bold text-ink">Add Security Baseline Rule</h3>
            <p className="text-xs text-muted mt-1">
              Define an approved or prohibited port expectation rule.
            </p>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                const formData = new FormData(e.currentTarget);
                createBaselineMutation.mutate({
                  protocol: formData.get("protocol") as PortProtocol,
                  port: parseInt(formData.get("port") as string, 10),
                  address_pattern: (formData.get("address_pattern") as string) || undefined,
                  process_name_pattern: (formData.get("process_name_pattern") as string) || undefined,
                  service_name: (formData.get("service_name") as string) || undefined,
                  is_allowed: formData.get("is_allowed") === "true",
                  description: formData.get("description") as string
                });
              }}
              className="mt-4 space-y-3 text-sm"
            >
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-muted">Protocol</label>
                  <select
                    name="protocol"
                    className="mt-1 w-full rounded-md border border-line bg-surface px-3 py-1.5 text-sm text-ink"
                  >
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-muted">Port Number</label>
                  <input
                    type="number"
                    name="port"
                    required
                    min={1}
                    max={65535}
                    placeholder="e.g. 443"
                    className="mt-1 w-full rounded-md border border-line bg-surface px-3 py-1.5 text-sm text-ink"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-muted">Address Pattern (glob)</label>
                <input
                  type="text"
                  name="address_pattern"
                  placeholder="e.g. 127.0.0.1 or *"
                  className="mt-1 w-full rounded-md border border-line bg-surface px-3 py-1.5 text-sm text-ink"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-muted">Process Name Pattern</label>
                <input
                  type="text"
                  name="process_name_pattern"
                  placeholder="e.g. mysqld or nginx*"
                  className="mt-1 w-full rounded-md border border-line bg-surface px-3 py-1.5 text-sm text-ink"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-muted">Policy Action</label>
                <select
                  name="is_allowed"
                  className="mt-1 w-full rounded-md border border-line bg-surface px-3 py-1.5 text-sm text-ink"
                >
                  <option value="true">Allowed / Approved</option>
                  <option value="false">Prohibited / Violation</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-muted">Description / Reason</label>
                <textarea
                  name="description"
                  rows={2}
                  placeholder="e.g. Approved production HTTPS ingress"
                  className="mt-1 w-full rounded-md border border-line bg-surface px-3 py-1.5 text-sm text-ink"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAddBaselineModal(false)}
                  className="rounded-md border border-line px-3 py-1.5 text-xs font-medium text-ink hover:bg-surface-alt"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={createBaselineMutation.isPending}
                  className="rounded-md bg-indigo-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
                >
                  {createBaselineMutation.isPending ? "Saving..." : "Save Baseline Rule"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Helper Badges
// ---------------------------------------------------------------------------

function ExposureBadge({ exposure }: { exposure: ExposureLevel }) {
  switch (exposure) {
    case "locally_accessible":
      return (
        <span className="inline-flex items-center gap-1 rounded bg-zinc-100 px-2 py-0.5 text-xs font-medium text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
          <Lock size={10} /> Localhost
        </span>
      );
    case "network_accessible":
      return (
        <span className="inline-flex items-center gap-1 rounded bg-blue-50 px-2 py-0.5 text-xs font-medium text-blue-700 dark:bg-blue-950/50 dark:text-blue-300">
          <Globe size={10} /> Network Exposed
        </span>
      );
    case "internet_exposed":
      return (
        <span className="inline-flex items-center gap-1 rounded bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-700 dark:bg-amber-950/50 dark:text-amber-300">
          <Globe size={10} /> Internet Exposed
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center rounded bg-zinc-100 px-2 py-0.5 text-xs font-medium text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400">
          Unknown
        </span>
      );
  }
}

function BaselineBadge({ status }: { status: BaselineStatus }) {
  switch (status) {
    case "approved":
      return (
        <span className="inline-flex items-center gap-1 rounded bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-300">
          <ShieldCheck size={10} /> Approved
        </span>
      );
    case "expected":
      return (
        <span className="inline-flex items-center gap-1 rounded bg-blue-50 px-2 py-0.5 text-xs font-medium text-blue-700 dark:bg-blue-950/50 dark:text-blue-300">
          <CheckCircle2 size={10} /> Expected
        </span>
      );
    case "unexpected":
      return (
        <span className="inline-flex items-center gap-1 rounded bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-700 dark:bg-amber-950/50 dark:text-amber-300">
          <AlertTriangle size={10} /> Unexpected
        </span>
      );
    case "violation":
      return (
        <span className="inline-flex items-center gap-1 rounded bg-rose-50 px-2 py-0.5 text-xs font-medium text-rose-700 dark:bg-rose-950/50 dark:text-rose-300">
          <ShieldAlert size={10} /> Violation
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center rounded bg-zinc-100 px-2 py-0.5 text-xs font-medium text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400">
          Unclassified
        </span>
      );
  }
}

function RiskScoreBadge({ score, level }: { score: number; level: RiskLevel }) {
  let color = "bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300";
  if (level === "medium") {
    color = "bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-950/50 dark:text-amber-300";
  } else if (level === "high") {
    color = "bg-orange-50 text-orange-700 border-orange-200 dark:bg-orange-950/50 dark:text-orange-300";
  } else if (level === "critical") {
    color = "bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-950/50 dark:text-rose-300";
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-bold ${color}`}
    >
      <span>{score}</span>
      <span className="uppercase text-[10px] opacity-80">{level}</span>
    </span>
  );
}
