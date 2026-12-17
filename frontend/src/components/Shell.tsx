import { useState } from "react";
import { Activity, LogOut, ShieldAlert, WifiOff } from "lucide-react";
import type { ReactNode } from "react";

import { logout } from "../api/cyberhunter";
import type { StreamStatusState } from "../hooks/useSocStream";
import { useAuthStore } from "../store/auth";

interface ShellProps {
  stream: StreamStatusState;
  children: ReactNode;
}

export function Shell({ stream, children }: ShellProps) {
  const user = useAuthStore((state) => state.user);
  const refreshToken = useAuthStore((state) => state.refreshToken);
  const clearSession = useAuthStore((state) => state.clearSession);
  const [isSigningOut, setIsSigningOut] = useState(false);

  async function signOut() {
    setIsSigningOut(true);
    try {
      if (refreshToken) {
        await logout(refreshToken);
      }
    } finally {
      clearSession();
      setIsSigningOut(false);
    }
  }

  const streamBadge =
    stream.status === "connected"
      ? {
          color: "border-cyan-800/70 bg-cyan-950/40 text-cyan-300",
          dot: "bg-cyan-400",
          label: "STREAM LIVE"
        }
      : stream.status === "connecting"
        ? {
            color: "border-amber-800/70 bg-amber-950/40 text-amber-300",
            dot: "bg-amber-400",
            label: "CONNECTING"
          }
        : {
            color: "border-red-800/70 bg-red-950/40 text-red-300",
            dot: "bg-red-500",
            label: "DISCONNECTED"
          };

  return (
    <div className="soc-app">
      <header className="soc-header" role="banner">
        <div className="soc-header-inner">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded border border-blue-500/40 bg-blue-950/50 text-cyan-400">
              <ShieldAlert size={18} aria-hidden="true" />
            </div>
            <div>
              <p className="text-[10px] font-bold uppercase tracking-[0.18em] text-cyan-400">
                Security Operations &amp; Threat Intelligence
              </p>
              <h1 className="text-sm font-bold tracking-wider text-slate-100">CYBERHUNTER SOC</h1>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div
              className={`flex items-center gap-2 rounded border px-2.5 py-1 text-[11px] font-semibold tracking-wider tabular-nums ${streamBadge.color}`}
              title={
                stream.error
                  ? `Stream error: ${stream.error}`
                  : `Last heartbeat: ${stream.lastHeartbeatAt ?? "pending"}`
              }
            >
              {stream.status === "disconnected" ? (
                <WifiOff size={12} aria-hidden="true" />
              ) : (
                <span className={`h-2 w-2 rounded-full ${streamBadge.dot}`} aria-hidden="true" />
              )}
              <span>{streamBadge.label}</span>
              {stream.lastLatencyMs !== null ? (
                <span className="border-l border-current/25 pl-2 text-[10px] opacity-80">
                  {stream.lastLatencyMs}ms
                </span>
              ) : null}
              {stream.lastIngestionAt ? (
                <span className="hidden border-l border-current/25 pl-2 text-[10px] opacity-80 sm:inline">
                  <Activity size={10} className="mr-1 inline" />
                  Last ingest: {new Date(stream.lastIngestionAt).toLocaleTimeString()}
                </span>
              ) : null}
            </div>

            {user ? (
              <div className="border-l border-line pl-3 text-right">
                <p className="text-xs font-semibold text-slate-100">{user.full_name}</p>
                <p className="text-[10px] uppercase tracking-wider text-slate-400">
                  {user.role.replace("_", " ")}
                </p>
              </div>
            ) : null}

            <button
              type="button"
              onClick={signOut}
              disabled={isSigningOut}
              className="inline-flex h-8 w-8 items-center justify-center rounded border border-line bg-panel text-slate-300 hover:border-red-500/60 hover:text-red-300 disabled:opacity-50"
              title={isSigningOut ? "Signing out" : "Sign out"}
              aria-label="Sign out"
            >
              <LogOut size={15} aria-hidden="true" />
            </button>
          </div>
        </div>
      </header>
      <main className="soc-main" aria-label="CYBERHUNTER SOC console">
        {children}
      </main>
    </div>
  );
}
