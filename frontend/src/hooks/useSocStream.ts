import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";

import { useAuthStore } from "../store/auth";

export type StreamConnectionState = "connecting" | "connected" | "disconnected";

export interface StreamStatusState {
  status: StreamConnectionState;
  lastHeartbeatAt: string | null;
  lastIngestionAt: string | null;
  lastLatencyMs: number | null;
  error: string | null;
  eventsReceived: number;
}

export function useSocStream(): StreamStatusState {
  const token = useAuthStore((s) => s.token);
  const queryClient = useQueryClient();
  const [state, setState] = useState<StreamStatusState>({
    status: "disconnected",
    lastHeartbeatAt: null,
    lastIngestionAt: null,
    lastLatencyMs: null,
    error: null,
    eventsReceived: 0
  });
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!token) {
      setState((prev) => ({ ...prev, status: "disconnected", error: null }));
      return;
    }

    let cancelled = false;
    let reconnectTimer: number | null = null;

    async function connect() {
      if (cancelled) return;
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setState((prev) => ({ ...prev, status: "connecting", error: null }));

      try {
        const response = await fetch("/api/v1/stream/events", {
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: "text/event-stream"
          },
          signal: controller.signal
        });

        if (!response.ok || !response.body) {
          throw new Error(`Stream unavailable (HTTP ${response.status})`);
        }

        setState((prev) => ({
          ...prev,
          status: "connected",
          lastHeartbeatAt: new Date().toISOString(),
          error: null
        }));

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (!cancelled) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split("\n\n");
          buffer = frames.pop() ?? "";

          for (const frame of frames) {
            if (!frame.trim()) continue;
            let eventType = "message";
            let dataText = "";
            for (const line of frame.split("\n")) {
              if (line.startsWith("event:")) {
                eventType = line.slice(6).trim();
              } else if (line.startsWith("data:")) {
                dataText += line.slice(5).trim();
              }
            }
            if (!dataText) continue;
            try {
              const parsed = JSON.parse(dataText) as {
                timestamp?: string;
                last_ingestion_at?: string | null;
                last_latency_ms?: number | null;
                payload?: { latency_ms?: number };
              };
              const nowIso = new Date().toISOString();
              if (eventType === "connected" || eventType === "heartbeat") {
                setState((prev) => ({
                  ...prev,
                  status: "connected",
                  lastHeartbeatAt: parsed.timestamp ?? nowIso,
                  lastIngestionAt: parsed.last_ingestion_at ?? prev.lastIngestionAt,
                  lastLatencyMs: parsed.last_latency_ms ?? prev.lastLatencyMs
                }));
                continue;
              }

              setState((prev) => ({
                ...prev,
                status: "connected",
                lastHeartbeatAt: nowIso,
                lastIngestionAt:
                  eventType === "security_event.detected" || eventType === "ingestion.completed"
                    ? nowIso
                    : prev.lastIngestionAt,
                lastLatencyMs: parsed.payload?.latency_ms ?? prev.lastLatencyMs,
                eventsReceived: prev.eventsReceived + 1
              }));

              if (eventType === "security_event.detected" || eventType === "ingestion.completed") {
                void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
                void queryClient.invalidateQueries({ queryKey: ["security-events"] });
                void queryClient.invalidateQueries({ queryKey: ["proactive-assessment"] });
              } else if (eventType.startsWith("incident.")) {
                void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
                void queryClient.invalidateQueries({ queryKey: ["incidents"] });
              } else if (eventType === "response.updated") {
                void queryClient.invalidateQueries({ queryKey: ["response-actions"] });
                void queryClient.invalidateQueries({ queryKey: ["response-control"] });
                void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
              } else if (eventType === "ioc.enriched") {
                void queryClient.invalidateQueries({ queryKey: ["intel-records"] });
                void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
              }
            } catch {
              // Ignore malformed SSE payload
            }
          }
        }
      } catch (err) {
        if (cancelled || (err instanceof DOMException && err.name === "AbortError")) {
          return;
        }
        setState((prev) => ({
          ...prev,
          status: "disconnected",
          error: err instanceof Error ? err.message : "Real-time stream disconnected"
        }));
      }

      if (!cancelled) {
        reconnectTimer = window.setTimeout(() => {
          void connect();
        }, 5000);
      }
    }

    void connect();

    return () => {
      cancelled = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      abortRef.current?.abort();
    };
  }, [token, queryClient]);

  return state;
}
