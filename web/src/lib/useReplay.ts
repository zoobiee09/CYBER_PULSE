import { useCallback, useEffect, useRef, useState } from "react";
import type { Anomaly, LogEvent, RunState, Step } from "./types";

export type Phase = "idle" | "streaming" | "investigating" | "awaiting" | "acting" | "done" | "error";
export type AgentId = "telemetry" | "threat_intel" | "ir_executive" | "human_approval" | "antibody_executor";
export type AgentStatus = "waiting" | "running" | "done" | "skipped" | "blocked";

export interface TrackedAnomaly { key: string; anomaly: Anomaly; seenAt: number; updatedAt: number; }

export interface ReplayState {
  phase: Phase;
  runId: string | null;
  title: string;
  total: number;
  rejected: number;
  events: LogEvent[];
  metrics: { events: number; auth_failures: number; mb_out: number; hosts: number; anomalies: number };
  anomalies: TrackedAnomaly[];
  agents: Record<AgentId, AgentStatus>;
  approvalSteps: Step[] | null;
  run: RunState;
  error: string | null;
}

const AGENT_ORDER: AgentId[] = ["telemetry", "threat_intel", "ir_executive", "human_approval", "antibody_executor"];
const freshAgents = (): Record<AgentId, AgentStatus> =>
  ({ telemetry: "waiting", threat_intel: "waiting", ir_executive: "waiting", human_approval: "waiting", antibody_executor: "waiting" });

const initial = (): ReplayState => ({
  phase: "idle", runId: null, title: "", total: 0, rejected: 0, events: [],
  metrics: { events: 0, auth_failures: 0, mb_out: 0, hosts: 0, anomalies: 0 },
  anomalies: [], agents: freshAgents(), approvalSteps: null, run: {}, error: null,
});

/** Merge a graph node's update into the run state (the audit log is append-only). */
function merge(run: RunState, update: RunState): RunState {
  const next = { ...run, ...update };
  next.audit_log = [...(run.audit_log ?? []), ...(update.audit_log ?? [])];
  return next;
}

/** After a node finishes: mark it done and the next one running (or the rest skipped). */
function advance(agents: Record<AgentId, AgentStatus>, node: string): Record<AgentId, AgentStatus> {
  const a = { ...agents };
  if (node === "close_clean" || node === "close_benign") {
    AGENT_ORDER.forEach((id) => { if (a[id] === "waiting" || a[id] === "running") a[id] = "skipped"; });
    return a;
  }
  const idx = AGENT_ORDER.indexOf(node as AgentId);
  if (idx < 0) return a;
  a[node as AgentId] = "done";
  const nxt = AGENT_ORDER[idx + 1];
  if (nxt && a[nxt] === "waiting") a[nxt] = "running";
  return a;
}

export function useReplay() {
  const [state, setState] = useState<ReplayState>(initial);
  const source = useRef<EventSource | null>(null);
  const eventBuffer = useRef<LogEvent[]>([]);

  const stop = useCallback(() => { source.current?.close(); source.current = null; }, []);
  useEffect(() => stop, [stop]);

  const start = useCallback((src: string, speed: number) => {
    stop();
    eventBuffer.current = [];
    setState({ ...initial(), phase: "streaming" });
    const es = new EventSource(`/api/replay?source=${encodeURIComponent(src)}&speed=${speed}`);
    source.current = es;

    es.onmessage = (msg) => {
      const m = JSON.parse(msg.data);
      setState((s) => {
        switch (m.type) {
          case "start":
            return { ...s, runId: m.run_id, title: m.title, total: m.total, rejected: m.rejected };
          case "event":
            eventBuffer.current.push(m.event);
            return { ...s, events: eventBuffer.current.slice() };
          case "metrics":
            return { ...s, metrics: { events: m.events, auth_failures: m.auth_failures, mb_out: m.mb_out, hosts: m.hosts, anomalies: m.anomalies } };
          case "anomaly": {
            const now = Date.now();
            const existing = s.anomalies.find((t) => t.key === m.key);
            const anomalies = existing
              ? s.anomalies.map((t) => (t.key === m.key ? { ...t, anomaly: m.anomaly, updatedAt: now } : t))
              : [...s.anomalies, { key: m.key, anomaly: m.anomaly, seenAt: now, updatedAt: now }];
            return { ...s, anomalies };
          }
          case "anomaly_gone":
            return { ...s, anomalies: s.anomalies.filter((t) => t.key !== m.key) };
          case "window_closed":
            return { ...s, phase: "investigating", agents: { ...freshAgents(), telemetry: "running" } };
          case "agent":
            return { ...s, run: merge(s.run, m.update), agents: advance(s.agents, m.node) };
          case "approval_required":
            return { ...s, phase: "awaiting", approvalSteps: m.steps, runId: m.run_id,
                     agents: { ...s.agents, human_approval: "running" } };
          case "final":
            es.close();
            return { ...s, phase: "done", run: { ...s.run, ...m.state } };
          default:
            return s;
        }
      });
      if (m.type === "approval_required") es.close();
    };
    es.onerror = () => {
      es.close();
      setState((s) => (s.phase === "streaming" || s.phase === "investigating"
        ? { ...s, phase: "error", error: "Lost the connection to the CyberPulse server. Check it is still running, then start the replay again." }
        : s));
    };
  }, [stop]);

  const decide = useCallback(async (approved: boolean) => {
    const runId = state.runId;
    if (!runId) return;
    setState((s) => ({ ...s, phase: "acting", approvalSteps: null }));
    try {
      const res = await fetch(`/api/runs/${runId}/decision`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ approved }),
      });
      if (!res.ok) throw new Error((await res.json()).detail ?? res.statusText);
      const data = await res.json();
      // replay the last two agent steps with a short beat so the audience sees them happen
      for (const u of data.updates as { type: string; node: string; update: RunState }[]) {
        await new Promise((r) => setTimeout(r, 650));
        setState((s) => ({ ...s, run: merge(s.run, u.update ?? {}), agents: advance(s.agents, u.node) }));
      }
      await new Promise((r) => setTimeout(r, 300));
      setState((s) => ({ ...s, phase: "done", run: { ...s.run, ...data.state, audit_log: data.state.audit_log ?? s.run.audit_log } }));
    } catch (e) {
      setState((s) => ({ ...s, phase: "error", error: `Could not apply your decision: ${(e as Error).message}` }));
    }
  }, [state.runId]);

  const reset = useCallback(() => { stop(); eventBuffer.current = []; setState(initial()); }, [stop]);

  return { state, start, decide, reset };
}
