import { useState } from "react";
import { Bot, Check, Eye, Hand, Loader2, MinusCircle, Shield, Workflow, Zap } from "lucide-react";
import type { AgentId, AgentStatus, ReplayState, TrackedAnomaly } from "../lib/useReplay";
import type { Anomaly, LogEvent, Severity } from "../lib/types";
import { KIND_LABEL } from "../lib/types";
import { AGENT_PLAIN, KIND_PLAIN, METRIC_PLAIN } from "../lib/explain";
import { clock, describe, heatOf, heatReason, sourceLabel } from "../lib/format";
import { Tip, TipCard } from "./Tip";

const SEV_STYLE: Record<Severity, string> = {
  none: "text-vital glow-vital", low: "text-vital glow-vital", medium: "text-warn glow-warn",
  high: "text-alarm glow-alarm", critical: "text-alarm glow-alarm",
};

/* ---------------------------------------------------------------- vital signs */
export function Vitals({ s }: { s: ReplayState }) {
  const sev = s.run.threat_report?.severity as Severity | undefined;
  const threat = sev ? sev[0].toUpperCase() + sev.slice(1)
    : s.phase === "idle" ? "Idle" : s.metrics.anomalies > 0 ? "Suspicious" : "Normal";
  const threatColor = sev ? SEV_STYLE[sev] : s.phase === "idle" ? "text-faint" : s.metrics.anomalies > 0 ? "text-warn glow-warn" : "text-vital glow-vital";
  const items = [
    { label: "Events seen", value: s.metrics.events.toLocaleString(), color: "text-fg", sub: s.total ? `of ${s.total}` : "" },
    { label: "Failed logins", value: s.metrics.auth_failures.toLocaleString(), color: s.metrics.auth_failures > 10 ? "text-warn glow-warn" : "text-fg", sub: "" },
    { label: "Data sent out", value: s.metrics.mb_out.toLocaleString(), color: "text-net glow-net", sub: "MB" },
    { label: "Alerts", value: s.metrics.anomalies.toString(), color: s.metrics.anomalies ? "text-alarm glow-alarm" : "text-fg", sub: "" },
    { label: "Threat level", value: threat, color: threatColor, sub: "" },
  ];
  return (
    <div className="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-line bg-line sm:grid-cols-[1fr_1fr_1fr_0.8fr_1.5fr]">
      {items.map((it) => (
        <Tip key={it.label} title={it.label} content={METRIC_PLAIN[it.label]} tone="net" width={250}>
          <div tabIndex={0} className="cursor-help bg-panel px-4 py-3 transition-colors duration-200 hover:bg-raised">
            <div className="text-[13px] text-muted">{it.label}</div>
            <div className="flex items-baseline gap-1.5">
              <span className={`font-vital ${it.value.length > 8 ? "text-[32px]" : "text-[40px]"} font-semibold leading-[1.25] tabular-nums ${it.color}`}>{it.value}</span>
              {it.sub && <span className="text-[13px] text-faint">{it.sub}</span>}
            </div>
          </div>
        </Tip>
      ))}
    </div>
  );
}

/* ---------------------------------------------------------------- event feed */
const HEAT_ROW = { calm: "text-muted", warn: "text-warn", hot: "text-alarm bg-alarm/[0.07]" };
export function EventFeed({ events, anomalies }: { events: LogEvent[]; anomalies: Anomaly[] }) {
  const [hover, setHover] = useState<{ e: LogEvent; x: number; y: number } | null>(null);
  const rows = events.slice(-60).reverse();
  const match = hover ? heatReason(hover.e, anomalies) : null;
  const heat = hover ? heatOf(hover.e, anomalies) : "calm";
  return (
    <div className="h-[300px] overflow-y-auto font-mono text-[12.5px] leading-6" aria-live="off" onMouseLeave={() => setHover(null)}>
      {rows.length === 0 && <p className="px-4 py-3 font-sans text-[14px] text-faint">Raw events will scroll here as they arrive. Hover any line for details.</p>}
      {rows.map((e, i) => {
        const h = heatOf(e, anomalies);
        return (
          <div key={events.length - i} onMouseMove={(ev) => setHover({ e, x: ev.clientX, y: ev.clientY })}
               className={`grid cursor-default grid-cols-[78px_70px_120px_1fr] gap-2 border-l-2 border-transparent px-4 transition-colors duration-100
                 hover:border-net hover:bg-net/[0.08] hover:text-fg ${HEAT_ROW[h]}`}>
            <span className="text-faint">{clock(e.timestamp)}</span>
            <span>{sourceLabel[e.source]}</span>
            <span className="truncate">{e.host}</span>
            <span className="truncate">{describe(e)}</span>
          </div>
        );
      })}
      {hover && (
        <TipCard x={hover.x} y={hover.y - 10} width={340} tone={heat === "hot" ? "alarm" : heat === "warn" ? "warn" : "net"}
                 title={<span className="font-mono text-[13px]">{hover.e.timestamp.replace("T", " ")}</span>}
                 content={<>
                   <span className="block text-fg">{describe(hover.e)}</span>
                   <span className="mt-1.5 grid grid-cols-[70px_1fr] gap-x-2 font-mono text-[12px]">
                     <span>device</span><span className="text-fg">{hover.e.host}</span>
                     {hover.e.user && <><span>user</span><span className="text-fg">{hover.e.user}</span></>}
                     {hover.e.src_ip && <><span>from</span><span className="text-fg">{hover.e.src_ip}</span></>}
                     {hover.e.dst_ip && <><span>to</span><span className="text-fg">{hover.e.dst_ip}:{hover.e.dst_port}</span></>}
                     {hover.e.pid && <><span>pid</span><span className="text-fg">{hover.e.pid}</span></>}
                   </span>
                   {match && <span className="mt-2 block">Part of: <b className="text-alarm">{KIND_LABEL[match.kind] ?? match.kind}</b></span>}
                 </>} />
      )}
    </div>
  );
}

/* ---------------------------------------------------------------- agent pipeline */
const AGENTS: { id: AgentId; name: string; who: string; ai: boolean; icon: typeof Eye }[] = [
  { id: "telemetry", name: "Watch", who: "Telemetry agent", ai: false, icon: Eye },
  { id: "threat_intel", name: "Understand", who: "Threat intel agent", ai: true, icon: Bot },
  { id: "ir_executive", name: "Decide", who: "Response planner", ai: true, icon: Workflow },
  { id: "human_approval", name: "You approve", who: "Only for big steps", ai: false, icon: Hand },
  { id: "antibody_executor", name: "Act", who: "Antibody agent", ai: false, icon: Zap },
];

function StatusIcon({ st }: { st: AgentStatus }) {
  if (st === "running") return <Loader2 className="h-4 w-4 animate-spin text-agent" aria-label="working" />;
  if (st === "done") return <Check className="h-4 w-4 text-vital" style={{ filter: "drop-shadow(0 0 4px #2BFFA3)" }} aria-label="done" />;
  if (st === "skipped") return <MinusCircle className="h-4 w-4 text-faint" aria-label="not needed" />;
  return <span className="h-2 w-2 rounded-full bg-line" aria-label="waiting" />;
}

function caption(id: AgentId, s: ReplayState): string {
  const st = s.agents[id];
  const r = s.run;
  if (st === "skipped") return "Not needed";
  if (id === "telemetry") {
    if (s.phase === "streaming") return `Watching live: ${s.metrics.anomalies} alert${s.metrics.anomalies === 1 ? "" : "s"} so far`;
    if (st === "done") return `${r.anomalies?.length ?? 0} unusual patterns handed on`;
  }
  if (id === "threat_intel" && st === "done" && r.threat_report)
    return `${r.threat_report.severity[0].toUpperCase()}${r.threat_report.severity.slice(1)}, ${r.threat_report.techniques.length} ATT&CK techniques`;
  if (id === "ir_executive" && st === "done" && r.response_plan) return `${r.response_plan.steps.length}-step plan written`;
  if (id === "human_approval") {
    if (st === "running") return "Waiting for your decision";
    if (st === "done") return r.approved === false ? "You chose safe actions only" : "Approved";
  }
  if (id === "antibody_executor" && st === "done" && r.action_results)
    return `${r.action_results.filter((a) => a.status === "executed").length} actions carried out`;
  if (st === "running") return "Working…";
  return "";
}

export function AgentPipeline({ s }: { s: ReplayState }) {
  return (
    <ol className="flex flex-col">
      {AGENTS.map((a, i) => {
        const st = s.agents[a.id];
        const Icon = a.icon;
        const active = st === "running" || (a.id === "telemetry" && s.phase === "streaming");
        return (
          <Tip key={a.id} title={`${a.name}: ${a.who}`} content={AGENT_PLAIN[a.id]} tone={a.ai ? "agent" : "vital"} width={290}>
            <li tabIndex={0} className="group relative -mx-2 flex cursor-help gap-3 rounded-lg px-2 pb-4 pt-1 transition-colors duration-200 last:pb-1 hover:bg-raised/70">
              {i < AGENTS.length - 1 && (
                <span className={`absolute left-[25px] top-10 h-[calc(100%-32px)] w-px ${st === "done" ? "bg-vital/60 shadow-[0_0_6px_rgb(var(--vital))]" : "bg-line"}`} aria-hidden="true" />
              )}
              <span className={`relative flex h-9 w-9 shrink-0 items-center justify-center rounded-full border transition-all duration-300 group-hover:scale-110
                ${active ? "pulse-ring border-agent bg-agent/20" : st === "done" ? "border-vital/60 bg-vital/10 ring-glow-vital" : "border-line bg-panel"}`}>
                <Icon className={`h-4 w-4 ${a.ai ? "text-agent" : "text-vital"} ${st === "skipped" ? "opacity-40" : ""}`} aria-hidden="true" />
              </span>
              <div className="min-w-0 flex-1 pt-0.5">
                <div className="flex items-center justify-between gap-2">
                  <span className={`text-[15px] font-semibold ${st === "skipped" ? "text-faint" : "text-fg"}`}>{a.name}</span>
                  <StatusIcon st={st} />
                </div>
                <div className="text-[13px] text-faint">{a.who}{a.ai ? " · uses AI" : ""}</div>
                {caption(a.id, s) && <div className={`mt-0.5 text-[13px] ${active ? "text-agent glow-agent" : "text-muted"}`}>{caption(a.id, s)}</div>}
              </div>
            </li>
          </Tip>
        );
      })}
    </ol>
  );
}

/* ---------------------------------------------------------------- alerts */
export function Alerts({ items }: { items: TrackedAnomaly[] }) {
  if (items.length === 0)
    return <p className="text-[14px] text-faint">No alerts. Anything that breaks the usual pattern appears here the moment it's spotted.</p>;
  return (
    <div className="flex max-h-[380px] flex-col gap-2 overflow-y-auto pr-1">
      {[...items].reverse().map((t) => {
        const hot = t.anomaly.score >= 0.8;
        return (
          <Tip key={t.key} title={KIND_LABEL[t.anomaly.kind] ?? t.anomaly.kind} content={KIND_PLAIN[t.anomaly.kind] ?? t.anomaly.description}
               tone={hot ? "alarm" : "warn"} width={270}>
            <div tabIndex={0}
                 className={`cursor-help rounded-lg border px-3 py-2.5 transition-all duration-200
                   ${hot ? "border-alarm/40 hover:border-alarm hover:shadow-[0_0_22px_-6px_rgb(var(--alarm)/0.9)]" : "border-warn/30 hover:border-warn hover:shadow-[0_0_22px_-6px_rgb(var(--warn)/0.8)]"}
                   ${Date.now() - t.seenAt < 1500 ? "flash" : ""}`}>
              <div className="flex items-center gap-2">
                <Shield className={`h-4 w-4 shrink-0 ${hot ? "text-alarm" : "text-warn"}`} style={{ filter: `drop-shadow(0 0 4px ${hot ? "#FF2E63" : "#FFC53D"})` }} aria-hidden="true" />
                <span className="text-[14px] font-semibold text-fg">{KIND_LABEL[t.anomaly.kind] ?? t.anomaly.kind}</span>
                <span className="ml-auto font-mono text-[12px] text-faint">{clock(t.anomaly.first_seen)}</span>
              </div>
              <p className="mt-1 text-[13px] leading-snug text-muted">{t.anomaly.description}</p>
              <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-line" title={`Confidence ${Math.round(t.anomaly.score * 100)}%`}>
                <div className={`h-full rounded-full ${hot ? "bg-alarm shadow-[0_0_8px_rgb(var(--alarm))]" : "bg-warn shadow-[0_0_8px_rgb(var(--warn))]"}`}
                     style={{ width: `${Math.round(t.anomaly.score * 100)}%` }} />
              </div>
            </div>
          </Tip>
        );
      })}
    </div>
  );
}
