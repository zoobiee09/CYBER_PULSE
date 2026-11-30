import { useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, Hand, ShieldAlert } from "lucide-react";
import type { RunState, Severity, Step } from "../lib/types";
import { ACTION_LABEL, DISRUPTIVE } from "../lib/types";
import { ACTION_PLAIN, STATUS_PLAIN, TECHNIQUE_PLAIN } from "../lib/explain";
import { Tip } from "./Tip";

const SEV_STYLE: Record<Severity, string> = { none: "text-vital glow-vital", low: "text-vital glow-vital", medium: "text-warn glow-warn", high: "text-alarm glow-alarm", critical: "text-alarm glow-alarm" };

/* ---------------------------------------------------------------- approval dialog */
export function ApprovalDialog({ steps, onDecide }: { steps: Step[]; onDecide: (approved: boolean) => void }) {
  const boxRef = useRef<HTMLDivElement>(null);
  useEffect(() => { boxRef.current?.focus(); }, []);
  const big = steps.filter((s) => DISRUPTIVE.has(s.action));
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-labelledby="approve-title">
      <div ref={boxRef} tabIndex={-1} className="panel w-full max-w-2xl border-warn/40 outline-none p-6 shadow-[0_0_60px_-10px_rgb(var(--warn)/0.45)] md:p-7">
        <div className="flex items-start gap-3">
          <Hand className="mt-1 h-6 w-6 shrink-0 text-warn" style={{ filter: "drop-shadow(0 0 6px #FFC53D)" }} aria-hidden="true" />
          <div>
            <h2 id="approve-title" className="font-vital text-3xl font-semibold text-fg">Approve the response plan?</h2>
            <p className="mt-1 text-muted">
              {big.length} of these {steps.length} actions would disrupt someone's work, so they wait for you.
              The others run either way.
            </p>
          </div>
        </div>
        <ol className="mt-5 divide-y divide-line rounded-lg border border-line">
          {steps.map((s) => {
            const needs = DISRUPTIVE.has(s.action);
            return (
              <Tip key={s.step} title={ACTION_LABEL[s.action] ?? s.action} content={ACTION_PLAIN[s.action]} tone={needs ? "warn" : "vital"} width={280}>
              <li tabIndex={0} className="flex cursor-help items-start gap-3 px-4 py-3 transition-colors duration-150 hover:bg-raised">
                <span className="font-vital text-lg text-faint">{s.step}</span>
                <div className="min-w-0 flex-1">
                  <div className="text-[15px] font-semibold text-fg">
                    {ACTION_LABEL[s.action] ?? s.action}: <span className="font-mono text-[14px] font-normal">{s.target}</span>
                  </div>
                  <div className="text-[13px] text-muted">{s.reason}</div>
                </div>
                <span className={`shrink-0 rounded-full px-2.5 py-0.5 text-[12px] font-semibold
                  ${needs ? "bg-warn/15 text-warn" : "bg-vital/15 text-vital"}`}>
                  {needs ? "Needs you" : "Automatic"}
                </span>
              </li>
              </Tip>
            );
          })}
        </ol>
        <div className="mt-6 flex flex-col-reverse gap-3 sm:flex-row sm:justify-end">
          <Tip content={`Only the ${steps.length - big.length} automatic actions run. The attacker is still blocked, but nobody loses access.`} tone="net" width={260}>
            <button className="btn-ghost" onClick={() => onDecide(false)}>Run safe actions only</button>
          </Tip>
          <Tip content={`All ${steps.length} actions run, including the ${big.length} that disrupt someone's work.`} tone="vital" width={240}>
            <button className="btn-primary" onClick={() => onDecide(true)}>Approve all {steps.length} actions</button>
          </Tip>
        </div>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- verdict banner */
export function Verdict({ run, phase }: { run: RunState; phase: string }) {
  if (!run.verdict) {
    if (phase === "acting") return <Banner tone="agent" icon={ShieldAlert} title="Carrying out the plan…" body="The Antibody agent is applying the actions." />;
    return null;
  }
  const v = run.verdict;
  if (v.startsWith("ALL CLEAR") || v.startsWith("NO TELEMETRY"))
    return <Banner tone="vital" icon={CheckCircle2} title="All clear" body={v.replace(/^ALL CLEAR — /, "")[0].toUpperCase() + v.replace(/^ALL CLEAR — /, "").slice(1) + ". The AI was never called."} />;
  if (v.startsWith("MONITOR"))
    return <Banner tone="warn" icon={AlertTriangle} title="Worth watching, no action needed" body={v.replace(/^MONITOR — /, "")} />;
  const applied = run.action_results?.filter((a) => a.status === "executed").length ?? 0;
  const total = run.action_results?.length ?? 0;
  return <Banner tone="vital" icon={CheckCircle2} title="Threat stopped"
                 body={`${run.threat_report?.title ?? "Incident"}. ${applied} of ${total} actions carried out${applied < total ? "; the rest were held back by your decision" : ""}.`} />;
}

function Banner({ tone, icon: Icon, title, body }: { tone: "vital" | "warn" | "agent"; icon: typeof CheckCircle2; title: string; body: string }) {
  const c = { vital: "border-vital/50 bg-vital/[0.07] text-vital shadow-[0_0_36px_-10px_rgb(var(--vital)/0.8)]",
              warn: "border-warn/50 bg-warn/[0.07] text-warn shadow-[0_0_36px_-10px_rgb(var(--warn)/0.7)]",
              agent: "border-agent/50 bg-agent/[0.07] text-agent shadow-[0_0_36px_-10px_rgb(var(--agent)/0.8)]" }[tone];
  return (
    <div className={`flex items-start gap-3 rounded-xl border px-5 py-4 ${c}`} role="status">
      <Icon className="mt-0.5 h-6 w-6 shrink-0" aria-hidden="true" />
      <div>
        <div className={`font-vital text-2xl font-semibold glow-${tone}`}>{title}</div>
        <div className="text-fg/85">{body}</div>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- incident report */
type Tab = "story" | "attack" | "response" | "privacy" | "audit";
const TABS: { id: Tab; label: string }[] = [
  { id: "story", label: "What happened" },
  { id: "attack", label: "ATT&CK techniques" },
  { id: "response", label: "Response" },
  { id: "privacy", label: "What the AI saw" },
  { id: "audit", label: "Decision trail" },
];

export function Report({ run }: { run: RunState }) {
  const [tab, setTab] = useState<Tab>("story");
  const r = run.threat_report;
  if (!r) return null;
  const sev = r.severity as Severity;
  return (
    <section className="panel panel-hover" aria-label="Incident report">
      <div className="border-b border-line px-5 pt-5">
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <h2 className="font-vital text-[28px] font-semibold leading-tight text-fg">{r.title}</h2>
          <span className={`font-vital text-xl font-semibold ${SEV_STYLE[sev]}`}>{sev[0].toUpperCase() + sev.slice(1)}</span>
          <span className="text-[14px] text-muted">{Math.round(r.confidence * 100)}% confidence · {r.kill_chain_stage}</span>
        </div>
        <div className="mt-4 flex gap-1 overflow-x-auto" role="tablist">
          {TABS.map((t) => (
            <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => setTab(t.id)}
                    className={`whitespace-nowrap rounded-t-md border-b-2 px-3 py-2 text-[14px] font-semibold transition-all duration-200
                      ${tab === t.id ? "border-vital text-vital glow-vital" : "border-transparent text-muted hover:border-net/60 hover:bg-net/[0.06] hover:text-net"}`}>
              {t.label}
            </button>
          ))}
        </div>
      </div>
      <div className="p-5" role="tabpanel">
        {tab === "story" && (
          <ol className="relative ml-2 border-l border-line">
            {r.narrative.split(" -> ").map((line, i) => {
              const [time, ...rest] = line.split(" ");
              return (
                <li key={i} className="relative -mr-2 rounded-r-lg pb-4 pl-6 pr-2 transition-colors duration-150 last:pb-0 hover:bg-raised/60">
                  <span className="absolute -left-[5px] top-2 h-2.5 w-2.5 rounded-full bg-alarm shadow-[0_0_10px_rgb(var(--alarm))]" aria-hidden="true" />
                  <span className="font-mono text-[13px] text-faint">{time}</span>
                  <p className="text-fg">{rest.join(" ")}</p>
                </li>
              );
            })}
            {r.false_positive_notes && <li className="pl-6 pt-2 text-[14px] text-muted">{r.false_positive_notes}</li>}
          </ol>
        )}
        {tab === "attack" && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[14px]">
              <thead className="text-muted">
                <tr className="border-b border-line">
                  <th className="py-2 pr-4 font-semibold">ID</th><th className="py-2 pr-4 font-semibold">Technique</th>
                  <th className="py-2 pr-4 font-semibold">Attacker's goal</th><th className="py-2 font-semibold">Evidence</th>
                </tr>
              </thead>
              <tbody>
                {r.techniques.map((t) => (
                  <tr key={t.technique_id} className="border-b border-line/60 align-top transition-colors duration-150 hover:bg-agent/[0.06]">
                    <td className="py-2.5 pr-4 font-mono text-[13px] text-agent">
                      <Tip title={`${t.technique_id}: ${t.name}`} content={<>{TECHNIQUE_PLAIN[t.technique_id] ?? t.name}<span className="mt-1.5 block text-[12px] text-faint">Click to open it on the MITRE ATT&amp;CK website.</span></>} tone="agent" width={290}>
                        <a href={`https://attack.mitre.org/techniques/${t.technique_id.replace(".", "/")}/`} target="_blank" rel="noreferrer"
                           className="rounded px-1 py-0.5 transition-all hover:bg-agent/15 hover:glow-agent">{t.technique_id}</a>
                      </Tip>
                    </td>
                    <td className="py-2.5 pr-4 text-fg">{t.name}</td>
                    <td className="py-2.5 pr-4 text-muted">{t.tactic}</td>
                    <td className="py-2.5 text-muted">{t.rationale}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {tab === "response" && (
          <div className="flex flex-col gap-2">
            {(run.action_results?.length ? run.action_results : run.response_plan?.steps.map((s) => ({ ...s, status: "planned", detail: s.reason })) ?? []).map((a) => (
              <div key={a.step} className="flex items-start gap-3 rounded-lg border border-line px-4 py-3 transition-all duration-200 hover:border-net/50 hover:bg-raised/50">
                <span className="font-vital text-lg text-faint">{a.step}</span>
                <div className="min-w-0 flex-1">
                  <div className="text-[15px] font-semibold text-fg">{ACTION_LABEL[a.action] ?? a.action}: <span className="font-mono text-[14px] font-normal">{a.target}</span></div>
                  <div className="truncate text-[13px] text-muted">{a.detail}</div>
                </div>
                <StatusPill status={a.status} />
              </div>
            ))}
            {run.response_plan?.rollback_notes && <p className="mt-2 text-[14px] text-muted">To undo: {run.response_plan.rollback_notes}</p>}
          </div>
        )}
        {tab === "privacy" && (
          <div>
            <p className="max-w-3xl text-muted">
              Before the AI was asked anything, every person, computer and internal address was swapped for a code.
              Outside attacker addresses stay visible so they can be checked against watchlists. The real names never left this machine.
            </p>
            <div className="mt-4 flex flex-wrap gap-6">
              {Object.entries(run.privacy_stats ?? {}).map(([k, n]) => (
                <div key={k}>
                  <div className="font-vital text-4xl font-semibold text-agent glow-agent">{n}</div>
                  <div className="text-[13px] text-muted">{{ USER: "people", HOST: "computers and devices", INT_IP: "internal addresses" }[k] ?? k} hidden</div>
                </div>
              ))}
            </div>
            <pre className="mt-4 max-h-72 overflow-auto rounded-lg border border-line bg-ink p-4 font-mono text-[12.5px] leading-5 text-muted">{run.llm_preview}</pre>
          </div>
        )}
        {tab === "audit" && (
          <pre className="max-h-80 overflow-auto rounded-lg border border-line bg-ink p-4 font-mono text-[12.5px] leading-5 text-muted whitespace-pre-wrap">
            {(run.audit_log ?? []).join("\n")}
          </pre>
        )}
      </div>
    </section>
  );
}

function StatusPill({ status }: { status: string }) {
  const map: Record<string, [string, string]> = {
    executed: ["Done", "bg-vital/15 text-vital"], dry_run: ["Dry run", "bg-net/15 text-net"],
    skipped: ["Held back", "bg-warn/15 text-warn"], blocked_by_guardrail: ["Blocked by safety rule", "bg-alarm/15 text-alarm"],
    failed: ["Failed", "bg-alarm/15 text-alarm"], planned: ["Planned", "bg-raised text-muted"],
  };
  const [label, cls] = map[status] ?? [status, "bg-raised text-muted"];
  return (
    <Tip content={STATUS_PLAIN[status] ?? status} tone="net" width={230}>
      <span tabIndex={0} className={`shrink-0 cursor-help rounded-full px-2.5 py-0.5 text-[12px] font-semibold transition-shadow hover:shadow-[0_0_14px_-2px_currentColor] ${cls}`}>{label}</span>
    </Tip>
  );
}
