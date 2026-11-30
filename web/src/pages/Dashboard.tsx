import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Bot, Lock, Radio } from "lucide-react";
import { Logo, LiveTrace } from "../components/Pulse";
import { Controls, type Upload } from "../components/Controls";
import { Alerts, AgentPipeline, EventFeed, Vitals } from "../components/Live";
import { ApprovalDialog, Report, Verdict } from "../components/Report";
import { useReplay } from "../lib/useReplay";
import { Tip, spotlight } from "../components/Tip";
import type { Status } from "../lib/types";
import { clock, day } from "../lib/format";

export default function Dashboard() {
  const { state: s, start, decide, reset } = useReplay();
  const [status, setStatus] = useState<Status | null>(null);
  const [offline, setOffline] = useState(false);
  const [selected, setSelected] = useState("iot");
  const [speed, setSpeed] = useState(1);
  const [upload, setUpload] = useState<Upload | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/status").then((r) => r.json()).then(setStatus).catch(() => setOffline(true));
  }, []);

  const running = s.phase === "streaming" || s.phase === "investigating" || s.phase === "acting" || s.phase === "awaiting";
  const anomalies = s.anomalies.map((t) => t.anomaly);
  const last = s.events.at(-1);

  async function resetSandbox() {
    await fetch("/api/sandbox/reset", { method: "POST" });
    setNotice("Cleared. Earlier blocks and isolations are gone, so the next run starts fresh.");
    setTimeout(() => setNotice(null), 3500);
  }

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-40 border-b border-line bg-ink/95 backdrop-blur">
        <div className="mx-auto flex max-w-[1500px] flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3 md:px-6">
          <Link to="/" aria-label="CyberPulse home"><Logo size={26} /></Link>
          <div className="flex items-center gap-2 text-[14px]">
            {running
              ? <><span className="live-dot h-2.5 w-2.5 rounded-full bg-alarm shadow-[0_0_10px_rgb(var(--alarm))]" aria-hidden="true" /><span className="font-semibold text-fg">Live replay</span></>
              : <><Radio className="h-4 w-4 text-faint" aria-hidden="true" /><span className="text-muted">{s.phase === "idle" ? "Ready" : s.phase === "awaiting" ? "Waiting for you" : "Finished"}</span></>}
            {s.title && <span className="text-muted">· {s.title}</span>}
          </div>
          {last && (
            <div className="font-mono text-[14px] text-fg" aria-label="Time in the replayed logs">
              {day(last.timestamp)} <span className="text-vital">{clock(last.timestamp)}</span>
            </div>
          )}
          <div className="ml-auto flex flex-wrap items-center gap-2 text-[13px]">
            <Tip title="Which AI is reasoning" tone="agent" width={290}
                 content={status?.provider === "offline"
                   ? "No AI key is set, so built-in rules do the investigating. Add GROQ_API_KEY to the .env file for AI reasoning."
                   : `The investigation and planning agents use ${status?.llm}. Detection and actions never depend on it.`}>
              <span tabIndex={0} className="inline-flex cursor-help items-center gap-1.5 rounded-full border border-line px-3 py-1 text-muted transition-all hover:border-agent/70 hover:text-fg hover:shadow-[0_0_18px_-4px_rgb(var(--agent)/0.9)]">
                <Bot className="h-3.5 w-3.5 text-agent" aria-hidden="true" />AI: {status?.llm ?? "…"}
              </span>
            </Tip>
            {status?.pii_redaction && (
              <Tip title="Privacy shield is on" tone="vital" width={290}
                   content="Before anything is sent to the AI, people, computers and internal addresses are swapped for codes like USER_1. Open 'What the AI saw' after a run to check.">
                <span tabIndex={0} className="inline-flex cursor-help items-center gap-1.5 rounded-full border border-line px-3 py-1 text-muted transition-all hover:border-vital/70 hover:text-fg hover:shadow-[0_0_18px_-4px_rgb(var(--vital)/0.9)]">
                  <Lock className="h-3.5 w-3.5 text-vital" aria-hidden="true" />Names hidden from AI
                </span>
              </Tip>
            )}
          </div>
        </div>
      </header>

      {offline && (
        <div role="alert" className="mx-auto mt-4 max-w-[1500px] px-4 md:px-6">
          <div className="rounded-xl border border-alarm/40 bg-alarm/10 px-5 py-4 text-fg">
            Can't reach the CyberPulse server. Start it with <code className="font-mono">python server.py</code> in the project folder, then reload this page.
          </div>
        </div>
      )}

      <main className="mx-auto grid max-w-[1500px] gap-5 px-4 py-5 md:px-6 xl:grid-cols-[290px_minmax(0,1fr)_330px]">
        <aside className="panel panel-hover spotlight h-fit p-5 xl:sticky xl:top-[76px]" onMouseMove={spotlight}>
          <Controls scenarios={status?.scenarios ?? []} selected={selected} onSelect={setSelected}
                    upload={upload} onUpload={setUpload} speed={speed} onSpeed={setSpeed}
                    running={running} onStart={() => start(selected, speed)} onStop={reset} onResetSandbox={resetSandbox} />
          {notice && <p role="status" className="mt-3 text-[13px] text-vital">{notice}</p>}
        </aside>

        <div className="flex min-w-0 flex-col gap-5">
          <Vitals s={s} />
          <section className="panel panel-hover p-4 pb-2" aria-label="Network pulse">
            <div className="flex items-baseline justify-between px-1 pb-1">
              <h2 className="panel-title">Network pulse</h2>
              <span className="hint">Hover a beat for details · <span className="text-vital">normal</span> · <span className="text-warn">failed login</span> · <span className="text-alarm">part of an attack</span></span>
            </div>
            <LiveTrace events={s.events} anomalies={anomalies} />
          </section>
          {s.phase === "error" && <div role="alert" className="rounded-xl border border-alarm/40 bg-alarm/10 px-5 py-4 text-fg">{s.error}</div>}
          <Verdict run={s.run} phase={s.phase} />
          <Report run={s.run} />
          <section className="panel panel-hover overflow-hidden" aria-label="Raw events">
            <div className="flex items-baseline justify-between border-b border-line px-4 py-3">
              <h2 className="panel-title">Raw events</h2>
              <span className="hint">{s.events.length ? `Newest first · ${s.events.length} received` : "Newest first"}</span>
            </div>
            <EventFeed events={s.events} anomalies={anomalies} />
          </section>
        </div>

        <aside className="flex flex-col gap-5">
          <section className="panel panel-hover spotlight p-5" aria-label="Agents" onMouseMove={spotlight}>
            <h2 className="panel-title mb-4">Agents</h2>
            <AgentPipeline s={s} />
          </section>
          <section className="panel panel-hover p-5" aria-label="Alerts">
            <div className="mb-3 flex items-baseline justify-between">
              <h2 className="panel-title">Alerts</h2>
              {s.anomalies.length > 0 && <span className="font-vital text-xl font-semibold text-alarm glow-alarm">{s.anomalies.length}</span>}
            </div>
            <Alerts items={s.anomalies} />
          </section>
        </aside>
      </main>

      {s.phase === "awaiting" && s.approvalSteps && <ApprovalDialog steps={s.approvalSteps} onDecide={decide} />}
    </div>
  );
}
