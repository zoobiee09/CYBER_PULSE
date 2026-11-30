import { useRef, useState } from "react";
import { FileUp, Play, RotateCcw, Square } from "lucide-react";
import type { Scenario } from "../lib/types";
import { SCENARIO_HINT } from "../lib/explain";
import { Tip } from "./Tip";

export interface Upload { source: string; name: string; events: number; rejected: number; }

interface Props {
  scenarios: Scenario[];
  selected: string;
  onSelect: (id: string) => void;
  upload: Upload | null;
  onUpload: (u: Upload) => void;
  speed: number;
  onSpeed: (s: number) => void;
  running: boolean;
  onStart: () => void;
  onStop: () => void;
  onResetSandbox: () => void;
}

export function Controls(p: Props) {
  const fileInput = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [drag, setDrag] = useState(false);

  async function send(file: File) {
    setBusy(true); setError(null);
    const body = new FormData();
    body.append("file", file);
    try {
      const res = await fetch("/api/upload", { method: "POST", body });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail ?? "Upload failed");
      p.onUpload(data); p.onSelect(data.source);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <fieldset>
        <legend className="panel-title">Choose a scenario</legend>
        <p className="hint mt-1">Simulated logs, modelled on real attacks.</p>
        <div className="mt-3 flex flex-col gap-2">
          {p.scenarios.map((s) => (
            <Tip key={s.id} title={s.title} content={SCENARIO_HINT[s.id] ?? s.summary} tone={s.id === "clean" ? "vital" : "alarm"}>
              <label className={`option block cursor-pointer px-3.5 py-3
                       ${p.selected === s.id ? "option-on" : ""}
                       ${p.running ? "pointer-events-none opacity-60" : ""}`}>
                <input type="radio" name="scenario" className="sr-only" checked={p.selected === s.id}
                       onChange={() => p.onSelect(s.id)} disabled={p.running} />
                <span className="block text-[15px] font-semibold text-fg">{s.title}</span>
                <span className="mt-0.5 block text-[13px] leading-snug text-muted">{s.summary}</span>
              </label>
            </Tip>
          ))}
          {p.upload && (
            <label className={`option block cursor-pointer px-3.5 py-3 ${p.selected === p.upload.source ? "option-on" : ""}`}>
              <input type="radio" name="scenario" className="sr-only" checked={p.selected === p.upload.source}
                     onChange={() => p.onSelect(p.upload!.source)} disabled={p.running} />
              <span className="block text-[15px] font-semibold text-fg">Your file: {p.upload.name}</span>
              <span className="mt-0.5 block text-[13px] text-muted">
                {p.upload.events} events{p.upload.rejected ? `, ${p.upload.rejected} rows skipped` : ""}
              </span>
            </label>
          )}
        </div>
      </fieldset>

      <div>
        <div className="panel-title">Or replay your own logs</div>
        <Tip title="Replay your own logs" content="Drop a CSV, JSON or JSONL file with CyberPulse event columns (timestamp, source, host, event…). It is checked, then replayed exactly like the scenarios." tone="net" width={300}>
        <button type="button" disabled={p.running || busy}
                onClick={() => fileInput.current?.click()}
                onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
                onDragLeave={() => setDrag(false)}
                onDrop={(e) => { e.preventDefault(); setDrag(false); const f = e.dataTransfer.files[0]; if (f) send(f); }}
                className={`mt-2 flex w-full flex-col items-center gap-1.5 rounded-lg border border-dashed px-3 py-4 text-center transition-colors
                  ${drag ? "border-net bg-net/10 ring-glow-agent" : "border-line hover:border-net/70 hover:bg-net/[0.05] hover:shadow-[0_0_24px_-8px_rgb(var(--net)/0.8)]"} disabled:opacity-50`}>
          <FileUp className="h-5 w-5 text-net" aria-hidden="true" />
          <span className="text-[14px] text-fg">{busy ? "Reading the file…" : "Drop a log file or browse"}</span>
          <span className="text-[12px] text-faint">.csv, .json or .jsonl, up to 5 MB</span>
        </button>
        </Tip>
        <input ref={fileInput} type="file" accept=".csv,.json,.jsonl" className="hidden"
               onChange={(e) => { const f = e.target.files?.[0]; if (f) send(f); e.target.value = ""; }} />
        {error && <p role="alert" className="mt-2 text-[13px] text-alarm">{error}</p>}
      </div>

      <div>
        <div className="panel-title" id="speed-label">Replay speed</div>
        <div className="mt-2 grid grid-cols-3 gap-1 rounded-lg border border-line p-1" role="radiogroup" aria-labelledby="speed-label">
          {[0.5, 1, 2].map((s) => (
            <Tip key={s} content={s === 0.5 ? "About a minute: best when you're explaining as it runs." : s === 1 ? "About 30 seconds: good for a live demo." : "About 15 seconds: for a quick re-run."} tone="net" width={220}>
              <button role="radio" aria-checked={p.speed === s} disabled={p.running}
                      onClick={() => p.onSpeed(s)}
                      className={`rounded-md py-1.5 text-[14px] font-semibold transition-all ${p.speed === s ? "bg-net/15 text-net glow-net" : "text-muted hover:bg-raised hover:text-fg"}`}>
                {s === 0.5 ? "Slow" : s === 1 ? "Normal" : "Fast"}
              </button>
            </Tip>
          ))}
        </div>
      </div>

      {p.running
        ? <button className="btn-ghost" onClick={p.onStop}><Square className="h-4 w-4" aria-hidden="true" />Stop the replay</button>
        : <Tip content="Streams the logs in as if they were happening now. Alerts fire as patterns appear, then the agents investigate." tone="vital" width={260}>
            <button className="btn-primary" onClick={p.onStart} disabled={!p.selected}><Play className="h-4 w-4" aria-hidden="true" />Start the replay</button>
          </Tip>}

      <Tip content="Earlier runs leave addresses blocked and devices isolated in the practice environment. Clear them so the next run's actions happen fresh." tone="warn" width={270}>
        <button onClick={p.onResetSandbox} disabled={p.running}
                className="group inline-flex items-center gap-2 self-start text-[13px] text-muted transition-colors hover:text-warn disabled:opacity-40">
          <RotateCcw className="h-3.5 w-3.5 transition-transform duration-500 group-hover:-rotate-180" aria-hidden="true" />Clear blocked addresses from earlier runs
        </button>
      </Tip>
    </div>
  );
}
