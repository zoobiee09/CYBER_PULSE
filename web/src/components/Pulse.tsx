import { useMemo, useState } from "react";
import type { Anomaly, LogEvent } from "../lib/types";
import { KIND_LABEL } from "../lib/types";
import { clock, describe, heatOf, heatReason, type Heat } from "../lib/format";
import { TipCard } from "./Tip";

export const NEON = { vital: "#2BFFA3", alarm: "#FF2E63", warn: "#FFC53D", net: "#22E4FF", agent: "#B46BFF", grid: "#1F2A44" };

export function Logo({ size = 28 }: { size?: number }) {
  return (
    <span className="group inline-flex items-center gap-2.5">
      <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" className="transition-transform duration-300 group-hover:scale-110">
        <rect width="32" height="32" rx="8" fill="#141C30" />
        <path d="M3 18h7l3-9 5 15 3-8h8" fill="none" stroke={NEON.vital} strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round"
              style={{ filter: `drop-shadow(0 0 3px ${NEON.vital})` }} />
      </svg>
      <span className="font-vital text-[22px] font-semibold tracking-wide text-fg">CyberPulse</span>
    </span>
  );
}

const HEAT_STROKE: Record<Heat, string> = { calm: NEON.vital, warn: NEON.warn, hot: NEON.alarm };
const HEAT_AMP: Record<Heat, number> = { calm: 0.32, warn: 0.62, hot: 1 };

/** One heartbeat-style complex starting at x, width w. */
function beat(x: number, w: number, base: number, amp: number, height: number): string {
  const h = amp * height;
  return [
    `M${x} ${base}`, `L${x + w * 0.18} ${base}`, `Q${x + w * 0.24} ${base - h * 0.12} ${x + w * 0.3} ${base}`,
    `L${x + w * 0.4} ${base}`, `L${x + w * 0.46} ${base + h * 0.14}`, `L${x + w * 0.54} ${base - h}`,
    `L${x + w * 0.62} ${base + h * 0.28}`, `L${x + w * 0.7} ${base}`, `L${x + w} ${base}`,
  ].join(" ");
}

function GlowDefs({ id }: { id: string }) {
  return (
    <defs>
      <filter id={`${id}-glow`} x="-20%" y="-50%" width="140%" height="200%">
        <feGaussianBlur stdDeviation="3.2" result="b" />
        <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
      </filter>
      <pattern id={`${id}-grid`} width="24" height="24" patternUnits="userSpaceOnUse">
        <path d="M24 0H0V24" fill="none" stroke={NEON.grid} strokeWidth="0.7" />
      </pattern>
    </defs>
  );
}

/** Landing-page hero: an attack told as a heartbeat. Drawn once on load; each phase explains itself on hover. */
export function HeroTrace() {
  const W = 1200, base = 160, H = 104;
  const [hover, setHover] = useState<{ phase: number; x: number; y: number } | null>(null);
  const parts = useMemo(() => {
    const calm1: string[] = [], hot: string[] = [], calm2: string[] = [];
    let x = 0;
    const w = 30;
    for (let i = 0; i < 16; i++) { calm1.push(beat(x, w, base, i % 5 === 2 ? 0.42 : 0.3, H)); x += w; }
    const hotStart = x;
    for (const a of [0.55, 0.8, 0.95, 0.7, 1, 0.9, 1, 0.85, 0.95, 1, 0.75, 0.9]) { hot.push(beat(x, 20, base, a, H)); x += 20; }
    const hotEnd = x;
    while (x < W) { calm2.push(beat(x, w, base, 0.3, H)); x += w; }
    return { calm1: calm1.join(" "), hot: hot.join(" "), calm2: calm2.join(" "), hotStart, hotEnd };
  }, []);
  const phases = [
    { x0: 0, x1: parts.hotStart, tone: "vital" as const, title: "A normal week",
      body: "CyberPulse learns the usual rhythm: who logs in, when, and which devices talk to which. Each beat is one event." },
    { x0: parts.hotStart, x1: parts.hotEnd, tone: "alarm" as const, title: "The lobby camera is hacked",
      body: "22 password guesses, a login with the factory password, a check-in with the attacker every 60 seconds, then a scan of 18 office computers." },
    { x0: parts.hotEnd, x1: W, tone: "vital" as const, title: "Back to normal",
      body: "The attacker's servers were blocked at once. The camera was cut off the network after one approval click." },
  ];
  return (
    <div className="relative">
      <svg viewBox={`0 0 ${W} 230`} className="h-auto w-full" role="img"
           aria-label="A calm network trace spikes red during an attack, then returns to calm once CyberPulse stops it">
        <GlowDefs id="hero" />
        <rect width={W} height="230" fill="url(#hero-grid)" opacity="0.6" />
        {hover && <rect x={phases[hover.phase].x0} y="0" width={phases[hover.phase].x1 - phases[hover.phase].x0} height="230"
                        fill={hover.phase === 1 ? NEON.alarm : NEON.vital} opacity="0.06" />}
        <g filter="url(#hero-glow)">
          <path d={parts.calm1} className="trace-draw" fill="none" stroke={NEON.vital} strokeWidth="2.4" strokeLinejoin="round" style={{ animationDuration: "1.3s" }} />
          <path d={parts.hot} className="trace-draw" fill="none" stroke={NEON.alarm} strokeWidth="2.6" strokeLinejoin="round" style={{ animationDuration: "0.9s", animationDelay: "1.45s" }} />
          <path d={parts.calm2} className="trace-draw" fill="none" stroke={NEON.vital} strokeWidth="2.4" strokeLinejoin="round" style={{ animationDuration: "1.3s", animationDelay: "2.35s" }} />
        </g>
        <g className="trace-label" style={{ animationDelay: "0.8s" }}>
          <text x="20" y="214" fill="#94A3C4" fontSize="17">Normal traffic · hover the trace</text>
        </g>
        <g className="trace-label" style={{ animationDelay: "1.9s" }}>
          <line x1={parts.hotStart} x2={parts.hotStart} y1="34" y2="196" stroke={NEON.alarm} strokeDasharray="4 5" opacity="0.7" />
          <text x={parts.hotStart - 10} y="26" textAnchor="end" fill={NEON.alarm} fontSize="17" fontWeight="600">Lobby camera hacked, phoning home</text>
        </g>
        <g className="trace-label" style={{ animationDelay: "2.7s" }}>
          <line x1={parts.hotEnd} x2={parts.hotEnd} y1="34" y2="196" stroke={NEON.vital} strokeDasharray="4 5" opacity="0.7" />
          <text x={parts.hotEnd + 10} y="26" fill={NEON.vital} fontSize="17" fontWeight="600">Stopped, after you approved</text>
        </g>
        {phases.map((p, i) => (
          <rect key={i} x={p.x0} y="0" width={p.x1 - p.x0} height="230" fill="transparent" className="cursor-crosshair"
                onMouseMove={(e) => setHover({ phase: i, x: e.clientX, y: e.clientY })} onMouseLeave={() => setHover(null)} />
        ))}
      </svg>
      {hover && <TipCard x={hover.x} y={hover.y - 6} title={phases[hover.phase].title} content={phases[hover.phase].body} tone={phases[hover.phase].tone} />}
    </div>
  );
}

/** Live dashboard trace: one beat per incoming event, coloured by how alarming it looks. Hover any beat for details. */
export function LiveTrace({ events, anomalies }: { events: LogEvent[]; anomalies: Anomaly[] }) {
  const N = 90, W = 1000, base = 118, H = 92;
  const slot = W / N;
  const [hover, setHover] = useState<{ i: number; x: number; y: number } | null>(null);
  const shown = events.slice(-N);
  const offset = events.length - shown.length;
  const beats = shown.map((e, i) => {
    const heat = heatOf(e, anomalies);
    return { d: beat(i * slot, slot, base, HEAT_AMP[heat], H), stroke: HEAT_STROKE[heat], key: offset + i, heat, e };
  });
  const ticks = shown.filter((_, i) => i % 18 === 0).map((e, j) => ({ x: j * 18 * slot, t: clock(e.timestamp) }));
  const headX = shown.length * slot;
  const hb = hover ? beats[hover.i] : null;
  const match = hb ? heatReason(hb.e, anomalies) : null;
  return (
    <div className="relative">
      <svg viewBox={`0 0 ${W} 170`} className="h-auto w-full" role="img"
           aria-label={`Live network trace of the last ${shown.length} events; red beats belong to a detected attack`}>
        <GlowDefs id="live" />
        <rect width={W} height="146" fill="url(#live-grid)" opacity="0.7" />
        <line x1="0" x2={W} y1={base} y2={base} stroke={NEON.grid} />
        {hover && <rect x={hover.i * slot} y="0" width={slot} height="146" fill={hb ? hb.stroke : NEON.net} opacity="0.14" />}
        <g filter="url(#live-glow)">
          {beats.map((b) => <path key={b.key} d={b.d} fill="none" stroke={b.stroke} strokeWidth="2" strokeLinejoin="round" />)}
        </g>
        {shown.length > 0 && shown.length < N && <circle cx={headX} cy={base} r="4.5" fill={NEON.vital} className="live-dot" filter="url(#live-glow)" />}
        {ticks.map((t) => <text key={t.x} x={t.x + 2} y="164" fill="#5F6E8F" fontSize="12" fontFamily="JetBrains Mono">{t.t}</text>)}
        {shown.length === 0 && (
          <text x={W / 2} y={base - 30} textAnchor="middle" fill="#5F6E8F" fontSize="16">
            Choose a scenario and start the replay to see the network's pulse
          </text>
        )}
        <rect x="0" y="0" width={W} height="146" fill="transparent" className="cursor-crosshair"
              onMouseMove={(e) => {
                const r = e.currentTarget.getBoundingClientRect();
                const i = Math.floor(((e.clientX - r.left) / r.width) * N);
                setHover(i >= 0 && i < shown.length ? { i, x: e.clientX, y: e.clientY } : null);
              }}
              onMouseLeave={() => setHover(null)} />
      </svg>
      {hover && hb && (
        <TipCard x={hover.x} y={hover.y - 8} tone={hb.heat === "hot" ? "alarm" : hb.heat === "warn" ? "warn" : "vital"} width={300}
                 title={<span className="font-mono text-[13px]">{clock(hb.e.timestamp)} · {hb.e.host}</span>}
                 content={<>
                   <span className="block text-fg">{describe(hb.e)}</span>
                   <span className="mt-1.5 block">
                     {hb.heat === "hot" && match ? <>Part of: <b className="text-alarm">{KIND_LABEL[match.kind] ?? match.kind}</b></>
                       : hb.heat === "warn" ? "A failed login. One on its own is normal; many in a row is not."
                       : "Matches the learned normal pattern."}
                   </span>
                 </>} />
      )}
    </div>
  );
}
