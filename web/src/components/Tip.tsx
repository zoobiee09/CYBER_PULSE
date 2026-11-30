import { cloneElement, isValidElement, useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactElement, type ReactNode } from "react";
import { createPortal } from "react-dom";

type Tone = "net" | "vital" | "alarm" | "warn" | "agent";
const TONE: Record<Tone, string> = {
  net: "border-net/60 shadow-[0_0_24px_-4px_rgb(var(--net)/0.6)]",
  vital: "border-vital/60 shadow-[0_0_24px_-4px_rgb(var(--vital)/0.6)]",
  alarm: "border-alarm/60 shadow-[0_0_24px_-4px_rgb(var(--alarm)/0.7)]",
  warn: "border-warn/60 shadow-[0_0_24px_-4px_rgb(var(--warn)/0.6)]",
  agent: "border-agent/60 shadow-[0_0_24px_-4px_rgb(var(--agent)/0.7)]",
};

/** The floating card itself, positioned in the viewport so no scroll box can clip it. */
export function TipCard({ x, y, content, title, tone = "net", width = 280 }:
  { x: number; y: number; content: ReactNode; title?: ReactNode; tone?: Tone; width?: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: x, top: y, below: false });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const h = el.offsetHeight, w = el.offsetWidth, m = 10;
    const below = y - h - 14 < m;
    const left = Math.min(Math.max(x - w / 2, m), window.innerWidth - w - m);
    setPos({ left, top: below ? y + 18 : y - h - 14, below });
  }, [x, y, content]);
  return createPortal(
    <div ref={ref} role="tooltip"
         className={`tip-pop pointer-events-none fixed z-[100] rounded-lg border bg-[#0A1020]/95 px-3.5 py-2.5 text-[13px] leading-snug text-fg backdrop-blur ${TONE[tone]}`}
         style={{ left: pos.left, top: pos.top, width, ["--origin" as string]: pos.below ? "top center" : "bottom center", ["--from-y" as string]: pos.below ? "-4px" : "4px" }}>
      {title && <div className="mb-1 text-[14px] font-semibold text-fg">{title}</div>}
      <div className="text-muted">{content}</div>
    </div>,
    document.body,
  );
}

/** Wrap any element: hovering or focusing it pops up a neon card above it. */
export function Tip({ children, content, title, tone = "net", width, delay = 120 }:
  { children: ReactElement; content: ReactNode; title?: ReactNode; tone?: Tone; width?: number; delay?: number }) {
  const [at, setAt] = useState<{ x: number; y: number } | null>(null);
  const timer = useRef<number>();
  const show = useCallback((el: HTMLElement) => {
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => {
      const r = el.getBoundingClientRect();
      setAt({ x: r.left + r.width / 2, y: r.top });
    }, delay);
  }, [delay]);
  const hide = useCallback(() => { window.clearTimeout(timer.current); setAt(null); }, []);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  useEffect(() => {
    if (!at) return;
    const off = () => setAt(null);
    window.addEventListener("scroll", off, true);
    return () => window.removeEventListener("scroll", off, true);
  }, [at]);
  if (!isValidElement(children)) return children;
  const child = children as ReactElement<Record<string, unknown>>;
  const wrap = (name: string, fn: (e: React.SyntheticEvent<HTMLElement>) => void) => (e: React.SyntheticEvent<HTMLElement>) => {
    fn(e);
    (child.props[name] as ((e: unknown) => void) | undefined)?.(e);
  };
  return (
    <>
      {cloneElement(child, {
        onMouseEnter: wrap("onMouseEnter", (e) => show(e.currentTarget)),
        onMouseLeave: wrap("onMouseLeave", hide),
        onFocus: wrap("onFocus", (e) => { if (e.currentTarget.matches(":focus-visible")) show(e.currentTarget); }),
        onBlur: wrap("onBlur", hide),
        onClick: wrap("onClick", hide),
      })}
      {at && <TipCard x={at.x} y={at.y} content={content} title={title} tone={tone} width={width} />}
    </>
  );
}

/** Pointer-following spotlight for .spotlight elements. */
export function spotlight(e: React.MouseEvent<HTMLElement>) {
  const r = e.currentTarget.getBoundingClientRect();
  e.currentTarget.style.setProperty("--mx", `${e.clientX - r.left}px`);
  e.currentTarget.style.setProperty("--my", `${e.clientY - r.top}px`);
}
