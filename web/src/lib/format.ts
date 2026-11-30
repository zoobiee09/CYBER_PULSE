import type { Anomaly, LogEvent } from "./types";

export type Heat = "calm" | "warn" | "hot";

/** The detected pattern (if any) that this event is part of. */
export function heatReason(e: LogEvent, anomalies: Anomaly[]): Anomaly | null {
  for (const a of anomalies) {
    const ev = a.evidence ?? {};
    if (a.kind === "beaconing" || a.kind === "exfil_volume" || a.kind === "non_standard_port") {
      if (e.source === "network" && e.dst_ip === a.entity && (!a.host || e.host === a.host)) return a;
    } else if (a.kind === "internal_scan") {
      if (e.source === "network" && e.host === a.host && e.dst_port === ((ev.ports as number[]) ?? [])[0]) return a;
    } else if (a.kind === "suspicious_process") {
      if (e.source === "sysmon" && e.host === a.host && e.pid === ev.pid) return a;
    } else if (a.kind === "failed_login_spike" || a.kind === "success_after_failures" || a.kind === "unknown_source_ip") {
      if (e.source === "auth" && e.src_ip === a.entity) return a;
    }
  }
  return null;
}

/** How alarming an event looks, given what detection has found so far.
 *  Earlier events turn red once the pattern they belong to is recognised. */
export function heatOf(e: LogEvent, anomalies: Anomaly[]): Heat {
  if (heatReason(e, anomalies)) return "hot";
  if (e.source === "auth" && e.status === "failure") return "warn";
  return "calm";
}

export const clock = (iso?: string | null) => (iso ? iso.slice(11, 19) : "--:--:--");
export const day = (iso?: string | null) => {
  if (!iso) return "";
  const d = new Date(iso.slice(0, 10) + "T00:00:00");
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
};

export function mb(bytes?: number) {
  if (!bytes) return "";
  const m = bytes / 1024 ** 2;
  return m >= 1 ? `${m.toFixed(m >= 100 ? 0 : 1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

/** One readable line per raw event, for the live feed. */
export function describe(e: LogEvent): string {
  if (e.source === "auth") {
    const how = e.event === "ssh_login" ? "SSH login" : e.event === "telnet_login" ? "Telnet login" : "Windows sign-in";
    const outcome = e.status === "failure" ? "failed" : "succeeded";
    return `${how} as ${e.user ?? "?"} ${outcome}${e.src_ip ? ` from ${e.src_ip}` : ""}`;
  }
  if (e.source === "network") return `Sent ${mb(e.bytes_out) || "data"} to ${e.dst_ip}:${e.dst_port}`;
  return `Started ${e.process}${e.command_line ? `: ${e.command_line}` : ""}`;
}

export const sourceLabel: Record<string, string> = { auth: "login", network: "network", sysmon: "program" };
