"""The "pattern of life" engine.

`BaselineProfile.learn()` builds a statistical picture of normal behaviour from historical logs.
`detect_anomalies()` compares new telemetry against it. This layer is deliberately deterministic
(no LLM): it is cheap, explainable, and runs on every batch. The LLM agents only see what this
layer flags.
"""
from __future__ import annotations

import ipaddress
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from cyberpulse.config import SETTINGS, Settings
from cyberpulse.state import Anomaly, LogEvent

SUSPICIOUS_BINARIES: dict[str, str] = {
    "rclone": "cloud sync / exfil tool",
    "megasync": "cloud sync / exfil tool",
    "curl": "download utility",
    "wget": "download utility",
    "nc": "netcat",
    "ncat": "netcat",
    "mimikatz": "credential dumper",
    "psexec": "remote execution",
}
SUSPICIOUS_CMD_MARKERS: tuple[str, ...] = ("-enc", "-encodedcommand", "/tmp/.", "| sh", "| bash", "downloadstring")


def _is_internal(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _bucket(ts: datetime, minutes: int) -> datetime:
    return ts - timedelta(minutes=ts.minute % minutes, seconds=ts.second, microseconds=ts.microsecond)


def _mean_std(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    if len(values) == 1:
        return float(values[0]), 0.0
    return statistics.fmean(values), statistics.pstdev(values)


@dataclass
class BaselineProfile:
    user_ips: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    user_hours: dict[str, tuple[int, int]] = field(default_factory=dict)
    known_ips: set[str] = field(default_factory=set)
    known_destinations: set[str] = field(default_factory=set)
    known_ports: set[int] = field(default_factory=set)
    host_processes: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    host_external: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))  # host -> external dsts
    failures_per_window: tuple[float, float] = (0.0, 0.0)
    bytes_per_flow: tuple[float, float] = (0.0, 0.0)
    event_count: int = 0

    @classmethod
    def learn(cls, events: list[LogEvent], settings: Settings = SETTINGS) -> "BaselineProfile":
        p = cls(event_count=len(events))
        hours: dict[str, list[int]] = defaultdict(list)
        fail_windows: Counter[tuple[str, datetime]] = Counter()
        byte_samples: list[float] = []

        for e in events:
            if e.src_ip:
                p.known_ips.add(e.src_ip)
            if e.source == "auth":
                if e.status == "success" and e.user:
                    if e.src_ip:
                        p.user_ips[e.user].add(e.src_ip)
                    hours[e.user].append(e.timestamp.hour)
                if e.status == "failure" and e.src_ip:
                    fail_windows[(e.src_ip, _bucket(e.timestamp, settings.window_minutes))] += 1
            elif e.source == "network":
                if e.dst_ip:
                    p.known_destinations.add(e.dst_ip)
                    if not _is_internal(e.dst_ip):
                        p.host_external[e.host].add(e.dst_ip)
                if e.dst_port:
                    p.known_ports.add(e.dst_port)
                if e.bytes_out is not None:
                    byte_samples.append(float(e.bytes_out))
            elif e.source == "sysmon" and e.process:
                p.host_processes[e.host].add(e.process.lower())

        p.user_hours = {u: (min(h), max(h)) for u, h in hours.items()}
        # include zero-failure windows implicitly: baseline mean is small and std small
        p.failures_per_window = _mean_std([float(c) for c in fail_windows.values()] or [0.0])
        p.bytes_per_flow = _mean_std(byte_samples)
        return p


# ----------------------------------------------------------------------------- detection
def detect_anomalies(
    events: list[LogEvent], profile: BaselineProfile, settings: Settings = SETTINGS
) -> tuple[list[Anomaly], dict]:
    """Return (anomalies, metrics). An empty anomaly list means the batch looks normal."""
    anomalies: list[Anomaly] = []
    counter = 0

    def add(kind: str, desc: str, entity: str, first: datetime, last: datetime,
            score: float, host: str | None = None, **evidence: object) -> None:
        nonlocal counter
        counter += 1
        anomalies.append(Anomaly(anomaly_id=f"A-{counter:03d}", kind=kind, description=desc, entity=entity,
                                 host=host, first_seen=first, last_seen=last,
                                 score=round(min(max(score, 0.0), 1.0), 2), evidence=dict(evidence)))

    # 1) failed-login spikes per source ip per window
    fail_mean, fail_std = profile.failures_per_window
    dynamic_threshold = max(settings.failed_login_threshold, fail_mean + settings.zscore_threshold * fail_std)
    windows: dict[tuple[str, datetime], list[LogEvent]] = defaultdict(list)
    for e in events:
        if e.source == "auth" and e.status == "failure" and e.src_ip:
            windows[(e.src_ip, _bucket(e.timestamp, settings.window_minutes))].append(e)

    hot = {ip for (ip, _), evs in windows.items() if len(evs) >= dynamic_threshold}
    # once an ip spikes in any window, attribute ALL its failures in the batch to the finding
    spiking_ips: dict[str, list[LogEvent]] = {
        ip: [e for e in events if e.source == "auth" and e.status == "failure" and e.src_ip == ip] for ip in hot
    }
    for ip, evs in spiking_ips.items():
        users = sorted({e.user for e in evs if e.user})
        add("failed_login_spike", f"{len(evs)} failed logins from {ip} against {len(users)} account(s)",
            ip, evs[0].timestamp, evs[-1].timestamp, score=0.6 + min(len(evs) / 200, 0.35),
            host=evs[0].host, service=evs[0].event, failures=len(evs), targeted_users=users,
            baseline_mean_per_window=round(fail_mean, 2), threshold=round(dynamic_threshold, 2),
            external_source=not _is_internal(ip))

    # 2) successful login after a spike from the same source  (credential compromise)
    for e in events:
        if e.source == "auth" and e.status == "success" and e.src_ip in spiking_ips:
            add("success_after_failures", f"Successful login as '{e.user}' from {e.src_ip} right after a brute-force spike",
                e.src_ip, e.timestamp, e.timestamp, score=0.95, host=e.host, user=e.user, service=e.event)

    # 3) unknown source ip / 4) off-hours activity on successful logins
    compromised_logins = {(e.user, e.src_ip, e.timestamp) for e in events
                          if e.source == "auth" and e.status == "success" and e.src_ip in spiking_ips}
    for e in events:
        if e.source != "auth" or e.status != "success" or not e.user:
            continue
        already_flagged = (e.user, e.src_ip, e.timestamp) in compromised_logins   # same event, one finding
        if (not already_flagged and e.src_ip and e.src_ip not in profile.user_ips.get(e.user, set())
                and e.src_ip not in profile.known_ips):
            add("unknown_source_ip", f"User '{e.user}' logged in from never-seen IP {e.src_ip}",
                e.src_ip, e.timestamp, e.timestamp, score=0.7, host=e.host, user=e.user,
                external_source=not _is_internal(e.src_ip))
        lo_hi = profile.user_hours.get(e.user)
        if lo_hi and not (lo_hi[0] - 1 <= e.timestamp.hour <= lo_hi[1] + 1):
            add("off_hours_activity", f"User '{e.user}' active at {e.timestamp:%H:%M}, normal window {lo_hi[0]:02d}-{lo_hi[1]:02d}h",
                e.user, e.timestamp, e.timestamp, score=0.55, host=e.host, user=e.user)

    # 5) outbound volume anomalies (aggregate per host -> destination)
    b_mean, b_std = profile.bytes_per_flow
    flows: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for e in events:
        if e.source == "network" and e.dst_ip and e.bytes_out is not None:
            flows[(e.host, e.dst_ip)].append(e)
    for (host, dst), evs in flows.items():
        total = sum(e.bytes_out or 0 for e in evs)
        z = (max(e.bytes_out or 0 for e in evs) - b_mean) / b_std if b_std else 0.0
        if total >= settings.exfil_bytes_floor and z >= settings.zscore_threshold:
            add("exfil_volume", f"{host} sent {total / 1024**2:,.0f} MB to {dst} (z-score {z:.1f})",
                dst, evs[0].timestamp, evs[-1].timestamp, score=min(0.5 + z / 40, 0.97), host=host,
                total_mb=round(total / 1024**2), zscore=round(z, 1), flows=len(evs),
                known_destination=dst in profile.known_destinations)

    # 6) beaconing: regular, periodic connections host -> external dst (C2 heartbeat)
    beacon_pairs: set[tuple[str, str]] = set()
    conns: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for e in events:
        if e.source == "network" and e.dst_ip and not _is_internal(e.dst_ip):
            conns[(e.host, e.dst_ip)].append(e)
    for (host, dst), evs in conns.items():
        if len(evs) < settings.beacon_min_events:
            continue
        gaps = [(b.timestamp - a.timestamp).total_seconds() for a, b in zip(evs, evs[1:])]
        mean_gap, std_gap = _mean_std(gaps)
        if mean_gap > 0 and std_gap / mean_gap <= settings.beacon_max_jitter:
            beacon_pairs.add((host, dst))
            add("beaconing", f"{host} beacons to {dst}:{evs[0].dst_port} every ~{mean_gap:.0f}s ({len(evs)} times, "
                f"jitter {std_gap / mean_gap:.0%})", dst, evs[0].timestamp, evs[-1].timestamp, score=0.9, host=host,
                interval_s=round(mean_gap), connections=len(evs), port=evs[0].dst_port,
                host_had_external_traffic=bool(profile.host_external.get(host)))

    # 7) unusual outbound ports (one finding per host/dst/port, not per packet)
    odd_ports: dict[tuple[str, str, int], list[LogEvent]] = defaultdict(list)
    for e in events:
        if (e.source == "network" and e.dst_port and e.dst_port not in profile.known_ports
                and e.dst_ip and not _is_internal(e.dst_ip) and (e.host, e.dst_ip) not in beacon_pairs):
            odd_ports[(e.host, e.dst_ip, e.dst_port)].append(e)
    for (host, dst, port), evs in odd_ports.items():
        add("non_standard_port", f"{host} connected to {dst}:{port} (port never seen in baseline)",
            dst, evs[0].timestamp, evs[-1].timestamp, score=0.65, host=host, port=port, connections=len(evs))

    # 8) internal scanning / worm propagation: one host touching many internal peers fast
    peers: dict[tuple[str, datetime], dict[str, LogEvent]] = defaultdict(dict)
    for e in events:
        if e.source == "network" and e.dst_ip and _is_internal(e.dst_ip):
            peers[(e.host, _bucket(e.timestamp, settings.window_minutes))].setdefault(e.dst_ip, e)
    scanners: dict[str, list[LogEvent]] = defaultdict(list)
    for (host, _), seen in peers.items():
        if len(seen) >= settings.scan_min_targets:
            scanners[host].extend(seen.values())
    for host, evs in scanners.items():
        ports = sorted({e.dst_port for e in evs if e.dst_port})
        add("internal_scan", f"{host} probed {len(evs)} internal hosts on port(s) {ports} within minutes",
            host, evs[0].timestamp, evs[-1].timestamp, score=0.85, host=host, targets=len(evs), ports=ports)

    # 9) suspicious process execution
    for e in events:
        if e.source != "sysmon" or not e.process:
            continue
        proc = e.process.lower()
        stem = proc.removesuffix(".exe")
        cmd = (e.command_line or "").lower()
        new_for_host = proc not in profile.host_processes.get(e.host, set())
        reason = SUSPICIOUS_BINARIES.get(stem)
        marker = next((m for m in SUSPICIOUS_CMD_MARKERS if m in cmd), None)
        if new_for_host and (reason or marker):
            add("suspicious_process", f"New process '{e.process}' on {e.host}: {reason or 'suspicious command line'}",
                e.host, e.timestamp, e.timestamp, score=0.8 if reason and marker else 0.7, host=e.host,
                process=e.process, pid=e.pid, user=e.user, command_line=e.command_line, marker=marker)

    metrics = {
        "events_analyzed": len(events),
        "by_source": dict(Counter(e.source for e in events)),
        "auth_failures": sum(1 for e in events if e.source == "auth" and e.status == "failure"),
        "total_mb_out": round(sum(e.bytes_out or 0 for e in events) / 1024**2, 1),
        "unique_src_ips": len({e.src_ip for e in events if e.src_ip}),
        "anomaly_count": len(anomalies),
        "baseline_events": profile.event_count,
    }
    return anomalies, metrics
