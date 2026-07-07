#!/usr/bin/env python3
"""
============================================================================
NIDS Rule & Analysis Engine
============================================================================
Continuously tails raw_traffic.log (produced by the C capture_engine),
applies a lightweight Snort-style rules engine (defined in rules.json),
and emits alerts to alerts.json. On a positive detection it also triggers
an automated response (append offending IP to blocklist.txt, optionally
issue an iptables DROP rule).

Detection signatures implemented (signature-based methodology):
  1. SYN Flood (DoS)         - > N TCP SYN-only packets, single src->dst, in T seconds
  2. Port Scan (Recon)       - > N distinct destination ports from one src, in T seconds
  3. OS Fingerprint / Stealth Scan - Nmap-style NULL/FIN/XMAS flag probes
  4. Distributed DoS (DDoS)  - > N distinct source IPs SYN-flooding one dst, in T seconds
  5. Malicious Payload       - payload contains a known SQLi/XSS/exploit keyword

Plus a second, complementary methodology (anomaly-based detection):
  6. Anomalous Traffic Volume - statistical (z-score) deviation from a rolling
     baseline of packets/sec, catching novel floods that don't match a fixed
     signature yet. This is the "second primary methodology" alongside
     signature matching that most NIDS literature (and tools like
     Snort/Suricata in their anomaly-preprocessor modes) describe.

In addition to alerting, this engine continuously publishes live network
telemetry to network_stats.json:
  - Real-time throughput (packets/sec, Kbps), sampled once per second
  - A rolling port-activity map (which destination ports are seeing
    traffic right now, and which ones are currently flagged as being
    scanned) for the dashboard's port-scan visualization.

Run:
    python3 analysis_engine.py
    (Ctrl+C to stop)

Dependencies: Python 3.8+, standard library only (no pip installs required).
============================================================================
"""

import base64
import json
import os
import statistics
import subprocess
import sys
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Configuration / file paths (all relative to this script's directory so it
# behaves consistently regardless of the caller's current working directory)
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RAW_LOG_PATH = os.path.join(BASE_DIR, "raw_traffic.log")
RULES_PATH = os.path.join(BASE_DIR, "rules.json")
ALERTS_PATH = os.path.join(BASE_DIR, "alerts.json")
BLOCKLIST_PATH = os.path.join(BASE_DIR, "blocklist.txt")
NETWORK_STATS_PATH = os.path.join(BASE_DIR, "network_stats.json")

POLL_INTERVAL_SECONDS = 0.5   # how often we check the log for new lines
MAX_ALERTS_KEPT = 2000        # cap alerts.json growth for a long-running demo


def load_rules():
    """Load (or reload) the rules definition file."""
    with open(RULES_PATH, "r") as f:
        return json.load(f)


def atomic_write_json(path, data):
    """
    Write JSON to `path` without ever leaving a concurrent reader (the
    dashboard) looking at a half-written file. We write to a temp file
    in the same directory and os.replace() it into place, which is an
    atomic rename on POSIX filesystems.
    """
    tmp_path = path + ".tmp"
    with open(tmp_path, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp_path, path)


class AlertStore:
    """
    Handles safe, atomic read/append/write of alerts.json so the web
    dashboard (a concurrent reader) never observes a half-written file.
    """

    def __init__(self, path):
        self.path = path
        if not os.path.exists(self.path):
            atomic_write_json(self.path, [])

    def append(self, alert):
        try:
            with open(self.path, "r") as f:
                alerts = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            alerts = []

        alerts.append(alert)
        # Keep the file bounded for a long-running demo; dashboard only
        # needs recent history anyway.
        if len(alerts) > MAX_ALERTS_KEPT:
            alerts = alerts[-MAX_ALERTS_KEPT:]

        atomic_write_json(self.path, alerts)


class BlocklistManager:
    """Maintains blocklist.txt and (optionally) fires mock/real iptables commands."""

    def __init__(self, response_cfg):
        self.enabled = response_cfg.get("auto_block_enabled", True)
        self.mock_mode = response_cfg.get("iptables_mock_mode", True)
        self.path = BLOCKLIST_PATH
        self.blocked_ips = set()

        if os.path.exists(self.path):
            with open(self.path, "r") as f:
                for line in f:
                    ip = line.strip()
                    if ip:
                        self.blocked_ips.add(ip)

    def block(self, ip, reason):
        if not self.enabled:
            return
        if ip in self.blocked_ips:
            return  # already blocked, avoid duplicate noise

        self.blocked_ips.add(ip)
        with open(self.path, "a") as f:
            f.write(f"{ip}\n")

        cmd = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
        if self.mock_mode:
            print(f"[RESPONSE][MOCK] Would execute: {' '.join(cmd)}  (reason: {reason})")
        else:
            try:
                # NOTE: real execution requires root privileges and a Linux
                # host with iptables installed. Use with caution.
                subprocess.run(cmd, check=True)
                print(f"[RESPONSE] Blocked {ip} via iptables (reason: {reason})")
            except (subprocess.CalledProcessError, FileNotFoundError) as e:
                print(f"[RESPONSE][ERROR] Failed to execute iptables for {ip}: {e}")


class LogTailer:
    """
    A simple `tail -f`-style reader for raw_traffic.log. Handles the file
    not existing yet (capture engine may start slightly after this script),
    and buffers partial lines that arrive before their trailing newline.
    """

    def __init__(self, path):
        self.path = path
        self._fh = None
        self._inode = None
        # Snapshot the size *now* (engine start time). If the log already
        # has backlog from a previous run, we skip straight to this offset
        # so we only process traffic from this point forward. If the file
        # doesn't exist yet (capture engine hasn't started), this is 0, so
        # whatever gets written first is treated as new traffic.
        self._start_offset = os.path.getsize(path) if os.path.exists(path) else 0

    def _ensure_open(self):
        if self._fh is not None:
            return
        if not os.path.exists(self.path):
            return
        self._fh = open(self.path, "r")
        self._fh.seek(self._start_offset)
        self._inode = os.fstat(self._fh.fileno()).st_ino

    def poll_lines(self):
        """Return a list of newly available complete lines (may be empty)."""
        self._ensure_open()
        if self._fh is None:
            return []

        # Detect log rotation/truncation (e.g. capture engine restarted)
        try:
            current_inode = os.stat(self.path).st_ino
            if current_inode != self._inode:
                self._fh.close()
                self._fh = None
                self._ensure_open()
        except FileNotFoundError:
            return []

        lines = self._fh.readlines()
        return [line.rstrip("\n") for line in lines if line.strip()]


def parse_csv_line(line):
    """
    Parse one CSV record from the C capture engine:
      timestamp,src_ip,dst_ip,src_port,dst_port,protocol,payload_len,tcp_flags,payload_b64,wire_len
    Returns a dict, or None if the line is malformed.

    `wire_len` (field 10) is optional for backward compatibility with logs
    written before this field existed; when absent we fall back to
    payload_len, which understates true bandwidth (it excludes headers)
    but keeps the throughput graph functional rather than breaking.
    """
    parts = line.split(",")
    if len(parts) < 9:
        return None
    try:
        payload_len = int(parts[6])
        wire_len = int(parts[9]) if len(parts) > 9 and parts[9] != "" else payload_len
        return {
            "timestamp": float(parts[0]),
            "src_ip": parts[1],
            "dst_ip": parts[2],
            "src_port": int(parts[3]),
            "dst_port": int(parts[4]),
            "protocol": parts[5],
            "payload_len": payload_len,
            "tcp_flags": parts[7],
            "payload_b64": parts[8],
            "wire_len": wire_len,
        }
    except (ValueError, IndexError):
        return None


def decode_payload(payload_b64):
    """Best-effort base64 decode -> UTF-8 text (ignoring undecodable bytes)."""
    if not payload_b64:
        return ""
    try:
        raw = base64.b64decode(payload_b64, validate=False)
        return raw.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def make_alert(rule_name, severity, src_ip, dst_ip, extra=None):
    alert = {
        "alert_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule": rule_name,
        "severity": severity,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
    }
    if extra:
        alert.update(extra)
    return alert


class NetworkStatsTracker:
    """
    Tracks live network telemetry independent of the detection rules:
      - Per-second throughput history (packets/sec, Kbps) for a live
        speed graph.
    - A rolling window of per-destination-port activity, so the
        dashboard can render "which ports are alive right now" — the
        foundation of the port-scan visualization.

    This is wall-clock driven (uses time.time()) rather than packet
    timestamps, so the graph keeps moving (showing zero) even during
    idle periods with no captured traffic, instead of freezing.
    """

    def __init__(self, history_seconds=120, port_window_seconds=30, top_ports=80):
        self.history_seconds = history_seconds
        self.port_window_seconds = port_window_seconds
        self.top_ports = top_ports

        now_sec = int(time.time())
        self.current_second = now_sec
        self.cur_packets = 0
        self.cur_bytes = 0
        self.history = deque(maxlen=history_seconds)

        self.port_events = deque()  # (timestamp, port, protocol)

        self.session_packets = 0
        self.session_bytes = 0

    def _flush_to(self, target_second):
        """Close out the current second bucket and fast-forward to target_second,
        filling any fully-idle seconds in between with zero-throughput points."""
        if target_second <= self.current_second:
            return

        self.history.append({
            "t": self.current_second,
            "packets": self.cur_packets,
            "kbps": round((self.cur_bytes * 8) / 1000.0, 2),
        })

        gap = target_second - self.current_second
        for s in range(1, gap):
            self.history.append({"t": self.current_second + s, "packets": 0, "kbps": 0.0})

        self.current_second = target_second
        self.cur_packets = 0
        self.cur_bytes = 0

    def tick(self):
        """Call periodically (even with no packets) so idle seconds still
        get flushed into history and the live graph doesn't stall."""
        now_sec = int(time.time())
        if now_sec != self.current_second:
            self._flush_to(now_sec)

    def record_packet(self, pkt):
        now = time.time()
        now_sec = int(now)
        if now_sec != self.current_second:
            self._flush_to(now_sec)

        length = pkt.get("wire_len") or pkt.get("payload_len", 0)
        self.cur_packets += 1
        self.cur_bytes += length
        self.session_packets += 1
        self.session_bytes += length

        if pkt.get("dst_port", 0) > 0:
            self.port_events.append((now, pkt["dst_port"], pkt["protocol"]))
        self._prune_ports(now)

    def _prune_ports(self, now):
        while self.port_events and now - self.port_events[0][0] > self.port_window_seconds:
            self.port_events.popleft()

    def snapshot(self, scanned_ports):
        """Build the full network_stats.json payload."""
        self.tick()
        self._prune_ports(time.time())

        counts = {}
        for _, port, proto in self.port_events:
            entry = counts.setdefault(port, {"port": port, "count": 0, "protocol": proto})
            entry["count"] += 1
            entry["protocol"] = proto
        active_ports = sorted(counts.values(), key=lambda x: -x["count"])[: self.top_ports]

        last = self.history[-1] if self.history else None
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "current": {
                # Most recently *completed* second — up to ~1s of lag, but
                # avoids reporting a partially-filled, misleadingly-low bucket.
                "packets_per_sec": last["packets"] if last else 0,
                "kbps": last["kbps"] if last else 0.0,
            },
            "session_totals": {
                "packets": self.session_packets,
                "bytes": self.session_bytes,
            },
            "throughput_history": list(self.history),
            "ports": {
                "active": active_ports,
                "scanned": sorted(scanned_ports),
                "window_seconds": self.port_window_seconds,
            },
        }


class DetectionEngine:
    """
    Stateful detection engine. Holds sliding-window trackers for SYN flood
    and port scan detection, plus per-rule cooldowns so a sustained attack
    generates one alert per cooldown window rather than one per packet.
    """

    def __init__(self, rules, alert_store, blocklist):
        self.rules = rules
        self.alert_store = alert_store
        self.blocklist = blocklist

        # (src_ip, dst_ip) -> deque of timestamps of SYN-only packets
        self.syn_tracker = defaultdict(deque)
        # src_ip -> deque of (timestamp, dst_port)
        self.portscan_tracker = defaultdict(deque)
        # src_ip -> deque of timestamps of stealth-scan (NULL/FIN/XMAS) probes
        self.fingerprint_tracker = defaultdict(deque)
        # dst_ip -> deque of (timestamp, src_ip) for distributed SYN floods
        self.ddos_tracker = defaultdict(deque)

        # Cooldown bookkeeping: key -> last_alert_time, so we don't spam
        # identical alerts every single packet during a sustained attack.
        self.cooldowns = {}

        # (timestamp, port) for every port observed as part of a confirmed
        # port-scan alert — feeds the dashboard's "flagged" port highlight.
        self.recently_scanned_ports = deque()

        self.stats = {
            "syn_flood": 0,
            "port_scan": 0,
            "os_fingerprint_scan": 0,
            "ddos_flood": 0,
            "malicious_payload": 0,
            "anomaly": 0,
        }

    def _cooldown_ok(self, key, window):
        now = time.time()
        last = self.cooldowns.get(key, 0)
        if now - last >= window:
            self.cooldowns[key] = now
            return True
        return False

    def get_scanned_ports(self, max_age_seconds=120):
        """Distinct ports flagged by a port-scan alert in the last max_age_seconds."""
        now = time.time()
        while self.recently_scanned_ports and now - self.recently_scanned_ports[0][0] > max_age_seconds:
            self.recently_scanned_ports.popleft()
        return {port for _, port in self.recently_scanned_ports}

    def process_packet(self, pkt):
        self._check_syn_flood(pkt)
        self._check_port_scan(pkt)
        self._check_os_fingerprint(pkt)
        self._check_ddos(pkt)
        self._check_malicious_payload(pkt)

    # -- Rule 1: SYN Flood ------------------------------------------------
    def _check_syn_flood(self, pkt):
        cfg = self.rules.get("syn_flood", {})
        if not cfg.get("enabled", True) or pkt["protocol"] != "TCP":
            return
        if pkt["tcp_flags"] != "SYN":  # "only the SYN flag set"
            return

        window = cfg.get("window_seconds", 5)
        threshold = cfg.get("threshold", 100)
        key = (pkt["src_ip"], pkt["dst_ip"])
        dq = self.syn_tracker[key]

        dq.append(pkt["timestamp"])
        # Evict anything outside the sliding window
        while dq and pkt["timestamp"] - dq[0] > window:
            dq.popleft()

        if len(dq) > threshold:
            cooldown_key = ("syn_flood", key)
            if self._cooldown_ok(cooldown_key, window):
                rule_name = cfg.get("rule_name", "SYN Flood (DoS)")
                severity = cfg.get("severity", "High")
                alert = make_alert(
                    rule_name, severity, pkt["src_ip"], pkt["dst_ip"],
                    extra={"detail": f"{len(dq)} SYN packets in {window}s (threshold {threshold})"}
                )
                self.alert_store.append(alert)
                self.stats["syn_flood"] += 1
                self.blocklist.block(pkt["src_ip"], rule_name)
                print(f"[ALERT][{severity}] {rule_name}: {pkt['src_ip']} -> {pkt['dst_ip']}")

    # -- Rule 2: Port Scan --------------------------------------------------
    def _check_port_scan(self, pkt):
        cfg = self.rules.get("port_scan", {})
        if not cfg.get("enabled", True):
            return
        if pkt["protocol"] not in ("TCP", "UDP"):
            return

        window = cfg.get("window_seconds", 10)
        threshold = cfg.get("distinct_port_threshold", 20)
        src_ip = pkt["src_ip"]
        dq = self.portscan_tracker[src_ip]

        dq.append((pkt["timestamp"], pkt["dst_port"], pkt["dst_ip"]))
        while dq and pkt["timestamp"] - dq[0][0] > window:
            dq.popleft()

        distinct_ports = {entry[1] for entry in dq}
        if len(distinct_ports) > threshold:
            cooldown_key = ("port_scan", src_ip)
            if self._cooldown_ok(cooldown_key, window):
                rule_name = cfg.get("rule_name", "Port Scan (Reconnaissance)")
                severity = cfg.get("severity", "Medium")
                # Most recently contacted destination for reporting purposes
                dst_ip = dq[-1][2]
                alert = make_alert(
                    rule_name, severity, src_ip, dst_ip,
                    extra={"detail": f"{len(distinct_ports)} distinct ports in {window}s (threshold {threshold})"}
                )
                self.alert_store.append(alert)
                self.stats["port_scan"] += 1
                self.blocklist.block(src_ip, rule_name)

                scan_time = time.time()
                for port in distinct_ports:
                    self.recently_scanned_ports.append((scan_time, port))

                print(f"[ALERT][{severity}] {rule_name}: {src_ip} scanned {len(distinct_ports)} ports")

    # -- Rule 3: OS Fingerprinting / Stealth Scan --------------------------
    def _check_os_fingerprint(self, pkt):
        """
        Nmap-style stealth scans probe with abnormal TCP flag combinations
        that no normal connection ever produces: a NULL scan sends no flags
        at all, a FIN scan sends only FIN, and an XMAS scan sets FIN+PSH+URG
        together. These are used to fingerprint OS/firewall behavior and to
        slip past simpler filters that only watch for SYN packets.
        """
        cfg = self.rules.get("os_fingerprint_scan", {})
        if not cfg.get("enabled", True) or pkt["protocol"] != "TCP":
            return

        suspicious_patterns = set(cfg.get("suspicious_flag_patterns", ["-", "FIN", "FIN|PSH|URG"]))
        if pkt["tcp_flags"] not in suspicious_patterns:
            return

        window = cfg.get("window_seconds", 10)
        threshold = cfg.get("threshold", 15)
        src_ip = pkt["src_ip"]
        dq = self.fingerprint_tracker[src_ip]

        dq.append(pkt["timestamp"])
        while dq and pkt["timestamp"] - dq[0] > window:
            dq.popleft()

        if len(dq) > threshold:
            cooldown_key = ("os_fingerprint", src_ip)
            if self._cooldown_ok(cooldown_key, window):
                rule_name = cfg.get("rule_name", "OS Fingerprinting / Stealth Scan")
                severity = cfg.get("severity", "Medium")
                flag_desc = pkt["tcp_flags"] if pkt["tcp_flags"] != "-" else "NULL"
                alert = make_alert(
                    rule_name, severity, src_ip, pkt["dst_ip"],
                    extra={"detail": f"{len(dq)} stealth probes ({flag_desc} flags) in {window}s (threshold {threshold})"}
                )
                self.alert_store.append(alert)
                self.stats["os_fingerprint_scan"] += 1
                self.blocklist.block(src_ip, rule_name)
                print(f"[ALERT][{severity}] {rule_name}: {src_ip} -> {pkt['dst_ip']} ({flag_desc})")

    # -- Rule 4: Distributed Denial of Service (DDoS) -----------------------
    def _check_ddos(self, pkt):
        """
        Distinguishes a distributed flood from the single-source SYN flood
        rule above: this fires when *many different source IPs* SYN-flood
        the *same destination* at once, which a single-source threshold
        would never catch (each individual source may stay under it).
        """
        cfg = self.rules.get("ddos_flood", {})
        if not cfg.get("enabled", True) or pkt["protocol"] != "TCP":
            return
        if pkt["tcp_flags"] != "SYN":
            return

        window = cfg.get("window_seconds", 5)
        threshold = cfg.get("distinct_source_threshold", 30)
        dst_ip = pkt["dst_ip"]
        dq = self.ddos_tracker[dst_ip]

        dq.append((pkt["timestamp"], pkt["src_ip"]))
        while dq and pkt["timestamp"] - dq[0][0] > window:
            dq.popleft()

        distinct_sources = {entry[1] for entry in dq}
        if len(distinct_sources) > threshold:
            cooldown_key = ("ddos_flood", dst_ip)
            if self._cooldown_ok(cooldown_key, window):
                rule_name = cfg.get("rule_name", "Distributed Denial of Service (DDoS)")
                severity = cfg.get("severity", "High")
                alert = make_alert(
                    rule_name, severity, "multiple", dst_ip,
                    extra={"detail": f"{len(distinct_sources)} distinct source IPs SYN-flooding {dst_ip} in {window}s"}
                )
                self.alert_store.append(alert)
                self.stats["ddos_flood"] += 1

                # Can't block "multiple" as a single IP — block the top
                # contributing sources instead, capped to avoid over-blocking.
                top_n = cfg.get("auto_block_top_n_sources", 5)
                for src in list(distinct_sources)[:top_n]:
                    self.blocklist.block(src, rule_name)

                print(f"[ALERT][{severity}] {rule_name}: {len(distinct_sources)} sources -> {dst_ip}")

    # -- Rule 5: Malicious Payload -----------------------------------------
    def _check_malicious_payload(self, pkt):
        cfg = self.rules.get("malicious_payload", {})
        if not cfg.get("enabled", True):
            return
        if pkt["payload_len"] == 0 or not pkt["payload_b64"]:
            return

        text = decode_payload(pkt["payload_b64"])
        if not text:
            return

        text_lower = text.lower()
        for keyword in cfg.get("keywords", []):
            if keyword.lower() in text_lower:
                cooldown_key = ("malicious_payload", pkt["src_ip"], keyword)
                if self._cooldown_ok(cooldown_key, 5):
                    rule_name = cfg.get("rule_name", "Malicious Payload (Injection/XSS)")
                    severity = cfg.get("severity", "High")
                    alert = make_alert(
                        rule_name, severity, pkt["src_ip"], pkt["dst_ip"],
                        extra={"detail": f"Matched signature: '{keyword}'"}
                    )
                    self.alert_store.append(alert)
                    self.stats["malicious_payload"] += 1
                    self.blocklist.block(pkt["src_ip"], rule_name)
                    print(f"[ALERT][{severity}] {rule_name}: {pkt['src_ip']} -> {pkt['dst_ip']} ('{keyword}')")
                break  # one alert per packet is enough even if multiple keywords match


class AnomalyDetector:
    """
    Implements the second of the two primary NIDS detection methodologies
    (alongside the signature-based rules in DetectionEngine): rather than
    matching a known pattern, this builds a rolling statistical baseline of
    "normal" traffic volume and flags live readings that deviate from it
    significantly.

    Method: for each completed one-second bucket in the throughput history,
    compute the mean and standard deviation of the preceding baseline_window
    seconds, then compute how many standard deviations (z-score) the latest
    reading is above that mean. A z-score beyond deviation_zscore_threshold
    is flagged as anomalous — this requires no attack signature and can
    catch novel flooding patterns the fixed-threshold rules haven't been
    tuned for yet.

    Deliberately dependency-free (Python's stdlib `statistics` module) so
    the engine needs no ML libraries to demonstrate the methodology.
    """

    def __init__(self, cfg, alert_store):
        self.enabled = cfg.get("enabled", True)
        self.rule_name = cfg.get("rule_name", "Anomalous Traffic Volume")
        self.baseline_window = cfg.get("baseline_window_seconds", 60)
        self.min_samples = cfg.get("min_baseline_samples", 30)
        self.z_threshold = cfg.get("deviation_zscore_threshold", 3.0)
        self.cooldown_seconds = cfg.get("cooldown_seconds", 30)
        self.alert_store = alert_store
        self._last_alert_time = 0.0
        self.stats = 0

    def evaluate(self, throughput_history):
        """
        throughput_history: the NetworkStatsTracker's list of
        {"t": epoch_sec, "packets": int, "kbps": float} points, oldest first.
        """
        if not self.enabled or len(throughput_history) < self.min_samples + 1:
            return  # not enough history yet to establish a meaningful baseline

        # Baseline = everything except the most recent point; current =
        # the most recent completed second.
        baseline_points = throughput_history[:-1][-self.baseline_window:]
        if len(baseline_points) < self.min_samples:
            return

        values = [p["packets"] for p in baseline_points]
        mean = statistics.mean(values)
        stdev = statistics.pstdev(values)
        if stdev == 0:
            stdev = 1.0  # avoid div-by-zero on a perfectly flat baseline

        current = throughput_history[-1]["packets"]
        z_score = (current - mean) / stdev

        # Ignore low-traffic noise (e.g. 2 pkt/s vs baseline of 0) which
        # would otherwise produce a huge but meaningless z-score.
        if z_score >= self.z_threshold and current >= 10:
            now = time.time()
            if now - self._last_alert_time >= self.cooldown_seconds:
                self._last_alert_time = now
                severity = "High" if z_score >= self.z_threshold * 1.5 else "Medium"
                alert = make_alert(
                    self.rule_name, severity, "network-wide", "-",
                    extra={"detail": f"{current} pkt/s vs baseline {mean:.1f}\u00b1{stdev:.1f} pkt/s (z={z_score:.2f})"}
                )
                self.alert_store.append(alert)
                self.stats += 1
                print(f"[ALERT][{severity}] {self.rule_name}: {current} pkt/s (baseline {mean:.1f}\u00b1{stdev:.1f}, z={z_score:.2f})")


def main():
    print("=" * 70)
    print(" NIDS Analysis Engine starting")
    print(f"   Watching   : {RAW_LOG_PATH}")
    print(f"   Rules file : {RULES_PATH}")
    print(f"   Alerts out : {ALERTS_PATH}")
    print(f"   Blocklist  : {BLOCKLIST_PATH}")
    print(f"   Net stats  : {NETWORK_STATS_PATH}")
    print("=" * 70)

    rules = load_rules()
    alert_store = AlertStore(ALERTS_PATH)
    blocklist = BlocklistManager(rules.get("response", {}))
    engine = DetectionEngine(rules, alert_store, blocklist)
    tailer = LogTailer(RAW_LOG_PATH)

    net_cfg = rules.get("network_monitor", {})
    net_tracker = NetworkStatsTracker(
        history_seconds=net_cfg.get("throughput_history_seconds", 120),
        port_window_seconds=net_cfg.get("port_activity_window_seconds", 30),
        top_ports=net_cfg.get("top_ports_displayed", 80),
    )
    stats_write_interval = net_cfg.get("stats_write_interval_seconds", 1)
    scanned_port_retention = net_cfg.get("scanned_port_retention_seconds", 120)
    last_stats_write = 0.0

    # Anomaly-based detection (second core NIDS methodology, alongside the
    # signature-based DetectionEngine above) — reuses the same throughput
    # history the dashboard's speed graph is built from.
    anomaly_detector = AnomalyDetector(rules.get("anomaly_detection", {}), alert_store)

    rules_mtime = os.path.getmtime(RULES_PATH) if os.path.exists(RULES_PATH) else None
    packets_processed = 0

    try:
        while True:
            # Hot-reload rules.json if it changed, so operators can tune
            # thresholds without restarting the engine.
            try:
                current_mtime = os.path.getmtime(RULES_PATH)
                if rules_mtime is None or current_mtime != rules_mtime:
                    rules = load_rules()
                    engine.rules = rules
                    rules_mtime = current_mtime
            except FileNotFoundError:
                pass

            new_lines = tailer.poll_lines()
            for line in new_lines:
                pkt = parse_csv_line(line)
                if pkt is None:
                    continue
                engine.process_packet(pkt)
                net_tracker.record_packet(pkt)
                packets_processed += 1

                if packets_processed % 500 == 0:
                    print(f"[INFO] Processed {packets_processed} packets | "
                          f"Alerts so far: {engine.stats} | Anomalies: {anomaly_detector.stats}")

            # Publish live network telemetry on a fixed cadence, independent
            # of packet arrival, so the dashboard's speed graph keeps
            # ticking (at zero) even when the network goes quiet. The
            # anomaly detector piggybacks on the same cadence since it
            # operates on the same per-second throughput buckets.
            now = time.time()
            if now - last_stats_write >= stats_write_interval:
                scanned_ports = engine.get_scanned_ports(max_age_seconds=scanned_port_retention)
                snapshot = net_tracker.snapshot(scanned_ports)
                atomic_write_json(NETWORK_STATS_PATH, snapshot)
                anomaly_detector.evaluate(snapshot["throughput_history"])
                last_stats_write = now

            time.sleep(POLL_INTERVAL_SECONDS)

    except KeyboardInterrupt:
        print("\n[analysis_engine] Shutting down cleanly...")
        print(f"[analysis_engine] Final stats: {engine.stats} | Anomalies flagged: {anomaly_detector.stats}")
        sys.exit(0)


if __name__ == "__main__":
    main()
