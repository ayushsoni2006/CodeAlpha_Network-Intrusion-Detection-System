# NIDS — Lightweight Network Intrusion Detection System

Three layers, three languages, one pipeline:

```
capture_engine.c  --writes-->  raw_traffic.log  --tailed-by-->  analysis_engine.py  --writes-->  alerts.json + blocklist.txt
                                                                                                          |
                                                                                                   polled every 2s
                                                                                                          v
                                                                                              dashboard/index.html
```

## Project layout

```
nids/
├── capture_engine.c       # Layer 1: libpcap packet sniffer (C)
├── analysis_engine.py     # Layer 2: rules engine + alerting + live telemetry (Python)
├── rules.json             # Detection thresholds & signatures (editable, hot-reloaded)
├── raw_traffic.log        # Generated at runtime by capture_engine
├── alerts.json            # Generated at runtime by analysis_engine
├── network_stats.json     # Generated at runtime: live throughput + port activity
├── blocklist.txt          # Generated at runtime by analysis_engine
└── dashboard/
    └── index.html         # Layer 3: single-page dashboard (HTML/CSS/JS + Chart.js)
```

## 1. Compile the C capture engine

Requires `libpcap` development headers.

```bash
# Debian/Ubuntu
sudo apt-get install libpcap-dev

# RHEL/Fedora
sudo dnf install libpcap-devel

# macOS (Xcode CLT + Homebrew)
brew install libpcap
```

Compile:

```bash
cd nids
gcc -O2 -Wall -o capture_engine capture_engine.c -lpcap
```

Run (packet capture requires elevated privileges):

```bash
# Auto-select an interface
sudo ./capture_engine

# Or specify one explicitly (see `ip link` / `ifconfig` for names)
sudo ./capture_engine eth0
```

This appends CSV records to `raw_traffic.log` in the current directory. Press `Ctrl+C` for a clean shutdown.

> **No live NIC / testing without root?** You can simulate traffic instead of running
> the C engine — just append CSV lines to `raw_traffic.log` by hand or script, in the format:
> `timestamp,src_ip,dst_ip,src_port,dst_port,protocol,payload_len,tcp_flags,payload_b64,wire_len`.
> Multi-flag TCP packets use `|` between flags (e.g. `SYN|ACK`), not `,` — commas are the
> record delimiter, so a comma inside a field would corrupt the parse.
> The Python engine doesn't care where the lines came from.

## 2. Install & run the Python analysis engine

No third-party packages required — standard library only (Python 3.8+).

```bash
cd nids
python3 analysis_engine.py
```

It will:
- Tail `raw_traffic.log` for new packets as they're written.
- Apply the three detection rules defined in `rules.json` (SYN flood, port scan, malicious payload).
- Append structured alerts to `alerts.json`.
- Append offending source IPs to `blocklist.txt` and print the (mocked, by default) `iptables` command that would block them.
- Continuously publish live network telemetry to `network_stats.json` — per-second throughput (packets/sec, Kbps) and a rolling map of which destination ports are seeing traffic right now, including which ones are currently flagged as being scanned.

Tune detection sensitivity, throughput history length, and the port-activity window by editing `rules.json` — it's hot-reloaded, no restart needed. To make the automated response actually invoke `iptables` (real enforcement, Linux only, requires root), set `"iptables_mock_mode": false` under `"response"`.

## 3. Host the dashboard

Serve the whole `nids/` directory (not just `dashboard/`) so the dashboard's relative fetches to `../alerts.json` and `../blocklist.txt` resolve correctly:

```bash
cd nids
python3 -m http.server 8000
```

Then open:

```
http://localhost:8000/dashboard/index.html
```

The page polls `alerts.json`, `network_stats.json`, and `blocklist.txt` every 2 seconds — no build step, no dependencies beyond the Chart.js CDN script tag already in the HTML.

**What's on the dashboard now:**
- **Live Network Speed** — dual-axis line chart of packets/sec and Kbps, sampled every second by the analysis engine, so it keeps moving even during idle periods (shows zero rather than freezing).
- **Port Activity & Scan Map** — a live grid of ports: well-known ports (SSH, HTTP, RDP, MySQL, etc.) are always shown, ports carrying real traffic light up by intensity, and any port a confirmed port-scan alert touched gets a red pulsing "flagged" ring.
- Metric cards for current throughput (Kbps/pkt-s) and distinct active ports in the last 30 seconds, alongside the existing alert/block counters.
- The original alert volume, attack-type, and recent-alerts panels, unchanged.

## Running all three together

Open three terminals in the `nids/` directory:

```bash
# Terminal 1 — packet capture (needs root)
sudo ./capture_engine

# Terminal 2 — analysis engine
python3 analysis_engine.py

# Terminal 3 — dashboard web server
python3 -m http.server 8000
```

Then browse to `http://localhost:8000/dashboard/index.html` and watch alerts populate as matching traffic is captured.

## Concurrency & race-condition notes

- **C → log file**: every write is wrapped in `flock(LOCK_EX)` so the Python tailer never reads a half-written line.
- **Python tailer**: reads line-by-line and only processes fully newline-terminated lines; a line still being written is simply picked up on the next poll.
- **Python → alerts.json / network_stats.json**: writes go to a temp file and are moved into place with `os.replace()`, which is atomic on POSIX filesystems — the dashboard never sees a partially-written JSON file.
- **Dashboard**: read-only; polls on a timer and fails soft (shows "connection error — retrying…") if a file is mid-write or briefly unavailable.

## Detection methodology

This engine implements both of the two primary approaches used by real NIDS solutions:

**1. Signature-based detection** — compares traffic against known attack patterns:

| Rule | Trigger | Default Severity |
|---|---|---|
| SYN Flood (DoS) | >100 SYN-only TCP packets, one source → one destination, within 5s | High |
| Port Scan (Reconnaissance) | >20 distinct destination ports contacted by one source within 10s | Medium |
| OS Fingerprinting / Stealth Scan | >15 Nmap-style NULL, FIN-only, or XMAS-flag probes from one source within 10s | Medium |
| Distributed DoS (DDoS) | >30 distinct source IPs SYN-flooding one destination within 5s | High |
| Malicious Payload | Payload matches a known SQLi/XSS/path-traversal/shell-injection signature | High |

**2. Anomaly-based detection** — the complementary approach: rather than matching a known pattern, it builds a rolling statistical baseline (mean + standard deviation) of packets/sec and flags live readings that deviate from it by more than a configurable z-score threshold. This is what catches novel flood patterns that don't match any fixed signature yet — the same reason tools like Suricata ship anomaly/threshold preprocessors alongside their signature rule sets.

| Rule | Trigger | Default Severity |
|---|---|---|
| Anomalous Traffic Volume | Live packets/sec deviates ≥3 standard deviations from the trailing 60s baseline | Medium/High (scales with deviation) |

All thresholds, keywords, and severities live in `rules.json` and are hot-reloaded — nothing is hardcoded in the Python source. Note that unlike most NIDS (which detect but don't act), this reference implementation also includes an automated response step (blocklist + mock/real `iptables`), pushing it partway toward IPS (intrusion *prevention*) territory — see the mock-mode note below before enabling real enforcement.

## Deployment placement

For meaningful coverage, `capture_engine.c` needs to see the traffic you care about, which in practice means one of:
- A **SPAN/mirror port** on a switch at a network ingress/egress point (in front of the perimeter firewall), so it sees traffic before it fans out internally.
- A **network TAP** inline on the perimeter link.
- Directly on a host/VM's interface if you're monitoring that single machine's traffic (`sudo ./capture_engine eth0`).

Running it on a single laptop's Wi-Fi interface will only show that laptop's own traffic — fine for the demo/test workflow in this README, but not representative of "network-wide" monitoring in production.

## How this compares to Snort / Suricata

Snort and Suricata are the two dominant open-source NIDS/IPS engines, and this project deliberately mirrors their core architecture at a much smaller scale — a capture layer feeding a rule-matching engine — while trading their full rule-description languages and protocol-aware (stateful) inspection for a compact, fully-custom `rules.json` format that's easy to read and modify. If you outgrow this reference implementation, Snort's and Suricata's rule syntaxes are the natural next step, along with proper flow/state tracking (TCP reassembly, protocol decoders) that this project intentionally omits for clarity.

## Sample data

This repo ships with a small `alerts.json` / `network_stats.json` / `blocklist.txt` populated by a synthetic test run so you can open the dashboard immediately and see it rendering real data before wiring up live capture.

## Security & scope notes

This is an educational/reference-grade NIDS meant to demonstrate the full pipeline end-to-end, not a Snort/Suricata replacement. Before using it beyond a lab:
- The BPF filter and parser assume standard Ethernet II framing (`DLT_EN10MB`); VLAN-tagged or non-Ethernet links aren't handled.
- Detection is threshold/statistics-based, not stateful/protocol-aware — it will not catch fragmented, evasive, or encrypted attack traffic, and has no TCP-stream reassembly.
- The anomaly detector needs `min_baseline_samples` (30s by default) of quiet traffic to establish a baseline before it can flag anything — it won't fire in the first 30 seconds after startup.
- `iptables_mock_mode` defaults to `true` intentionally; only disable it in a controlled environment where you understand the blast radius of auto-blocking source IPs (this is especially true for the DDoS rule, which blocks multiple sources per alert).
