# GoSentinel Architecture

This document describes how GoSentinel is structured internally and how a packet flows from the wire to an alert on screen.

## Package overview

| Package | Responsibility |
|---|---|
| `cmd` | Entry point, CLI flags, config file loading, wiring everything together |
| `parser` | Hand-written byte-level protocol parsers (Ethernet, IPv4, TCP, UDP, ARP, DNS), flow tracking, scan/flood tracking, TCP stream reassembly |
| `detection` | Stateful detection engines: signature rules, ARP spoofing, DNS poisoning, threat intel, DNS blocklist, baselining, anomaly detection, and the alert log |
| `enrichment` | GeoIP (MaxMind GeoLite2) lookups for source IPs |
| `capture` | PCAP file writer (binary `libpcap` format) for exporting captured traffic |
| `replay` | Reads `.pcap` files and emits packets on a channel, honoring original timing |
| `tui` | `bubbletea`/`lipgloss` dashboard: live packet feed, alert feed, protocol breakdown, top talkers |

## Data flow

```
            ┌─────────────┐         ┌──────────────┐
 live iface │ pcap.OpenLive│  -or-   │ replay.Source │  .pcap file
            └──────┬───────┘         └──────┬───────┘
                   │                         │
                   └────────────┬────────────┘
                                 ▼
                      gopacket.Packet channel
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │   cmd/main packet loop   │
                    └────────────┬─────────────┘
                                  │
        ┌─────────────┬──────────┼──────────┬──────────────┐
        ▼             ▼           ▼          ▼              ▼
     ARP path      TCP path    UDP path   DNS path     ICMP path
        │             │           │          │              │
        ▼             ▼           ▼          ▼              ▼
  ARPSpoof     parser.ParsePacket  ...   DNSBlocklist   baseline.Observe
  Detector     (Ethernet→IPv4→TCP)      DNSPoisonDetect      │
        │             │                       │              │
        │      FlowTracker.Process            │              │
        │      ScanTracker.Process             │             │
        │      baseline.Observe                │             │
        │      ThreatIntel.Check               │             │
        │      RuleEngine.Evaluate             │             │
        │             │                       │              │
        └─────────────┴───────────┬───────────┴──────────────┘
                                   ▼
                          alertLog.Submit(alert)
                          (dedup + cooldown)
                                   ▼
                          tui.State.AddAlert
                                   ▼
                          live dashboard render
```

Every packet is also optionally written to a `.pcap` file via `capture.PCAPWriter` before being dispatched (`writeOut`), and fed into `tui.State.AddPacket` for the live feed panel and GeoIP tagging.

## Protocol parsing (`parser`)

`parser.ParsePacket` is the single entry point. It builds a `Packet` struct by chaining hand-written decoders:

1. `ParseEthernetFrame` — extracts source/dest MAC and EtherType from the first 14 bytes.
2. If EtherType is `0x0800` (IPv4), `ParseIPv4Packet` reads version, IHL, TTL, protocol, and source/dest IPs directly from header bytes.
3. Based on the IPv4 protocol field, the payload is handed to `ParseTCPPacket` (protocol 6) or `ParseUDPPacket` (protocol 17).
4. UDP packets on port 53 (or 9999, used for lab testing) are additionally passed to `ParseDNSPacket`, which walks the DNS header and question/answer records by hand, including compressed name pointers.
5. ARP is handled separately at the top level (`packetData.Layer(layers.LayerTypeARP)`) since it has no IP layer; `ParseARP` decodes the 28-byte ARP payload into sender/target IP and MAC.

Every parser returns a typed struct (`EthernetFrame`, `IPv4Packet`, `TCPPacket`, `UDPPacket`, `DNSPacket`, `ARPPacket`) that downstream detectors consume without re-parsing.

## Flow and scan tracking (`parser/flow.go`, `parser/scan.go`)

- **FlowTracker** keys every packet by a 5-tuple (`src:srcPort-dst:dstPort-proto`) and maintains packet/byte counts and first/last-seen timestamps in a `sync.RWMutex`-protected map. This is the foundation for any future flow-based analysis.
- **ScanTracker** runs two detectors off the same TCP packet stream:
  - *Port scan*: for each `(srcIP, dstIP)` pair, tracks distinct destination ports hit with bare SYNs in a 30-second rolling window. Five or more distinct ports triggers a one-shot "Port Scan" alert (re-armed only when the window empties).
  - *SYN flood*: for each source IP, tracks SYN count vs. SYN-ACK completions in a 10-second window. A SYN:completion ratio ≥ 5:1 (with at least 10 SYNs observed) triggers a "SYN Flood" alert.

## Detection engines (`detection`)

- **RuleEngine** (`rules.go`) — loads a flat-file signature DSL (`rules.txt`) into `Rule{Name, Severity, []Condition}`. Each condition checks one field (`protocol`, `src_port`, `dst_port`, `src_ip`, `dst_ip`, `tcp_flag`) against the parsed packet; all conditions in a rule must match (AND). The first matching rule produces a "Signature Match" alert.
- **ARPSpoofDetector** (`arpspoof.go`) — maintains an IP→MAC table from observed ARP packets. If a known IP suddenly maps to a different MAC, it fires a High-severity "ARP Spoofing" alert and updates the table to the new mapping.
- **DNSPoisonDetector** (`dnspoison.go`) — tracks outstanding queries by transaction ID and the last-seen answer IP per domain. It alerts on: responses with no matching query (unsolicited response), repeated queries for the same domain within a short window, and answer-IP changes for a previously-resolved domain.
- **ThreatIntel** (`threatintel.go`) — downloads public IP blocklists (ipsum, CINS) at startup into an in-memory set; every TCP/UDP packet's source IP is checked against it.
- **DNSBlocklist** (`dnsblocklist.go`) — loads a domain blocklist (built-ins plus an optional file, hosts-file or bare-domain format) into a set, and checks every DNS query name against it, walking up parent zones (e.g. `a.b.evil.com` → `evil.com`).
- **Baseline** (`baseline.go`) — during a configurable learning window, records protocol distribution, per-second packet rate, and top talker IPs. At the end of the window it freezes an immutable `BaselineSnapshot` (mean/stddev/peak PPS, protocol shares, top-N talkers).
- **AnomalyDetector** (`anomaly.go`) — compares live traffic against the frozen baseline: flags packet-rate spikes beyond `mean + 3σ`, new protocols not seen in the baseline, and protocol-share shifts beyond a configurable threshold.
- **AlertLog** (`alertlog.go`) — central sink for all alerts. Deduplicates by `(type, sourceIP, message)` with a cooldown period (default 30s), caps total stored alerts, and provides severity-ranked summaries for shutdown reporting.

## Enrichment (`enrichment/geoip.go`)

Wraps MaxMind's GeoLite2 Country and ASN databases. `NewGeoIPBestEffort` loads whichever `.mmdb` files are present and degrades gracefully (empty tags) if neither is found, so the rest of the system never has to special-case missing GeoIP data. Lookups produce a compact `"CC/ASNNNNN (Org)"` tag used in the TUI and alert messages.

## Capture output and replay (`capture`, `replay`)

- `capture.PCAPWriter` implements the binary libpcap file format directly (global header + per-packet records) so any captured session can be reopened in Wireshark.
- `replay.Source` opens a `.pcap` file with `pcap.OpenOffline` and emits packets on a channel, optionally pacing them to match their original inter-arrival timestamps (`Speed` multiplier; `0` plays back as fast as possible).

Because both live capture and replay produce the same `<-chan gopacket.Packet` type, the entire detection pipeline in `cmd/main.go` is agnostic to whether traffic is live or replayed.

## TUI (`tui`)

Built on `bubbletea` (event loop) and `lipgloss` (styling). `tui.State` is a mutex-protected struct shared with the packet loop; `AddPacket` and `AddAlert` are called from the capture goroutine while the TUI's own goroutine renders from the same state. The dashboard is organized into panels: a live packet feed (with GeoIP tags), an alert feed (severity-colored), a protocol breakdown, and a top-talkers list.

## Concurrency model

- The main packet loop runs single-threaded, dispatching to detectors synchronously per packet — this keeps ordering guarantees for stateful detectors (scan tracking, flow tracking, DNS TXID matching).
- TCP stream reassembly (`tcpassembly.Assembler`) and the TUI (`bubbletea` program) run as separate goroutines.
- Shared state (`ScanTracker`, `FlowTracker`, `ThreatIntel`, `DNSBlocklist`, `AlertLog`, `tui.State`) is protected by `sync.Mutex`/`sync.RWMutex`.
- Graceful shutdown (SIGINT/SIGTERM) stops the TUI, prints the alert summary, and force-freezes the baseline if still learning.

## Profiling

`-cpuprofile` wraps the whole run in `pprof.StartCPUProfile`; `-pprof <addr>` starts an HTTP server exposing the standard `net/http/pprof` endpoints for live goroutine/heap/CPU inspection during a run.
